#!/usr/bin/env python3
"""Offline tests for bw-secrets v4.

No vault, no network, no real secrets: every `bw` invocation is mocked.
Run: python3 tests/test_bw_secrets.py
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parent.parent / "bw-secrets"


def load_module():
    loader = importlib.machinery.SourceFileLoader("bw_secrets", str(TOOL))
    spec = importlib.util.spec_from_loader("bw_secrets", loader)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


class Pipe(io.StringIO):
    def isatty(self):
        return False


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Recorder:
    """Stands in for subprocess.run and records (argv, env)."""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = list(responses or [])

    def __call__(self, cmd, **kwargs):
        self.calls.append((list(cmd), dict(kwargs.get("env") or {})))
        if self.responses:
            return self.responses.pop(0)
        return Proc()


class Base(unittest.TestCase):
    def setUp(self):
        self.m = load_module()
        self.m.CFG = dict(self.m.DEFAULTS)
        self.m.CFG["BW_SERVER"] = "https://vault.example"
        self.orig_run = self.m.subprocess.run
        self.orig_stdout = sys.stdout
        self.orig_stderr = sys.stderr

    def tearDown(self):
        self.m.subprocess.run = self.orig_run
        sys.stdout = self.orig_stdout
        sys.stderr = self.orig_stderr

    def expect_exit(self, fn, code):
        with self.assertRaises(SystemExit) as ctx:
            fn()
        self.assertEqual(ctx.exception.code, code)


class TestSecretOutputGate(Base):
    def test_refuses_pipe_without_print(self):
        sys.stdout = Pipe()
        self.expect_exit(lambda: self.m.emit_secret("s3cr3t", False), 3)

    def test_refuses_pipe_with_print_when_policy_locked(self):
        sys.stdout = Pipe()
        self.m.CFG["BW_ALLOW_PRINT"] = "0"
        self.expect_exit(lambda: self.m.emit_secret("s3cr3t", True), 3)

    def test_prints_to_tty(self):
        out = FakeTTY()
        sys.stdout = out
        self.m.emit_secret("s3cr3t", False)
        self.assertEqual(out.getvalue(), "s3cr3t\n")

    def test_prints_with_explicit_print(self):
        out = Pipe()
        sys.stdout = out
        self.m.emit_secret("s3cr3t", True)
        self.assertEqual(out.getvalue(), "s3cr3t\n")


class TestSessionHandling(Base):
    def test_session_passed_in_env_never_argv(self):
        rec = Recorder([Proc(stdout="[]")])
        self.m.subprocess.run = rec
        self.m._bw(["list", "items"], session="TOKEN123")
        argv, env = rec.calls[0]
        self.assertNotIn("--session", argv)
        self.assertNotIn("TOKEN123", argv)
        self.assertEqual(env["BW_SESSION"], "TOKEN123")

    def test_unlock_uses_passwordenv_not_argv(self):
        self.m.CFG["BW_MASTER_PW_CMD"] = "printf hunter2"
        rec = Recorder([
            Proc(stdout="hunter2\n"),          # the pw command
            Proc(stdout="SESSIONKEY\n"),       # bw unlock --raw
        ])
        self.m.subprocess.run = rec
        self.assertEqual(self.m.unlock(), "SESSIONKEY")
        argv, env = rec.calls[1]
        self.assertIn("--passwordenv", argv)
        self.assertNotIn("hunter2", argv)
        self.assertEqual(env["BW_UNLOCK_PW"], "hunter2")

    def test_unlock_failure_does_not_echo_stdout(self):
        self.m.CFG["BW_MASTER_PW_CMD"] = "printf pw"
        self.m.subprocess.run = Recorder([
            Proc(stdout="pw\n"),
            Proc(returncode=1, stdout="PARTIAL-TOKEN-MATERIAL", stderr="bad password"),
        ])
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(self.m.unlock, 1)
        self.assertNotIn("PARTIAL-TOKEN-MATERIAL", err.getvalue())

    def test_no_source_non_tty_exits_1(self):
        rec = Recorder([Proc(stdout='{"status":"locked"}')])
        self.m.subprocess.run = rec
        sys.stdin = Pipe()
        try:
            self.expect_exit(self.m._master_password, 1)
        finally:
            sys.stdin = sys.__stdin__

    def test_password_file_is_first_line_and_warns(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "master_pw"
            p.write_text("correct horse\nsecond line\n")
            os.chmod(p, 0o644)
            self.m.CFG["BW_MASTER_PW_FILE"] = str(p)
            err = io.StringIO()
            sys.stderr = err
            self.assertEqual(self.m._master_password(), "correct horse")
            self.assertIn("plaintext file", err.getvalue())

    def test_password_env_name(self):
        self.m.CFG["BW_MASTER_PW_ENV"] = "MY_PW"
        os.environ["MY_PW"] = "from-env"
        try:
            self.assertEqual(self.m._master_password(), "from-env")
        finally:
            del os.environ["MY_PW"]


class TestFields(Base):
    ITEM = {
        "name": "svc — key",
        "notes": "n",
        "login": {"username": "u", "password": "p",
                  "totp": "otpauth://x", "uris": [{"uri": "https://a.example"}]},
        "fields": [{"name": "API_KEY", "value": "k"}],
    }

    def test_password_default(self):
        self.assertEqual(self.m.get_field(self.ITEM, "password")[0], "p")

    def test_username(self):
        self.assertEqual(self.m.get_field(self.ITEM, "username")[0], "u")

    def test_custom_field(self):
        self.assertEqual(self.m.get_field(self.ITEM, "custom:API_KEY")[0], "k")

    def test_dotted_path(self):
        self.assertEqual(self.m.get_field(self.ITEM, "login.uris.0.uri")[0],
                         "https://a.example")

    def test_unknown_field_is_empty(self):
        self.assertEqual(self.m.get_field(self.ITEM, "login.nope")[0], "")

    def test_json_is_full_item(self):
        value, is_json = self.m.get_field(self.ITEM, "json")
        self.assertTrue(is_json)
        self.assertEqual(json.loads(value)["name"], "svc — key")


class TestScope(Base):
    COLLECTIONS = [{"id": "c-org", "organizationId": "org-1", "name": "Infra"}]
    ITEMS = [
        {"name": "org item", "collectionIds": ["c-org"]},
        {"name": "other org", "collectionIds": ["c-other"]},
        {"name": "personal", "collectionIds": []},
    ]

    def test_org_scope(self):
        got = self.m.resolve_scope(self.ITEMS, "org", "org-1", self.COLLECTIONS)
        self.assertEqual([i["name"] for i in got], ["org item"])

    def test_personal_scope(self):
        got = self.m.resolve_scope(self.ITEMS, "personal", "org-1", self.COLLECTIONS)
        self.assertEqual([i["name"] for i in got], ["personal"])

    def test_all_scope(self):
        self.assertEqual(len(self.m.resolve_scope(self.ITEMS, "all")), 3)


class TestArgParsing(Base):
    def test_unknown_option_dies(self):
        self.expect_exit(lambda: self.m.parse_common(["x", "--bogus"], "u"), 1)

    def test_print_flag_parsed(self):
        _, _, _, _, allow = self.m.parse_common(["x", "--print"], "u")
        self.assertTrue(allow)

    def test_run_requires_double_dash(self):
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(lambda: self.m.cmd_run(["name", "sh"]), 1)


class TestNoArgvSecretLeak(unittest.TestCase):
    """Static guard: the tool must never pass a token with --session."""

    def test_source_has_no_session_flag(self):
        src = TOOL.read_text()
        # An argv literal would look like "--session" / '--session'; prose and
        # docstrings mentioning the flag are fine.
        self.assertIsNone(re.search(r"""["']--session["']""", src),
                          "token passed with --session on argv")
        self.assertIn('env["BW_SESSION"]', src,
                      "session must travel in BW_SESSION")


if __name__ == "__main__":
    unittest.main(verbosity=2)

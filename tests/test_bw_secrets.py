#!/usr/bin/env python3
"""Offline tests for bw-secrets v4.1.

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
        self.orig_exec = os.execvpe
        self.orig_stdout = sys.stdout
        self.orig_stderr = sys.stderr
        # Never let a test replace the test process with a real command.
        os.execvpe = lambda file, argv, env: None

    def tearDown(self):
        self.m.subprocess.run = self.orig_run
        os.execvpe = self.orig_exec
        sys.stdout = self.orig_stdout
        sys.stderr = self.orig_stderr

    def expect_exit(self, fn, code):
        with self.assertRaises(SystemExit) as ctx:
            fn()
        self.assertEqual(ctx.exception.code, code)

    def stub_resolve(self, item=None, value="VALUE"):
        item = item if item is not None else {"name": "svc", "login": {"password": value}}
        self.m.resolve_value = lambda *a, **k: (item, value, False)


# ---------------------------------------------------------------- print gate

class TestPrintGate(Base):
    def test_refuses_without_print_even_on_a_tty(self):
        out = FakeTTY()
        sys.stdout = out
        self.expect_exit(lambda: self.m.emit_secret("s3cr3t", False), 3)
        self.assertEqual(out.getvalue(), "")

    def test_refuses_when_policy_locks_print(self):
        out = FakeTTY()
        sys.stdout = out
        self.m.CFG["BW_ALLOW_PRINT"] = "0"
        self.expect_exit(lambda: self.m.emit_secret("s3cr3t", True), 3)

    def test_prints_with_explicit_print(self):
        out = Pipe()
        sys.stdout = out
        self.m.emit_secret("s3cr3t", True)
        self.assertEqual(out.getvalue(), "s3cr3t\n")

    def test_get_end_to_end_refuses_on_pipe(self):
        sys.stdout = Pipe()
        self.m.get_session = lambda: "S"
        self.m.sync = lambda s: None
        self.m.list_items = lambda s: [{"name": "svc", "login": {"password": "p"},
                                        "collectionIds": ["c"], "type": 1}]
        self.m.list_collections = lambda s: []
        self.m.CFG["BW_ORG_ID"] = ""
        self.expect_exit(lambda: self.m.cmd_get(["svc"]), 3)


# ------------------------------------------------------------ run: env scrub

class TestRunEnv(Base):
    def test_child_env_scrubs_vault_material(self):
        os.environ["BW_SESSION"] = "TOKEN"
        self.m.CFG["BW_MASTER_PW_CMD"] = "pass show bw/master"
        self.m.CFG["BW_MASTER_PW_ENV"] = "MY_PW"
        os.environ["MY_PW"] = "masterpassword"
        try:
            env = self.m._child_env(False)
            for key in ("BW_SESSION", "BW_MASTER_PW_CMD", "MY_PW",
                        "BW_MASTER_PW_ENV", "BW_MASTER_PW_FILE", "BW_UNLOCK_PW"):
                self.assertNotIn(key, env, f"{key} leaked into the child env")
        finally:
            os.environ.pop("MY_PW", None)
            os.environ.pop("BW_SESSION", None)

    def test_pass_env_is_explicit_opt_out(self):
        os.environ["BW_SESSION"] = "TOKEN"
        try:
            env = self.m._child_env(True)
            self.assertEqual(env.get("BW_SESSION"), "TOKEN")
        finally:
            os.environ.pop("BW_SESSION", None)

    def test_run_sets_only_the_secret(self):
        captured = {}

        def fake_exec(file, argv, env):
            captured["env"] = env
            captured["argv"] = argv

        os.execvpe = fake_exec
        os.environ["BW_SESSION"] = "TOKEN"
        try:
            self.stub_resolve(value="VALUE")
            self.m.cmd_run(["svc", "--", "true"])
        finally:
            os.environ.pop("BW_SESSION", None)
        self.assertEqual(captured["env"]["BW_SECRET"], "VALUE")
        self.assertNotIn("BW_SESSION", captured["env"])
        self.assertNotIn("VALUE", captured["argv"])

    def test_run_stdin_does_not_export_the_secret(self):
        rec = Recorder([Proc(returncode=0)])
        self.m.subprocess.run = rec
        self.stub_resolve(value="VALUE")
        with self.assertRaises(SystemExit) as ctx:
            self.m.cmd_run(["svc", "--stdin", "--", "true"])
        self.assertEqual(ctx.exception.code, 0)
        _, env = rec.calls[0]
        self.assertNotIn("BW_SECRET", env)

    def test_run_stdin_signal_death_maps_to_128_plus_signal(self):
        self.m.subprocess.run = Recorder([Proc(returncode=-15)])
        self.stub_resolve(value="VALUE")
        self.expect_exit(lambda: self.m.cmd_run(["svc", "--stdin", "--", "true"]), 143)

    def test_run_requires_double_dash(self):
        sys.stderr = io.StringIO()
        self.expect_exit(lambda: self.m.cmd_run(["name", "sh"]), 1)

    def test_run_child_not_found_is_clean(self):
        def boom(*a, **k):
            raise FileNotFoundError()
        os.execvpe = boom
        self.stub_resolve(value="VALUE")
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(lambda: self.m.cmd_run(["svc", "--", "nope"]), 1)
        self.assertIn("command not found", err.getvalue())


class TestAsValidation(Base):
    def test_forbidden_as_names(self):
        for name in ("LD_PRELOAD", "PATH", "BASH_ENV", "IFS", "BW_SESSION"):
            err = io.StringIO()
            sys.stderr = err
            self.expect_exit(
                lambda n=name: self.m.cmd_run(["svc", "--as", n, "--", "true"]), 1)
            self.assertIn("not allowed", err.getvalue())

    def test_master_env_name_cannot_be_reused(self):
        self.m.CFG["BW_MASTER_PW_ENV"] = "MASTER"
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(
            lambda: self.m.cmd_run(["svc", "--as", "MASTER", "--", "true"]), 1)
        self.assertIn("collides with BW_MASTER_PW_ENV", err.getvalue())


# ------------------------------------------------------------ credential use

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
            Proc(stdout='{"status":"unlocked","serverUrl":"https://vault.example"}'),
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

    def test_bw_server_is_required(self):
        self.m.CFG["BW_SERVER"] = ""
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(self.m.get_session, 1)
        self.assertIn("BW_SERVER is not set", err.getvalue())

    def test_foreign_server_session_is_rejected(self):
        self.m.bw_status_with = lambda s: {
            "status": "unlocked", "serverUrl": "https://attacker.example",
            "userEmail": "someone@example.com"}
        os.environ["BW_SESSION"] = "TOKEN"
        try:
            self.expect_exit(self.m.get_session, 1)
        finally:
            os.environ.pop("BW_SESSION", None)

    def test_foreign_account_session_is_rejected(self):
        self.m.CFG["BW_ACCOUNT_EMAIL"] = "me@example.com"
        self.m.bw_status_with = lambda s: {
            "status": "unlocked", "serverUrl": "https://vault.example",
            "userEmail": "someone@example.com"}
        os.environ["BW_SESSION"] = "TOKEN"
        try:
            self.expect_exit(self.m.get_session, 1)
        finally:
            os.environ.pop("BW_SESSION", None)

    def test_no_source_non_tty_exits_1(self):
        sys.stdin = Pipe()
        old = sys.stdin
        try:
            self.expect_exit(self.m._master_password, 1)
        finally:
            sys.stdin = sys.__stdin__
            del old

    def test_password_file_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            real = Path(d) / "real"
            real.write_text("pw\n")
            link = Path(d) / "link"
            link.symlink_to(real)
            self.m.CFG["BW_MASTER_PW_FILE"] = str(link)
            self.expect_exit(self.m._master_password, 1)

    def test_password_file_warns_on_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "master_pw"
            p.write_text("correct horse\nsecond\n")
            os.chmod(p, 0o644)
            self.m.CFG["BW_MASTER_PW_FILE"] = str(p)
            err = io.StringIO()
            sys.stderr = err
            self.assertEqual(self.m._master_password(), "correct horse")
            self.assertIn("plaintext file", err.getvalue())
            self.assertIn("0600", err.getvalue())

    def test_sync_failure_warns(self):
        self.m._bw = lambda *a, **k: (1, "")
        err = io.StringIO()
        sys.stderr = err
        self.m.sync("S")
        self.assertIn("sync failed", err.getvalue())

    def test_session_file_warns_on_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sess"
            p.write_text("TOKEN\n")
            os.chmod(p, 0o644)
            self.m.CFG["BW_SESSION_FILE"] = str(p)
            self.m._unlocked = lambda s: True
            err = io.StringIO()
            sys.stderr = err
            self.assertEqual(self.m.get_session(), "TOKEN")
            self.assertIn("0600", err.getvalue())


# ------------------------------------------------------------------- fields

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

    def test_null_login_does_not_crash(self):
        note = {"name": "n", "login": None}
        self.assertEqual(self.m.get_field(note, "password")[0], "")
        self.assertEqual(self.m.get_field(note, "username")[0], "")

    def test_empty_field_is_refused(self):
        self.m.resolve = lambda *a, **k: {"name": "svc", "login": {"password": ""}}
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(
            lambda: self.m.resolve_value("svc", "password", None, "org", False, False),
            1)
        self.assertIn("blank secret", err.getvalue())

    def test_allow_empty_overrides(self):
        self.m.resolve = lambda *a, **k: {"name": "svc", "login": {"password": ""}}
        _, value, _ = self.m.resolve_value("svc", "password", None, "org",
                                           False, False, True)
        self.assertEqual(value, "")


# ------------------------------------------------------------------ matching

class TestMatching(Base):
    ITEMS = [
        {"name": "api-key", "collectionIds": ["c"], "login": {"password": "NEW"}},
        {"name": "api-key-OLD", "collectionIds": ["c"], "login": {"password": "OLD"}},
    ]

    def test_exact_match_wins(self):
        hits = self.m.match_items(self.ITEMS, "api-key")
        self.assertEqual([h["name"] for h in hits], ["api-key"])

    def test_substring_needs_fuzzy(self):
        self.assertEqual(self.m.match_items(self.ITEMS, "api"), [])
        hits = self.m.match_items(self.ITEMS, "api", fuzzy=True)
        self.assertEqual(len(hits), 2)

    def test_case_insensitive_exact(self):
        hits = self.m.match_items(self.ITEMS, "API-KEY")
        self.assertEqual([h["name"] for h in hits], ["api-key"])

    def test_option_is_not_a_name(self):
        self.expect_exit(lambda: self.m.resolve("--print"), 1)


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


# ------------------------------------------------------------ arg parsing

class TestArgParsing(Base):
    def test_unknown_option_dies(self):
        self.expect_exit(lambda: self.m.parse_common(["x", "--bogus"], "u"), 1)

    def test_print_flag_parsed(self):
        self.assertTrue(self.m.parse_common(["x", "--print"], "u")["allow_print"])

    def test_repeated_field_dies(self):
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(lambda: self.m.parse_common(["x", "password", "username"], "u"), 1)
        self.assertIn("more than one field", err.getvalue())


# ---------------------------------------------------------------- config

class TestConfig(unittest.TestCase):
    def setUp(self):
        self.m = load_module()
        self.tmp = tempfile.TemporaryDirectory()
        self.m.CONFIG_FILE = Path(self.tmp.name) / "config.env"
        # The caller's environment must not shadow the file under test.
        self.saved_env = {k: os.environ.pop(k) for k in self.m.DEFAULTS
                          if k in os.environ}

    def tearDown(self):
        self.tmp.cleanup()
        os.environ.update(self.saved_env)

    def write(self, text, mode=0o600):
        self.m.CONFIG_FILE.write_text(text)
        os.chmod(self.m.CONFIG_FILE, mode)

    def test_export_prefix_and_quotes(self):
        self.write('export BW_SERVER="https://v.example"\n'
                   "BW_MASTER_PW_CMD='pass show bw/master'\n")
        cfg = self.m.load_config()
        self.assertEqual(cfg["BW_SERVER"], "https://v.example")
        self.assertEqual(cfg["BW_MASTER_PW_CMD"], "pass show bw/master")

    def test_equals_inside_value(self):
        self.write("BW_MASTER_PW_CMD=echo a=b\n")
        self.assertEqual(self.m.load_config()["BW_MASTER_PW_CMD"], "echo a=b")

    def test_unknown_key_warns(self):
        self.write("BW_NONSENSE=1\n")
        err = io.StringIO()
        old = sys.stderr
        sys.stderr = err
        try:
            self.m.load_config()
        finally:
            sys.stderr = old
        self.assertIn("unknown config keys", err.getvalue())

    def test_config_perms_warning(self):
        self.write("BW_SERVER=https://v.example\n", mode=0o644)
        err = io.StringIO()
        old = sys.stderr
        sys.stderr = err
        try:
            self.m.check_config_perms()
        finally:
            sys.stderr = old
        self.assertIn("0600", err.getvalue())


# --------------------------------------------------------------- static guard

class TestStaticGuards(unittest.TestCase):
    def test_no_session_flag_literal(self):
        src = TOOL.read_text()
        self.assertIsNone(re.search(r"""["']--session["']""", src),
                          "token passed with --session on argv")
        self.assertIn('env["BW_SESSION"]', src)

    def test_child_env_is_scrubbed(self):
        src = TOOL.read_text()
        self.assertIn("SCRUB_ENV", src)
        self.assertIn("def _child_env", src)

    def test_print_gate_has_no_isatty_escape(self):
        src = TOOL.read_text()
        # isatty may only be used to decide whether to *prompt* for a password.
        for line in src.splitlines():
            if ".isatty()" in line and "stdout" in line:
                self.fail(f"stdout.isatty() still used as a permission: {line!r}")




# ------------------------------------------------------- scope on the read path

class TestScopeEndToEnd(Base):
    """Regression: scope must be applied by resolve(), not only by `list`."""

    ITEMS = [
        {"name": "api-key", "collectionIds": ["c1"], "type": 1,
         "login": {"password": "ORG"}},
        {"name": "personal-item", "collectionIds": [], "type": 1,
         "login": {"password": "PERS"}},
        {"name": "other-org-item", "collectionIds": ["c2"], "type": 1,
         "login": {"password": "OTHER"}},
    ]
    COLLS = [{"id": "c1", "organizationId": "org-1", "name": "Infra"},
             {"id": "c2", "organizationId": "org-2", "name": "Elsewhere"}]

    def setUp(self):
        super().setUp()
        self.m.CFG["BW_ORG_ID"] = "org-1"
        self.m.check_config_perms = lambda: None
        self.m.get_session = lambda: "S"
        self.m.sync = lambda s: None
        self.m.list_items = lambda s: self.ITEMS
        self.m.list_collections = lambda s: self.COLLS
        sys.stdout = Pipe()
        sys.stderr = io.StringIO()

    def test_default_scope_hides_personal_item(self):
        self.expect_exit(lambda: self.m.resolve("personal-item"), 1)

    def test_personal_scope_refuses_org_item(self):
        self.expect_exit(lambda: self.m.resolve("api-key", scope="personal"), 1)

    def test_default_scope_hides_other_org_item(self):
        self.expect_exit(lambda: self.m.resolve("other-org-item"), 1)

    def test_personal_scope_finds_personal_item(self):
        self.assertEqual(self.m.resolve("personal-item", scope="personal")["name"],
                         "personal-item")

    def test_all_scope_crosses_orgs(self):
        self.assertEqual(self.m.resolve("other-org-item", scope="all")["name"],
                         "other-org-item")


# ------------------------------------------------------- scrub by prefix / as

class TestScrubByPrefix(Base):
    def test_bitwarden_own_credentials_are_dropped(self):
        for k, v in (("BW_CLIENTID", "user.fake"), ("BW_CLIENTSECRET", "APIKEY"),
                     ("BW_PASSWORD", "MASTER"), ("BW_CLIENT_ID", "a"),
                     ("BW_CLIENT_SECRET", "b"), ("BW_BIN", "bw"),
                     ("BW_ORG_ID", "org"), ("BW_SECRET", "OUTER")):
            os.environ[k] = v
        try:
            env = self.m._child_env(False)
            for k in ("BW_CLIENTID", "BW_CLIENTSECRET", "BW_PASSWORD",
                      "BW_CLIENT_ID", "BW_CLIENT_SECRET", "BW_BIN",
                      "BW_ORG_ID", "BW_SECRET"):
                self.assertNotIn(k, env, f"{k} reached the child env")
        finally:
            for k in ("BW_CLIENTID", "BW_CLIENTSECRET", "BW_PASSWORD",
                      "BW_CLIENT_ID", "BW_CLIENT_SECRET", "BW_BIN",
                      "BW_ORG_ID", "BW_SECRET"):
                os.environ.pop(k, None)

    def test_stdin_clears_inherited_secret(self):
        os.environ["BW_SECRET"] = "OUTER"
        rec = Recorder([Proc(returncode=0)])
        self.m.subprocess.run = rec
        self.stub_resolve(value="VALUE")
        try:
            with self.assertRaises(SystemExit):
                self.m.cmd_run(["svc", "--stdin", "--", "true"])
        finally:
            os.environ.pop("BW_SECRET", None)
        _, env = rec.calls[0]
        self.assertNotIn("BW_SECRET", env)


class TestAsFamilies(Base):
    def test_prefixed_names_refused(self):
        for name in ("GLIBC_TUNABLES", "BW_MASTER_PW_CMD", "BW_PASSWORD",
                     "OPENSSL_CONF", "XDG_CONFIG_HOME", "TMPDIR", "HOME",
                     "LC_ALL", "BASH_FUNC_x"):
            err = io.StringIO()
            sys.stderr = err
            self.expect_exit(
                lambda n=name: self.m.cmd_run(["svc", "--as", n, "--", "true"]), 1)
            self.assertIn("not allowed", err.getvalue())

    def test_plain_app_name_allowed(self):
        captured = {}
        os.execvpe = lambda f, a, e: captured.update(env=e)
        self.stub_resolve(value="VALUE")
        self.m.cmd_run(["svc", "--as", "MY_TOKEN", "--", "true"])
        self.assertEqual(captured["env"]["MY_TOKEN"], "VALUE")


# ------------------------------------------------------------- resilience

class TestListRetry(Base):
    def test_retry_reuses_the_same_session(self):
        calls = []

        def fake_bw(args, session=None, check=True):
            calls.append((args, session))
            if len(calls) == 1:
                return 0, ""
            return 0, '[{"name": "svc"}]'

        self.m._bw = fake_bw
        got = self.m._list_json("SAME", "items")
        self.assertEqual(got, [{"name": "svc"}])
        self.assertEqual(len(calls), 2)
        self.assertEqual({c[1] for c in calls}, {"SAME"})

    def test_session_only_failure_reports_accurately(self):
        self.m._bw = lambda *a, **k: (0, "")
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(lambda: self.m._list_json("SAME", "items"), 1)
        msg = err.getvalue()
        self.assertIn("unparseable output", msg)
        self.assertNotIn("no master password source", msg)

    def test_unlock_requires_an_unlocked_status(self):
        self.m.CFG["BW_MASTER_PW_CMD"] = "printf pw"
        self.m.subprocess.run = Recorder([
            Proc(stdout="pw\n"),
            Proc(stdout="BOGUS-TOKEN\n"),
            Proc(stdout='{"status":"locked","serverUrl":"https://vault.example"}'),
        ])
        sys.stderr = io.StringIO()
        self.expect_exit(self.m.unlock, 1)

    def test_missing_master_password_binary_is_clean(self):
        self.m.CFG["BW_MASTER_PW_CMD"] = "definitely-not-a-command"
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(self.m._master_password, 1)
        self.assertIn("command not found", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_config_perms_warning_on_the_read_path(self):
        with tempfile.TemporaryDirectory() as d:
            cfgp = Path(d) / "config.env"
            cfgp.write_text("BW_SERVER=https://vault.example\n")
            os.chmod(cfgp, 0o644)
            self.m.CONFIG_FILE = cfgp
            self.m._PERMS_WARNED = False
            os.environ["BW_SESSION"] = "S"
            self.m._unlocked = lambda s: True
            err = io.StringIO()
            sys.stderr = err
            try:
                self.m.get_session()
            finally:
                os.environ.pop("BW_SESSION", None)
            self.assertIn("0600", err.getvalue())

    def test_allow_print_false_spellings(self):
        for value in ("0", "false", "NO", "off"):
            out = Pipe()
            sys.stdout = out
            self.m.CFG["BW_ALLOW_PRINT"] = value
            self.expect_exit(lambda: self.m.emit_secret("x", True), 3)

    def test_exec_permission_error_is_clean(self):
        def boom(*a, **k):
            raise PermissionError(13, "Permission denied")
        os.execvpe = boom
        self.stub_resolve(value="V")
        err = io.StringIO()
        sys.stderr = err
        self.expect_exit(lambda: self.m.cmd_run(["svc", "--", "./x"]), 1)
        self.assertIn("cannot exec", err.getvalue())

    def test_safe_name_strips_c1_and_bidi(self):
        self.assertEqual(self.m._safe_name("a\x9b31m"), "a?31m")
        self.assertEqual(self.m._safe_name("a\u202egnp.exe"), "a?gnp.exe")


if __name__ == "__main__":
    unittest.main(verbosity=2)

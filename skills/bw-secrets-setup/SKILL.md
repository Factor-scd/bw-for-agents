---
name: bw-secrets-setup
description: Use when installing or configuring bw-secrets for an agent.
version: 4.2.0
---

# Set up bw-secrets 4.2.0

## Protect secrets

- Never print secrets or fragments, or put them on a command line or in logs.
- Prefer `run` to read; `get`, `env`, and `org get` always require `--print`.
- Verify by exit code, byte length, or hash, never a prefix or suffix.
- Org scope is a convenience filter, not a security boundary; account
  permissions enforce access. Creates default to org scope.
- Treat the child of `run` as trusted: it can disclose its own environment.

## Install and configure

1. Install Python 3.8+, Bash and the Bitwarden CLI (`bw`). From a reviewed
   bw-for-agents checkout, run:

   ```sh
   ./install.sh
   export PATH="$HOME/.local/bin:$PATH"
   bw-secrets --version
   ```

2. Have the user configure the intended server and sign in privately, never in
   agent chat. Skip login if the existing profile is already correct:

   ```sh
   bw config server https://vault.example.com
   bw login
   bw-secrets status
   ```

3. Edit `~/.config/bw/config.env` with mode `0600`, preserving other settings:

   ```text
   BW_SERVER=https://vault.example.com
   BW_ORG_ID=<organization-id>
   BW_ACCOUNT_EMAIL=agent@example.com
   BW_ALLOW_PRINT=0
   BW_MASTER_PW_CMD=pass show bw/master
   ```

   Replace placeholders; `BW_ACCOUNT_EMAIL` and `BW_ORG_ID` are optional,
   though the latter is strongly recommended. `BW_BIN` defaults to `bw`.
   Environment values take precedence over the file, then built-in defaults.
   `BW_SESSION` is environment-only. `BW_SESSION_FILE` is discouraged.

## Protect the master credential

- Configure `BW_MASTER_PW_CMD` to invoke an existing trusted encrypted store or
  OS keychain; the example assumes that `pass` entry already exists.
- Alternatively use `systemd-creds --user --name=bw-master decrypt` with an
  absolute encrypted-credential path and `-` as its output argument.
- Never run the decrypt command unredirected in an agent terminal.
- The command is split with `shlex` and executed directly: no `~`, `$VAR`,
  pipes or redirects unless explicitly wrapped. Never put a password in argv.
- A valid `BW_SESSION` skips unlocking; an explicit session file is also
  checked. Otherwise the first configured source wins: command, environment
  variable named by `BW_MASTER_PW_ENV`, or deprecated plaintext
  `BW_MASTER_PW_FILE`. If none is configured, a TTY can prompt.
- `BW_ALLOW_PRINT=0` blocks printing even with `--print`; this is an accident
  guardrail, not an authorization boundary. Avoid plaintext credential files.

## Verify the actual runtime

Run this from the scheduler's user context; substitute a known item:

```sh
env -i HOME="$HOME" PATH="$PATH" bw-secrets run "Example token" -- \
  python3 -c 'import os,sys; sys.exit(not os.environ.get("BW_SECRET") or "BW_SESSION" in os.environ)'
bw-secrets sync
bw-secrets doctor
```

Expect exit 0 for a nonempty secret and absent child session. `env -i` tests
whether the helper works without the interactive environment; user keyrings may
not be available. A sync warning means cached values may be stale. Review
visible orgs, collections, outside-org and personal counts; narrow account
permissions as needed. See `bw-secrets-retrieve` and
`bw-secrets-audit-and-troubleshoot` for usage and audit details.

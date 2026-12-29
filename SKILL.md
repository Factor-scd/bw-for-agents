---
name: bitwarden-secrets
description: Retrieve secrets from a self-hosted Bitwarden/Vaultwarden vault with the bw-secrets helper, without printing them. Use when you need API keys, tokens, passwords, or database credentials. Hands the value to a child process; never writes it to stdout or argv.
version: 4.2.0
---

# Bitwarden Secrets Skill

Secure runtime access to a self-hosted Bitwarden/Vaultwarden vault for agents.

## When to use

- You need an API key, token, password, or credential for any service
- You need to know what secrets exist and where they live
- You are writing a script, cron job, or agent flow that needs a secret

## ⚠️ Standing rules

1. **Secrets ALWAYS live in Bitwarden.** Never `.env`, never config.yaml,
   never plaintext anywhere. Fetch at runtime.
2. **Use `bw-secrets run`, not `get`.** If a secret reaches stdout, it reaches
   your tool output, the transcript, and the model's context. `run` hands the
   value to a child process and prints nothing. Printing from `get`/`env` needs
   an explicit `--print` — a TTY is not a permission (ptys are everywhere).
3. **Never put a secret on a command line.** Not in a `curl` header, not in an
   `ssh` password flag, not in `docker login`'s password argument. A command
   line is visible in `ps` output. Expand `$BW_SECRET` *inside* a shell the
   child runs.
4. **ALWAYS `bw sync` before reads** — the CLI serves a local cache; external
   updates are invisible until sync. `bw-secrets` does this automatically.
5. **Never call `bw get item <name>`** — em-dash names cause silent 0-byte
   responses. `bw-secrets` fetches the item list once and matches locally, by
   exact name first (`--fuzzy` for substrings), so it never takes that path.
6. **No session token on disk or argv.** `bw-secrets` keeps it in-process and
   passes it to `bw` through `BW_SESSION`. A `run` child does **not** inherit
   the session, the password, or the password command — only the one secret you
   asked for. `--pass-env` is the deliberate opt-out.
7. **Never print part of a secret to prove you fetched it.** Prefix/suffix
   fragments are still disclosure. Check the exit code, the byte length, or a
   hash.
8. **Create org-scoped by default, too.** `bw-secrets create <name> --collection
   <coll>` puts the item in a collection of the org named by `BW_ORG_ID`; pass
   `--personal` only when the personal vault is genuinely the target. The value
   comes from stdin or a hidden prompt — there is no value flag on purpose.

## Master credential: encrypted at rest

Never a plaintext master-password file. Point `BW_MASTER_PW_CMD` at a command
that decrypts a credential — `systemd-creds --user decrypt …`, `pass show …`,
`secret-tool lookup …`, or the macOS keychain — and prove it works in a bare
environment (`env -i HOME="$HOME" PATH=… bw-master | wc -c`), because a user
keyring that exists in your shell may not exist for cron.

On an agent host also set `BW_ALLOW_PRINT=0`: `get`/`env` then fail even with
`--print`, leaving `run` as the only read path. A human who needs one value can
override it per call (`BW_ALLOW_PRINT=1 bw-secrets get "<item>" --print`) — an
agent should not.

Recipe (systemd-creds, helper scripts, verification): README
§ *Recommended deployment for agents*.

## Quick reference

```bash
# Use a secret — the recommended path (nothing is printed)
bw-secrets run <name> [field] [--collection <name>] [--all|--personal] \
            [--as VAR] [--stdin] -- <command> [args...]

# Print a secret — --print is required, always
bw-secrets get <name> [field] [--collection <name>] [--print]
bw-secrets get <name> json --print

# Search scope (default: the org named by BW_ORG_ID)
bw-secrets run <name> --personal -- <cmd>   # personal vault items only
bw-secrets run <name> --all -- <cmd>        # everything (org + personal)

# Collection-scoped (case-insensitive)
bw-secrets run <name> --collection Infrastructure -- <cmd>
bw-secrets org get Infrastructure <name> [field] [--print]

# Metadata only (names, types, ids — no secret values)
bw-secrets list [search]
bw-secrets org items Infrastructure [search]

# Create an item (org-scoped by default; value from stdin or a hidden prompt)
printf '%s' "$NEW_VALUE" | bw-secrets create <name> --collection Infrastructure \
  [--username <user>] [--url <url>] [--field custom:<name>]
bw-secrets create <name> --personal      # explicit personal-vault opt-out

# Discovery and audit
bw-secrets org list
bw-secrets org collections
bw-secrets doctor

# Maintenance
bw-secrets sync | status | unlock | --version
```

## Exit codes (agent contract)

| Code | Meaning |
|---|---|
| `0` | Found — printed, or handed to the child process |
| `1` | Not found / error |
| `2` | Ambiguous match — refine the search |
| `3` | Refused: would have printed a secret without `--print` |

Exit `3` is not a failure to fix by adding `--print`. Rework the call as `run`.

## Org scope is a filter, not a security boundary

`get`/`list`/`env`/`run` search the org named by `BW_ORG_ID` by default.
Personal-vault items (no collection) require `--personal` or `--all`:

```bash
bw-secrets run "some-personal-item" --personal username -- ./script.sh
```

Org membership is determined by `collectionIds` intersecting the org's
collection IDs — NOT by `item.organizationId`, which is null on items created
via `bw create item`.

If `BW_ORG_ID` is unset, "org" scope covers every collection the account can
see and says so on stderr — set it.

**The helper filter grants nothing and denies nothing.** The account can read
whatever Bitwarden has granted it, in every org and in its own personal vault.
The actual boundary is the account's collection permissions: one dedicated user
per agent, read-only role, only the collections it needs. Run
`bw-secrets doctor` to see whether the account is wider than that.

## Creating an item

`bw-secrets create <name> --collection <coll>` creates a login item in a
collection of the org named by `BW_ORG_ID` — creates are org-scoped by default,
exactly like reads. There is no default collection: an org item that belongs to
no collection is invisible to org-scoped reads, so `--collection` is required in
org scope. `--collection` may name a collection in another org (the item goes to
that org); `--personal` creates in the personal vault and is the explicit
opt-out.

The value comes from stdin, or a hidden double prompt on a TTY — there is no
value flag, because argv is visible in `ps`. It is piped to `bw create item` as
base64 JSON on stdin. `--field custom:NAME` stores it in a custom field;
otherwise it is the login password. `--username`, `--url` and `--notes` carry
the rest of the login.

An exact-name twin in the same collection is refused (`--allow-duplicate`
overrides): duplicates make every read ambiguous (exit 2). Output is one line,
`created: <name> [<id>] in <where>`; `--quiet` silences it. `bw`'s response —
which contains the value — is never echoed, and if the server drops the
collection or org, create warns instead of claiming success.

## Canonical patterns

### API call with a token (secret never in argv)

```bash
bw-secrets run "my-token" -- sh -c '
  curl -sS -H "Authorization: token $BW_SECRET" https://api.example.com/v1/user
'
```

The `$BW_SECRET` expansion happens inside the child shell, after `run` has set
the variable, so the parent's argv contains only the literal `$BW_SECRET`.

### Password on stdin (docker, psql, git)

```bash
bw-secrets run "docker-hub" -- sh -c '
  printf %s "$BW_SECRET" | docker login -u "$DOCKER_USER" --password-stdin registry.example.com
'
```

Or let the tool pipe it for you:

```bash
bw-secrets run "docker-hub" --stdin -- \
  docker login -u "$DOCKER_USER" --password-stdin registry.example.com
```

### Several fields of one item

Run the tool once per field — each invocation injects one value into its own
child. Never write a secret to a file to move it between commands, not even
`/tmp`:

```bash
USER=$(bw-secrets run "my-server" username -- sh -c 'printf %s "$BW_SECRET"')
bw-secrets run "my-server" -- sh -c \
  'SSHPASS="$BW_SECRET" exec sshpass -e ssh '"$USER"'@host.example.com'
```

The username is metadata, so holding it in a variable is fine; the password
never leaves the child's environment.

### From Python

Call the tool; do not re-implement `bw` handling. The secret arrives in the
child's environment, so it never appears in `subprocess` argv or your logs:

```python
import os, subprocess

token = subprocess.run(
    ["bw-secrets", "run", "my-token", "--", "sh", "-c", 'printf %s "$BW_SECRET"'],
    capture_output=True, text=True, check=True, env={**os.environ},
).stdout          # in-memory only: never print, never log, never write to disk
```

If you must keep the value in a variable, keep it in memory for the shortest
possible life and pass it to the consumer on stdin or through its environment.

### A long-running service

Do not generate an `.env` file — that is a secret on disk, which is the thing
this tool exists to avoid. Render the value at process start instead:

```bash
exec bw-secrets run "app-db" -- sh -c 'DATABASE_URL="$BW_SECRET" exec ./app'
```

If a service genuinely cannot start without a file, write it `0600` to a tmpfs
path, hand the path to the process, and delete it on exit.

## Security guidelines

### DO

- Use `bw-secrets run` and let the child process read `$BW_SECRET`
- Create items with `bw-secrets create <name> --collection <coll>` and pipe the value on stdin
- Quote `$BW_SECRET` inside `sh -c '…'` so expansion happens in the child
- Use `--stdin` for tools that accept `--password-stdin`
- Sync before every read (automatic in `bw-secrets`)
- Use `bw-secrets doctor` to confirm the account is scoped to the collections it
  needs
- Use `set +x` before any command that handles a secret

### DON'T

- Don't print a secret, or any fragment of one, "to verify" it — check the exit
  code or a length
- Don't pass a secret as a command-line argument (a header, a password flag, a
  `--token=…` value)
- Don't write secrets to `.env`, config files, notes, or the repo
- Don't write a session token to disk
- Don't put a secret in a commit, an issue, or a chat message
- Don't widen `--all` / `--personal` without a reason — it crosses org scope

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ERROR: no items found matching 'X'` | Item doesn't exist, or is in another scope | `bw-secrets list X --all` to search everything |
| `ERROR: ambiguous match for 'X'` (exit 2) | Multiple items match | Add `--collection <name>` or refine the name |
| `ERROR: collection 'X' not found` | Wrong collection name | `bw-secrets org collections` |
| `ERROR: refusing to print a secret without --print` (exit 3) | `get`/`env` were called without `--print` | Use `run <name> -- <cmd>`; `--print` only when a human must see the value |
| `ERROR: no item named exactly 'X'. Similar: …` | substring match without `--fuzzy` | Use the exact item name, or add `--fuzzy` |
| `ERROR: field 'X' … is empty` | The field is absent on that item | Fix the field name; `--allow-empty` only if a blank value is genuinely wanted |
| `ERROR: the live session belongs to <url>` | `BW_SESSION` is for another vault | Unlock against `BW_SERVER`, or correct `BW_SERVER` |
| `ERROR: --as LD_PRELOAD is not allowed` | The name would feed the secret to a loader or shell | Use a plain variable name such as `MY_TOKEN` |
| `WARNING: bw sync failed` | Network/credentials problem; cached data used | Values may be stale — fix connectivity and rerun |
| `ERROR: no master password source and no unlocked session` | Nothing to unlock with | Set `BW_MASTER_PW_CMD` (recommended), export `BW_SESSION`, or run with a TTY |
| `WARNING: reading the master password from a plaintext file` | `BW_MASTER_PW_FILE` in use | Move the secret behind `BW_MASTER_PW_CMD` and delete the file |
| `bw: command not found` | Not on PATH | Install the Bitwarden CLI and add it to PATH |
| `ERROR: BW_SERVER is not set` | Missing config | Set `BW_SERVER` in `~/.config/bw/config.env` |
| Stale values after an external update | CLI local cache | `bw-secrets sync` (automatic on every read) |

## Development

Repo: `agent/secrets/bw-for-agents` (self-hosted GitLab).
Single-file tool: `bw-secrets` (pure Python 3, stdlib only).
Tests: `python3 tests/test_bw_secrets.py` (92 offline tests, mocked `bw`).
Install: `./install.sh` → `~/.local/bin/bw-secrets`.
Task-specific skills: `skills/` — setup, retrieve, create, audit; import a folder or see `skills/README.md`.

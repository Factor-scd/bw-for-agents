# bw-secrets — agent-friendly Bitwarden/Vaultwarden secrets helper

Single-file, pure-Python (stdlib only) helper for retrieving secrets from a
self-hosted Bitwarden/Vaultwarden vault. Built for **agents** (AI coding agents,
kanban workers, cron jobs) and humans alike.

Version **4.1.1** — hardened secret handling. See
[Upgrading from 3.x](#upgrading-from-3x-breaking) before you deploy.

## Why this exists

The `bw` CLI is powerful but not agent-friendly: it needs a session token,
serves a stale local cache, and fails silently on non-ASCII item names.
`bw-secrets` wraps it with:

- **Secrets that never have to touch stdout** — `run` injects the value into a
  child process (environment or stdin) and prints nothing
- **A print gate** — `get`/`env`/`org get` refuse to write a secret at all
  unless `--print` is passed. A TTY is *not* a permission: ptys are everywhere
  (tmux, `script`, `expect`, agent terminals)
- **No plaintext master password required** — plug in a command, an env var, an
  interactive prompt, or an already-unlocked session
- **Session token never on argv** — passed to `bw` through `BW_SESSION`, not
  `--session <token>` (argv shows up in `ps`; environment does not, though any
  same-uid process can read it)
- **`run` scrubs its child** — the child does not inherit `BW_SESSION`, the
  master-password source, or the password itself; only the one secret you asked
  for (`--pass-env` opts out, deliberately)
- **Auto-sync before every read** (the CLI serves a local cache)
- **Exact-name matching first** — never `bw get item <name>` (em-dash silent
  failure); the item list is fetched once and matched locally. A substring
  match needs `--fuzzy`, so a stale `api-key-OLD` cannot shadow `api-key`
- **Agent exit codes**: `0` found, `1` not found/error, `2` ambiguous match,
  `3` refused to print a secret without `--print`
- **No jq, no pexpect** — pure Python 3 stdlib
- **Org-scoped by default** — `get`/`list`/`env`/`run` search the default org's
  collections; personal-vault items require `--personal` (or `--all`)
- **Org-aware, case-insensitive collection lookup**
- **`doctor`** — audits which orgs, collections and items the account can
  actually read

## Two ways to use a secret

### 1. `run` — the default for agents: the secret is never printed

```bash
# Value available to the child as $BW_SECRET (also $MY_TOKEN here)
bw-secrets run "<item>" --as MY_TOKEN -- sh -c 'curl -s -H "Authorization: token $MY_TOKEN" https://api.example.com/v1/user'

# Value piped to the child's stdin
bw-secrets run "<item>" --stdin -- docker login -u "$USER" --password-stdin registry.example.com

# Any field, any collection
bw-secrets run "<item>" custom:API_KEY --collection Applications -- ./deploy.sh
```

`run` `exec`s the command with the secret in its environment, so nothing enters
the parent's stdout, tool output, shell history, or process listing. Quote the
`$VAR` inside a shell the child runs (`sh -c '...'`) so the expansion happens
after the value is set.

The child environment is **scrubbed** first: `BW_SESSION`, `BW_MASTER_PW_CMD`,
`BW_MASTER_PW_FILE`, `BW_SESSION_FILE`, the `BW_MASTER_PW_ENV` variable, and
`BW_SERVER` are removed, so a child cannot inherit vault-wide access or the
master password. `--pass-env` keeps them — only when the child genuinely needs
to reach the vault itself.

### 2. `get` — prints, therefore gated

```bash
bw-secrets get "<item>"          # refuses, always (exit 3) — use run
bw-secrets get "<item>" --print  # explicit opt-in, prints to stdout
```

Printing is never implicit. `get`, `env` and `org get` stop with exit `3` unless
`--print` is on the command line, whether or not stdout looks like a terminal —
a pty is easy to fake and common in agent terminals. `BW_ALLOW_PRINT=0` disables
`--print` too, for a host that must never print a secret.

## Credential sources for unlocking

No plaintext master password is required or created. `bw-secrets` resolves in
this order:

| Order | Source | Notes |
|---|---|---|
| 1 | `BW_SESSION` (already exported) | Verified against `bw status`; no unlock at all |
| 2 | `BW_SESSION_FILE` | Discouraged — a token on disk; 0600 and short-lived |
| 3 | `BW_MASTER_PW_CMD` | **Recommended**: a command that prints the password on stdout, e.g. `pass show bw/master`, `systemd-creds decrypt /etc/credstore/bw.cred -`, `secret-tool lookup service bw` |
| 4 | `BW_MASTER_PW_ENV` | Name of an env var holding the password |
| 5 | `BW_MASTER_PW_FILE` | **Deprecated.** Explicitly configured only; warns loudly that it is plaintext |
| 6 | interactive prompt | When stdin is a TTY |

`bw-secrets` never writes a session token to disk and never prints one.

`BW_MASTER_PW_CMD` is split with `shlex` and executed directly — there is no
shell, so no pipes, no `~` expansion and no `$VAR`. Wrap it yourself if you need
those (`BW_MASTER_PW_CMD='sh -c "pass show bw/master"'`). Its argv is visible in
`ps`, so never put the password itself in it.

## Recommended deployment for agents

Three defaults make this tool safe to hand to an autonomous agent. They are what
we run, and what a reviewer should ask for.

### 1. An encrypted credential at rest — no plaintext master password

`BW_MASTER_PW_FILE` is a deprecated fallback precisely because it is a plaintext
secret sitting on disk. Point `BW_MASTER_PW_CMD` at a command that decrypts a
credential instead. On Linux with systemd, the whole setup is:

```bash
# One time: encrypt the password into a user credential (never echoed, never
# written to a file in cleartext).
read -rs BW_PW
printf '%s' "$BW_PW" | systemd-creds --user encrypt --name=bw-master - \
  "$HOME/.config/bw/master.cred"
unset BW_PW
chmod 600 "$HOME/.config/bw/master.cred"
```

```bash
#!/usr/bin/env bash
# ~/.local/bin/bw-master — print the master password, nothing else
set -euo pipefail
systemd-creds --user decrypt --name=bw-master "$HOME/.config/bw/master.cred" - \
  | tr -d '\n'
```

```ini
# ~/.config/bw/config.env (chmod 600)
BW_SERVER=https://vault.example.com
BW_ORG_ID=<your-org-id>
BW_ACCOUNT_EMAIL=agent@example.com
BW_MASTER_PW_CMD=/usr/local/bin/bw-master
BW_ALLOW_PRINT=0
```

**Verify it in a bare environment before trusting it from cron** — a user
credential needs the user keyring, and an interactive shell can hide that it is
missing:

```bash
env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin bw-master | wc -c   # > 0
```

`systemd-creds` is one option, not the only one. `BW_MASTER_PW_CMD` is split
with `shlex` and executed directly, so any command that prints the password on
stdout works: `pass show bw/master`, `secret-tool lookup service bitwarden`,
`security find-generic-password -s bitwarden -w` (macOS).

If other tools on the host also unlock the vault, give them the same treatment
and delete the plaintext file — and give them one shared wrapper rather than
re-implementing the decrypt:

```bash
#!/usr/bin/env bash
# ~/.local/bin/bw-unlock — raw session token on stdout
set -euo pipefail
BW_UNLOCK_PW="$(bw-master)" exec bw unlock --passwordenv BW_UNLOCK_PW --raw
```

### 2. Printing disabled on the host

`BW_ALLOW_PRINT=0` makes `get`, `env` and `org get` fail even when `--print` is
passed. It is a guardrail against accident, not a control — the same user can
edit the config, and an environment variable overrides it — but it removes the
one flag that turns a fetched secret into transcript text. For a human who
genuinely needs to see one value:

```bash
BW_ALLOW_PRINT=1 bw-secrets get "<item>" --print
```

### 3. `run` is the only read path

Everything an agent does should route the value into a child process:

```bash
bw-secrets run "<item>" -- sh -c 'curl -sH "Authorization: token $BW_SECRET" https://api.example.com'
bw-secrets run "<item>" --stdin -- docker login -u ci --password-stdin registry.example.com
```

`run` scrubs the child environment of every `BW_*` variable first, so a child
cannot inherit the vault session, the master password, or the API key.

## Org scope is a filter, not a security boundary

`bw-secrets` searches the org named by `BW_ORG_ID` by default. That is a
**convenience filter implemented in the helper** — it is not enforced by
Bitwarden and it is not a permission. The account can still read every item
Bitwarden has granted it, including items in other orgs and in its own personal
vault. `--all` is right there on the command line.

**The boundary is the account's own permissions.** For an agent account:

1. Give each agent its **own** Bitwarden user — never a human's account.
2. Add it to the organization with a read-only role.
3. Grant it **only the collections it needs**.
4. Grant nothing else. Don't hand it org admin, and don't let it own a personal
   vault of anything that matters.

`bw-secrets doctor` reports what is actually readable, so you can see when the
account is wider than intended:

```bash
$ bw-secrets doctor
server      : https://vault.example.com
account     : agent@example.com
status      : unlocked
pw source   : BW_MASTER_PW_CMD
org filter  : <your-org-id>
allow print : yes (requires --print)

organizations visible to this account:
  Example Org [11111111-…]
  Acme        [22222222-…]

collections in Example Org:
  Infrastructure [33333333-…]

items visible : 199
outside <your-org-id> : 49
personal (no collection) : 37

WARNING: this account can read items outside BW_ORG_ID. …
```

### Setting up an org for your agent

1. **Create the agent's Bitwarden account** (a dedicated user, e.g.
   `agent-name@yourdomain.com` — never share your personal account with an
   agent): [Create a Bitwarden account](https://bitwarden.com/help/create-bitwarden-account/)
2. **Create an organization**: [Getting started with organizations](https://bitwarden.com/help/getting-started-organizations/)
3. **Invite the agent user** and give it the **User** role:
   [Manage users](https://bitwarden.com/help/managing-users/)
4. **Create collections** for the secret types it needs:
   [Create collections](https://bitwarden.com/help/create-collections/)
5. **Assign only those collections, read-only**:
   [Assign users to collections](https://bitwarden.com/help/assign-users-to-collections/)
6. **Point the tool at the org**: set `BW_ORG_ID`, then verify with
   `bw-secrets org collections` and `bw-secrets doctor`.

### Self-hosted option: Vaultwarden

[Vaultwarden](https://github.com/dani-garcia/vaultwarden) is a free, open-source,
Bitwarden-compatible server — drop-in compatible with the `bw` CLI and this tool.
Set `BW_SERVER` to your instance URL.

## Requirements

- `bw` CLI (Bitwarden CLI) on PATH
- Python 3.8+
- One credential source from the table above — no plaintext file required

## Install

```bash
./install.sh          # copies bw-secrets to ~/.local/bin/bw-secrets
```

Or manually: copy `bw-secrets` to `~/.local/bin/`, `chmod 700`.

## Configuration

Highest wins: environment variable > `~/.config/bw/config.env` (0600) > default.

| Variable | Default | Purpose |
|---|---|---|
| `BW_SERVER` | *(required)* | Vaultwarden URL |
| `BW_ORG_ID` | *(unset)* | Default org for scoped lookups (a filter, not a boundary) |
| `BW_ACCOUNT_EMAIL` | *(unset)* | Pin the expected account; a session for another account is refused |
| `BW_BIN` | `bw` | bw CLI path |
| `BW_MASTER_PW_CMD` | *(unset)* | Command printing the master password on stdout |
| `BW_MASTER_PW_ENV` | *(unset)* | Name of an env var holding the password |
| `BW_MASTER_PW_FILE` | *(unset)* | Plaintext password file — deprecated, warns |
| `BW_SESSION` | *(unset)* | Pre-unlocked session token — **environment only**, not a `config.env` key |
| `BW_SESSION_FILE` | *(unset)* | File holding a session token — discouraged |
| `BW_ALLOW_PRINT` | `1` | `0` disables `--print` entirely |

```bash
# ~/.config/bw/config.env (chmod 600)
BW_SERVER=https://vault.example.com
BW_ORG_ID=<your-org-id>
BW_MASTER_PW_CMD=pass show bw/master
```

## Agent onboarding (copy-paste prompt)

Paste the block below to any agent to configure this tool. The agent runs each
step, confirms the result, and only proceeds on success.

````text
You are configuring `bw-secrets`, an agent-friendly wrapper around the Bitwarden
CLI. Work through the steps in order, running every command and reporting the
outcome of each before moving on.

SECURITY RULES FOR THIS ENTIRE TASK
- Never print a secret value, and never print any part of one (no prefixes, no
  suffixes, no "first 6 / last 4"). Verify by exit code, by byte length, or by a
  hash — never by displaying characters.
- Never echo the master password. Do not ask the user to type it into the chat.
- Keep every credential out of argv: no secret in a command line.

STEP 1 — Install
Clone the repo to a private temp dir, run ./install.sh, then remove exactly
that dir (never a predictable /tmp path):
  d="$(mktemp -d)" && git clone <repo-url> "$d" && (cd "$d" && ./install.sh)
  rm -rf "$d"
Confirm: ~/.local/bin/bw-secrets exists, is executable, and `bw-secrets --version`
prints 4.1.1 or later.

STEP 2 — Configure
Create ~/.config/bw/config.env (chmod 600) with:
  BW_SERVER=<vault-url>
  BW_ORG_ID=<org-id>
  BW_MASTER_PW_CMD=<command that prints the master password on stdout>
Ask the user for these values if they are not already set. Do NOT ask for the
master password itself and do not create a plaintext password file; the value of
BW_MASTER_PW_CMD should be a command they already trust (pass, systemd-creds,
secret-tool, an OS keychain read).

STEP 3 — Verify the environment
Run `bw-secrets status`. Expect JSON with the serverUrl you configured. If `bw`
is not found, install the Bitwarden CLI and put it on PATH.

STEP 4 — Verify retrieval without revealing anything
Run these three, and check only exit codes and lengths:
  bw-secrets org list                                    # expect exit 0
  bw-secrets list --all | head -5                         # expect names + ids
  bw-secrets run <a-known-item> -- sh -c 'printf %s "$BW_SECRET" | wc -c'
                                                          # expect exit 0 and a
                                                          # non-zero length
Report the length only. Do not print the value, any prefix of it, or any suffix.

STEP 5 — Verify the print gate and exit codes
  bw-secrets get <a-known-item>; echo $?                  # expect 3 (refused)
  bw-secrets get "definitely-not-a-real-item-xyz"; echo $? # expect 1
  bw-secrets get "a"; echo $?                             # expect 2 (ambiguous)
  bw-secrets run <a-known-item> -- true; echo $?          # expect 0
  bw-secrets run <a-known-item> -- sh -c 'test -z "$BW_SESSION"'; echo $?
                                                          # expect 0 (scrubbed)

STEP 6 — Audit the account
Run `bw-secrets doctor` and report the orgs/collections it lists plus the
"outside <org>" and "personal" counts. If either count is non-zero, say so
plainly: the org filter is a convenience, not a security boundary, and the
account's collection permissions need narrowing.

When every step passes, report: "bw-secrets configured and verified — install OK,
retrieval OK (length-checked, no values shown), print gate OK, exit codes
0/1/2/3 OK." If a step fails, stop and report the exact error.
````

## Usage

```bash
# Use a secret without printing it (recommended)
bw-secrets run <name> [field] [--collection <name>] [--as VAR] [--stdin] \
                [--pass-env] [--fuzzy] [--allow-empty] -- <cmd...>

# Print a secret — --print is required, always
bw-secrets get <name> [field] [--collection <name>] [--print]
bw-secrets get <name> json --print

# Names: exact match by default, substring with --fuzzy
bw-secrets run api-key -- ./deploy.sh
bw-secrets run api --fuzzy -- ./deploy.sh

# Search scope (default: org only)
bw-secrets get <name> --personal   # personal vault items only
bw-secrets get <name> --all        # everything (org + personal)

# Scoped to a collection (case-insensitive)
bw-secrets run <name> --collection Infrastructure -- ./script.sh
bw-secrets org get Infrastructure <name> [field] [--print]

# List / search (metadata only — names, types, ids)
bw-secrets list [search]
bw-secrets list [search] --personal
bw-secrets org items Infrastructure [search]

# Discovery and audit
bw-secrets org list
bw-secrets org collections
bw-secrets doctor

# Environment-style output (for sourcing; gated like get)
bw-secrets env <name> [field] --print

# Maintenance
bw-secrets sync
bw-secrets status
bw-secrets unlock
bw-secrets --version
```

### Fields

| Field | Description |
|---|---|
| `password` (default) | Login password |
| `username` | Login username |
| `notes` | Item notes |
| `totp` | TOTP URI |
| `url` | First login URI |
| `custom:<name>` | Custom field by name |
| `json` | Full item JSON |
| `<dotted.path>` | Any dotted path into the item, e.g. `login.uris.0.uri` |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Found (and printed, or handed to the child process) |
| `1` | Not found / error |
| `2` | Ambiguous match (multiple items) — refine your search |
| `3` | Refused: would have printed a secret without `--print` |

## Security model

- **Secrets ALWAYS live in Bitwarden.** This tool only reads them at runtime.
- **No session token on disk, and none on argv.** The token reaches `bw`
  through `BW_SESSION` — absent from `ps`, but readable by any same-uid
  process. That is a real limit, not a boundary.
- **The server check proves the local `bw` profile, not the token.** Comparing
  `BW_SERVER` with `bw status`'s `serverUrl` catches a profile pointed at the
  wrong vault. A token minted by a different server is rejected by that server
  (401), not by this comparison.
- **`run` children get one secret, not the vault.** The session, the password
  and the password source are stripped from the child environment.
- **No plaintext master password by default.** Use `BW_MASTER_PW_CMD` or a
  live session. The file path is a deprecated, warned-about fallback.
- **The print gate exists for agent tool output.** A secret printed to a pipe is
  a secret in a transcript, and a pty is not evidence of a human. Use `run`.
  `BW_ALLOW_PRINT` is a guardrail against accident, not a control: it lives in a
  config file the same user can edit.
- **Empty fields fail.** A missing custom field or a note with no password exits
  1 instead of handing the child a blank credential (`--allow-empty` overrides).
- **Org scoping is a filter.** Bitwarden permissions are the boundary; narrow
  the account, don't trust the helper.
- **Never commit `.env` files or credentials.**

## Upgrading from 3.x (breaking)

| 3.x | 4.0 |
|---|---|
| `bw-secrets get X` printed to any stdout | Refuses without `--print`; use `run`, or add `--print` deliberately |
| `bw-secrets env X` printed `KEY=value` | Same gate; add `--print` |
| `bw-secrets unlock` printed `Session: abcd1234…` | Prints `Vault unlocked.` only |
| `BW_MASTER_PW_FILE` defaulted to `~/.config/bw/master_pw` | Unset by default; must be explicit, and warns |
| `bw … --session <token>` | `BW_SESSION` in the environment |

### From 4.1.0 to 4.1.1

| 4.1.0 | 4.1.1 |
|---|---|
| `--personal` / `--all` / the org filter were ignored by `get`/`env`/`run`/`org get` (regression) | scope is applied on every read path, not just `list` |
| a `run` child kept Bitwarden's own `BW_CLIENTID`/`BW_CLIENTSECRET`/`BW_PASSWORD` | every `BW_*` name is scrubbed by prefix; an inherited `BW_SECRET` is cleared |
| `--as GLIBC_TUNABLES` made ld.so echo the secret to stderr | loader/shell/locale families refused by prefix, not by a finite list |
| an empty `bw list` retried via `unlock()` — fatal on session-only hosts | retries reuse the same session; unlock is a last resort |
| `unlock` accepted a token `bw status` called locked | a session that is not reported unlocked is refused |

### From 4.0 to 4.1 (also breaking)

| 4.0 | 4.1 |
|---|---|
| `get` printed on a TTY without flags | `--print` is always required; a pty no longer prints |
| `run` child inherited `BW_SESSION` and the master-password source | child environment is scrubbed; `--pass-env` restores it |
| substring name matching | exact match; `--fuzzy` for substrings |
| any unlocked `BW_SESSION` accepted | server (and optional `BW_ACCOUNT_EMAIL`) must match |
| missing field → empty secret, exit 0 | exit 1 unless `--allow-empty` |

Scripts that did `$(bw-secrets get X)` should become
`bw-secrets run X -- sh -c '… "$BW_SECRET" …'`.

## Development

```bash
git clone <repo-url>
python3 tests/test_bw_secrets.py     # 67 offline tests, no vault needed
# edit bw-secrets, test against a live vault, commit, push
```

See `SKILL.md` for the agent-facing usage documentation.

## License

MIT

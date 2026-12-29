# bw-secrets

`bw-secrets` lets agents and scripts use credentials from a self-hosted
Bitwarden or [Vaultwarden](https://github.com/dani-garcia/vaultwarden) vault
without printing them, and create items in the configured organization. It wraps
the Bitwarden CLI (`bw`) in a single Python file with no third-party Python
dependencies. The default way to read a secret is `run`: hand it directly to the
process that needs it, not to a tool transcript.

**Version 4.2.0** · [Quick start](#quick-start) · [Usage](#usage) ·
[Agent onboarding](#agent-onboarding-copy-paste-prompt) ·
[Upgrading](#upgrading)

- **Inject, don't echo.** Deliver a value through a child process's environment
  or stdin. Printing requires an explicit opt-in, even on a terminal.
- **Resolve names predictably.** Sync the vault cache before item lookups, then
  match names locally. Exact matches win; substring lookup is opt-in.
- **Use the unlock source you already trust.** Reuse a live session or unlock
  from a credential helper without a plaintext master-password file.
- **Inspect access without showing values.** List items and collections, or run
  `doctor` to audit what the Bitwarden account can actually read.
- **Create org-scoped by default.** `create` places the item in a collection of
  the org named by `BW_ORG_ID` and reads the value from stdin or a hidden
  prompt — never from argv.

## Agent onboarding (copy-paste prompt)

Give this block to the agent that will install and use `bw-secrets`.

````text
Set up bw-secrets, a wrapper around the Bitwarden CLI. Work through these
steps in order and report actual results. Stop at the first blocker.

SECURITY RULES
- Never print, log, or paste a secret, master password, or session token.
  No prefixes or suffixes. Verify with exit status or a byte count only.
- Use bw-secrets run. Never use --print with get, env, or org get. Do not put
  a secret in argv, shell tracing, a config file, or a temporary file.
- Do not ask the user to send a credential in chat. If the initial Bitwarden
  CLI login is needed, have the user do it in a private terminal.

1. Install from the reviewed repository checkout with ./install.sh. Check
   that Python 3 and bw are available, ~/.local/bin is on PATH, and
   bw-secrets --version reports the version you installed (4.2.0 here).
2. Use ~/.config/bw/config.env (mode 0600). Preserve unrelated settings. Set
   BW_SERVER to the expected server, BW_ORG_ID to the intended org ID, and
   BW_ALLOW_PRINT=0. Set BW_ACCOUNT_EMAIL if you know the expected account.
   For unattended use, set BW_MASTER_PW_CMD to an existing trusted credential
   helper or use a live BW_SESSION supplied in the environment. Ask for setup
   details if missing, never for the password itself. Do not create a
   plaintext password or session file.
3. Run bw-secrets status and check that serverUrl and userEmail match the
   intended profile. This is not an unlock check. Run bw-secrets org list if
   you need to discover the org ID, then bw-secrets org collections.
4. Pick a known item with a non-empty password in the intended scope. Replace
   "Known item" with its exact name. Check retrieval and the environment scrub:
   bw-secrets run "Known item" -- python3 -c 'import os, sys; sys.exit(not os.environ.get("BW_SECRET") or "BW_SESSION" in os.environ)'
   Expect exit 0. Do not show the value or change this to an echo.
5. Run bw-secrets get "Known item" without --print. Expect exit 3 and no
   secret output. An unknown item returns 1; duplicate exact matches return
   2. Don't assume a short name is ambiguous or broaden access to force a match.
6. Run bw-secrets sync, then bw-secrets doctor. Check for stale-cache warnings,
   unexpected orgs or collections, and nonzero outside-org or personal counts.
   The org filter is not a boundary; narrow the account's Bitwarden permissions
   if it has access it doesn't need.

Report installation, profile, retrieval, print-gate result, and access-audit
findings. Do not claim you tested an exit code you didn't observe.
````

## Quick start

**Requirements:** Python 3.8+, the [Bitwarden CLI](https://bitwarden.com/help/cli/)
on `PATH` (or set `BW_BIN`), and a Bitwarden account with access to the item.
The installer uses Bash.

1. **Install** from a reviewed checkout. The installer copies the tool to
   `~/.local/bin/bw-secrets`, runs the offline suite when present, and creates
   a config template if none exists.

   ```bash
   git clone https://github.com/Factor-scd/bw-for-agents.git
   cd bw-for-agents
   ./install.sh
   export PATH="$HOME/.local/bin:$PATH"
   bw-secrets --version
   ```

2. **Point `bw` at your server and sign in.** On a fresh CLI profile, run the
   following with your own URL. Sign in directly with the CLI, not in an agent
   chat. If the profile is already signed in to the intended server and
   account, skip these commands.

   ```bash
   bw config server https://vault.example.com
   bw login
   ```

3. **Edit `~/.config/bw/config.env`** (mode `0600`). Use the same server URL
   as the `bw` profile. Set a default org to narrow lookups and disable printing
   on agent hosts. For a first interactive run, omit the password source to get
   a TTY prompt. For unattended use, [configure an unlock source](#recommended-deployment-for-agents).

   ```dotenv
   BW_SERVER=https://vault.example.com
   BW_ORG_ID=<your-org-id>
   BW_ACCOUNT_EMAIL=agent@example.com
   BW_ALLOW_PRINT=0
   ```

   `BW_ORG_ID` and `BW_ACCOUNT_EMAIL` are optional; replace the examples or omit
   them. If you don't know the org ID, run `bw-secrets org list` to find it.

4. **Try a known item.** Replace `Deploy token` with its exact name. This checks
   that its password field is available without displaying it. In a real job,
   replace the Python check with the command that needs the secret.

   ```bash
   bw-secrets list Deploy
   bw-secrets run "Deploy token" -- python3 -c 'import os, sys; sys.exit(not os.environ.get("BW_SECRET"))'
   ```

   If you only use the personal vault, add `--personal` to both commands.

## Usage

Every read is scoped to the org named by `BW_ORG_ID` unless you pass
`--collection`, `--personal`, or `--all`. The examples assume that org is set.

### Deliver a secret to a command

```bash
# The child shell expands $BW_SECRET itself, so the value never enters argv
bw-secrets run "Deploy token" -- sh -c 'curl -sS -H "Authorization: token $BW_SECRET" https://api.example.com/v1/user'

# Name the variable the program expects (BW_SECRET is set too)
bw-secrets run "Deploy token" --as DEPLOY_TOKEN -- ./deploy.sh

# Hand the value over on stdin for tools that support --password-stdin
bw-secrets run "Registry password" --stdin -- docker login -u ci --password-stdin registry.example.com

# Another field, a custom field, and a specific collection
bw-secrets run "Server" custom:SSH_PASS --collection Infrastructure -- ./script.sh
```

`run` exits with the child's status, and the child inherits neither `BW_SESSION`
nor the master-password source. With `--stdin` the value arrives with a trailing
newline. Never build a secret into an option or header argument yourself — that
puts it in `ps` output.

### Capture a non-secret field

Usernames, URLs, and notes are metadata, so holding one in a shell variable is
fine:

```bash
USER=$(bw-secrets run "My server" username -- sh -c 'printf %s "$BW_SECRET"')
```

A password stays in the child's environment or on its stdin — not in a variable,
a file, or a command line.

### Discover items and audit access

```bash
bw-secrets list                      # names, types, IDs in the configured org scope
bw-secrets list deploy --all         # case-insensitive substring search, every scope
bw-secrets org list                  # organizations and IDs (to find BW_ORG_ID)
bw-secrets org collections           # collections in the configured org
bw-secrets org items Infrastructure  # item metadata for one collection
bw-secrets doctor                    # what this account can actually read
```

### Create an item

`create` is org-scoped by default, same as the read path: the item goes into a
collection of the org named by `BW_ORG_ID` (an org item that sits in no
collection is invisible to org-scoped reads, so `--collection` is required
there). `--collection` picks the collection — and its org, even if that isn't
`BW_ORG_ID`; `--personal` creates in the personal vault instead. The value comes
from stdin or a hidden TTY prompt; there is no `--value` flag on purpose.

```bash
# Login item in a collection of the configured org
printf '%s' "$NEW_TOKEN" | bw-secrets create "Deploy token" --collection Infrastructure \
  --username ci --url https://deploy.example

# Store the value in a custom field instead of the login password
bw-secrets create "API key" --collection Infrastructure --field custom:API_KEY < key.txt

# Personal vault — the explicit opt-out
bw-secrets create "Home router" --personal --username admin
```

`create` prints only `created: <name> [<id>] in <collection>`; `bw`'s response
(which contains the value) is never echoed, and failures are scrubbed of it. An
exact-name twin in the same place is refused — it would make reads ambiguous
(exit 2) — unless you pass `--allow-duplicate`. If the server returns the item
without the requested collection or org, `create` warns rather than pretending
it worked.

### Use a personal-vault item

```bash
bw-secrets run "Home router" --personal -- ./script.sh
```

`--all` removes the scope filter entirely. Neither flag changes what Bitwarden
lets the account read.

### Print a value for a human

`--print` is always required, and `BW_ALLOW_PRINT=0` disables it outright. When
a person genuinely needs the value:

```bash
bw-secrets get "Deploy token" --print
bw-secrets env "Deploy token" --print     # prints DEPLOY_TOKEN=...
bw-secrets get "Deploy token" json --print
```

Keep this out of agent transcripts and logs; programmatic readers use `run`.

### From Python

Call the tool as a child process and keep the value in memory:

```python
import os, subprocess

token = subprocess.run(
    ["bw-secrets", "run", "my-token", "--", "sh", "-c", 'printf %s "$BW_SECRET"'],
    capture_output=True, text=True, check=True, env={**os.environ},
).stdout
```

Never print, log, or write the result to disk.

## Security model

**Keep secrets in Bitwarden and use `run` at runtime.** By default, `run` removes
all inherited `BW_*` variables, including `BW_SESSION`, Bitwarden login
credentials, and any old `BW_SECRET`. It also removes the variable named by
`BW_MASTER_PW_ENV`. It then supplies the selected value as `BW_SECRET` (plus any
`--as` alias) or on stdin. `--pass-env` explicitly skips the scrub.

- **The child is trusted, not sandboxed.** `run` doesn't print the secret, but
  the child can print, log, persist, or pass it on. Use a program that reads it
  from stdin or its environment. Expanding it in a shell into a command option
  or header argument still puts the value in that command's argv. Don't trace
  secret-handling commands, write secrets to `.env` files, or paste them into
  chat. Verify with a successful consumer call or a byte count, never a prefix
  or suffix.
- **A TTY is not permission.** `get`, `env`, and `org get` require `--print` to
  write a resolved value. `BW_ALLOW_PRINT=0` also blocks explicit printing.
  This is an accident guardrail, not a policy boundary: the same user can
  change the file or override it in the environment.
- **Session handling stays out of argv.** The wrapper sends the token to `bw`
  through `BW_SESSION`; it doesn't print or persist it. Environments may still
  be readable by same-user or privileged processes. `BW_SESSION_FILE` reads an
  existing file only if explicitly configured and is discouraged.
- **The server check validates the local profile, not the token's origin.**
  `bw status` must report an unlocked session and a `serverUrl` matching
  `BW_SERVER` (ignoring trailing slashes). When `BW_ACCOUNT_EMAIL` is set, a
  reported `userEmail` that differs case-insensitively is refused. A missing
  `userEmail` is not rejected by this check.
- **Organization scope is a filter, not an authorization boundary.** `--all`
  can see every item the account can read, including other organizations and
  its personal vault. The account's Bitwarden permissions define the boundary.
- **Creating never leaks the value either.** `create` takes the secret from stdin
  or a hidden prompt — there is no flag for it — and pipes the base64-encoded
  item to `bw create item` on stdin, so the value never appears in `ps`. `create`
  is org-scoped like reads (`BW_ORG_ID`; `--collection` required, `--personal` to
  opt out), refuses an exact-name twin in the same place, and prints only
  `created: <name> [<id>] in <where>` — never `bw`'s response, which contains
  the value. `bw`'s own error text is scrubbed of the value before it is shown.

## Recommended deployment for agents

1. **Give each agent a dedicated, non-admin Bitwarden user.** Grant read-only
   access only to the [collections it needs](https://bitwarden.com/help/assign-users-to-collections/).
   Don't share a human account or keep unrelated secrets in the agent's vault.
2. **Configure unattended unlock without a plaintext file.** Use a trusted
   `BW_MASTER_PW_CMD` backed by an encrypted store or OS keychain. Alternatively,
   supply a live `BW_SESSION` to the process without saving it to disk.
3. **Set `BW_ALLOW_PRINT=0` and use `run` in jobs and scripts.** A human can
   override the setting for one invocation with `BW_ALLOW_PRINT=1` and
   `--print`, but agents should not do so.
4. **Audit from the actual runtime environment.** Run `bw-secrets sync`, then
   `bw-secrets doctor`. Review the visible orgs, the configured org's collections,
   and the `outside <org-id>` and `personal (no collection)` counts. Narrow
   permissions if the account can read items it doesn't need. Test a known item
   with `run` from the service or scheduler's environment, not just your shell.

### Example: an encrypted master credential on Linux

With a version of `systemd-creds` that supports `--user`, run this once in Bash
as the same user that will run the jobs. Enter the password at the local prompt;
only the encrypted credential is written to disk.

```bash
(
  set +x
  set -euo pipefail
  umask 077
  mkdir -p "$HOME/.config/bw"
  unset bw_pw
  read -rsp 'Bitwarden master password: ' bw_pw
  printf '\n' >&2
  printf '%s' "$bw_pw" | systemd-creds --user --name=bw-master encrypt - "$HOME/.config/bw/master.cred"
  chmod 600 "$HOME/.config/bw/master.cred"
)
```

Set `BW_MASTER_PW_CMD` in `config.env`, using the credential's **absolute path**:

```dotenv
BW_MASTER_PW_CMD=systemd-creds --user --name=bw-master decrypt /home/your-user/.config/bw/master.cred -
```

`bw-secrets` captures the helper's stdout. Don't run the decrypt command on
its own in a logged terminal. Verify with `bw-secrets run` in the job's actual
context: user-scoped decryption or a keychain that works interactively may not
be available to a scheduler. `pass show bw/master` is another example if that
entry is already in your password store.

## Command reference

The syntax below omits the `bw-secrets` prefix. Put lookup options after the
item name and, for `run`, before the required `--` separator.

| Command | What it does |
|---|---|
| `run <name> [field] [options] -- <command> [args...]` | Inject the chosen value without printing it. Default field: `password`. |
| `get <name> [field] [options] --print` | Print one field or, with `--json`, the full item. Human opt-in only. |
| `env <name> [field] [options] --print` | Print `KEY=value`. `KEY` comes from the uppercased item name with non-`A–Z`, non-digit, non-underscore characters replaced by `_`. The output isn't shell-escaped; don't source it. |
| `create <name> [--collection <name>] [--personal] [--username <user>] [--url <url>] [--notes <text>] [--field password\|custom:<name>] [--allow-duplicate] [--quiet]` | Create a login item; value from stdin or a hidden prompt. Org-scoped by default: needs `--collection` in `BW_ORG_ID`; `--personal` opts out. Prints `created: <name> [<id>] in <where>`. |
| `list [search] [--collection <name>] [--personal or --all]` | List names, types, and IDs; optional case-insensitive substring search. |
| `org list` | List visible organizations and their IDs. |
| `org collections [org-id]` | List collections in the specified org or `BW_ORG_ID` if omitted. |
| `org items <collection> [search]` | List metadata for items in a named collection; same substring search as `list`. |
| `org get <collection> <name> [field] [--json] [--quiet] [--allow-empty] --print` | Print a field from a named collection. Exact item-name matching only. |
| `doctor [--no-unlock]` | Audit the profile, visible orgs, configured org's collections, and item counts from the local cache. With `--no-unlock`, skip inventory unless an exported `BW_SESSION` is already valid. |
| `sync` | Refresh the local vault cache. A nonzero exit from `bw sync` warns that cached values may be stale; it doesn't by itself make the wrapper fail. |
| `status` | Show `bw status` output without unlocking. |
| `unlock` | Check that a session can be reused or obtained. Prints only a confirmation on success; it doesn't export a session to your shell. |
| `--help`, `--version` | Show CLI help or the installed version (`4.2.0` for this release). |

### Match, select, and deliver a value

- **Match a name:** `run`, `get`, and `env` match case-insensitive exact names
  first. Use `--fuzzy` for substring fallback. Ambiguous matches fail rather
  than picking the first item.
- **Choose a scope:** with `BW_ORG_ID` set, the default org filter matches by
  membership in that org's collections, not by the item's `organizationId`.
  If `BW_ORG_ID` is unset, it matches all visible collections and warns. If the
  collection list is empty, it falls back to items that have collection IDs.
  `--personal` selects items with no collection IDs; `--all` removes the filter.
- **Choose a collection:** `--collection <name>` on `run`, `get`, `env`, or
  `list` takes precedence over scope flags. Collection matching is
  case-insensitive and prefers the configured org if names collide. An explicit
  collection can be outside that org.
- **Choose a field:** `password` (default), `username`, `notes`, `totp` (stored
  value, not a generated code), `url` (first login URI), `custom:<name>`
  (case-sensitive), `json` (full item), or a dotted path such as
  `login.uris.0.uri`. Use a text field for `run`. `--json` on `get`, `env`,
  or `org get` selects the full item; `env` still prefixes it with `KEY=`.
- **Control output:** missing or empty fields fail unless `--allow-empty` is
  passed. `--quiet` hides the resolved item-name message on stderr, not errors
  or warnings. `run --as VAR` also sets an application variable such as
  `DEPLOY_TOKEN`; vault, loader, and shell-sensitive names are rejected.
  `run --stdin` passes the value plus a newline on stdin instead of setting
  either secret variable.

```bash
# The script reads DEPLOY_TOKEN or BW_SECRET from its own environment.
bw-secrets run "Deploy token" custom:API_KEY --collection Releases --as DEPLOY_TOKEN -- ./deploy.sh

# Check that a stdin consumer received a non-empty value; print nothing.
bw-secrets run "Registry password" --stdin -- \
  python3 -c 'import sys; sys.exit(not sys.stdin.buffer.read().rstrip(b"\n"))'
```

### Exit codes

| Code | Meaning for the wrapper |
|---|---|
| `0` | Success. A metadata list can succeed with no matches. |
| `1` | Lookup, configuration, or execution error; also used for a missing item or empty field. |
| `2` | More than one item matched. Use the exact name or narrow the collection. |
| `3` | A resolved value was refused because `--print` was absent or printing was disabled. Lookup errors can occur before the print gate. |

Once `run` starts the command, its exit status is the command's status, so
codes can overlap with wrapper errors. In stdin mode, a signal exit maps to
`128 + signal number`.

## Configuration reference

Precedence: **non-empty environment value → `~/.config/bw/config.env` → built-in
fallback**. The file is parsed as `KEY=value`, not sourced as a shell script.
Keep it at `0600`: it can name executables, and the wrapper warns on loose
permissions when acquiring a session.

| Variable | Default | Meaning |
|---|---|---|
| `BW_SERVER` | Unset; required for session-backed reads | Expected URL of the self-hosted vault. Configure the actual `bw` profile separately. |
| `BW_ORG_ID` | Unset | Default organization ID used for filtering. |
| `BW_ACCOUNT_EMAIL` | Unset | Expected email for the local `bw` profile, if reported. |
| `BW_BIN` | `bw` | Bitwarden CLI executable name or path. |
| `BW_SESSION` | Unset | Existing session token. **Environment only**; not a config-file key. |
| `BW_SESSION_FILE` | Unset | File containing an existing session token. Discouraged. |
| `BW_MASTER_PW_CMD` | Unset | Trusted command that writes the master password to stdout. |
| `BW_MASTER_PW_ENV` | Unset | Name of an environment variable containing the master password. |
| `BW_MASTER_PW_FILE` | Unset | Explicit path to a plaintext password file; deprecated and warns. |
| `BW_ALLOW_PRINT` | `1` | Printing still requires `--print`. Set `0`, `false`, `no`, or `off` (case-insensitive) to disable it; use `0` so `doctor` also reports it as disabled. |

For session-backed commands, the tool first tries a valid `BW_SESSION` and then
`BW_SESSION_FILE`. If neither supplies an unlocked session, it uses the first
configured password source: `BW_MASTER_PW_CMD`, `BW_MASTER_PW_ENV`, then
`BW_MASTER_PW_FILE`. If none is set, it prompts only when stdin is a TTY.
Keep any explicitly configured password or session file at `0600`; symbolic
links at either file path are refused.

`BW_MASTER_PW_CMD` is split with `shlex` and executed directly. There is no
shell expansion of `$VAR` or `~`, and no pipes or redirects. Use a dedicated
helper script if you need shell logic. Keep the password itself out of any
command arguments, and make sure the helper never logs it to stderr.

## Upgrading

| From | What to change or verify |
|---|---|
| **3.x** | Replace stdout or `$(bw-secrets get …)` workflows with `run` and a consumer that reads its environment or stdin. `unlock` no longer shows a token fragment, and the wrapper sends sessions to `bw` via `BW_SESSION`, not argv. Migrate `~/.config/bw/master_pw` to a trusted password command, verify retrieval, then remove the old plaintext file; v4 no longer uses it by default. |
| **4.0.x** | A TTY no longer bypasses the print gate. Use exact names or opt into `--fuzzy`; handle empty-field errors or intentionally pass `--allow-empty`. Check `BW_SERVER` and the optional account pin. `run` scrubs vault variables; only trusted children that need the original environment should use `--pass-env`. |
| **4.1.0** | 4.1.1 restores default org, `--personal`, and `--all` filtering on `get`, `env`, and `run` when no explicit collection is selected. `run` now drops all inherited `BW_*` variables by prefix and rejects more sensitive `--as` names. Unparseable list output is retried using the same session first, and newly unlocked sessions must be reported as unlocked by `bw`. |
| **4.1.1** | 4.2.0 adds `create` (org-scoped by default; value from stdin or a hidden prompt). No breaking changes to existing commands. |

## Development and license

```bash
python3 tests/test_bw_secrets.py
```

The suite runs **92 offline tests** with mocked `bw`; no live vault is needed.
See [SKILL.md](SKILL.md) for the agent-facing usage guide, and
[skills/](skills/README.md) for task-specific skills (setup, retrieve, create,
audit) that an agent can import one by one. [MIT License](LICENSE).
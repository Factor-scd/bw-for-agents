---
name: bw-secrets-retrieve
description: Use when delivering a vault secret to a command without displaying it.
version: 4.2.0
---

# Retrieve with bw-secrets 4.2.0

## Security first

- Use `run` by default; never print secrets or pass them as command arguments.
- `get`, `env`, and `org get` always require `--print`, even on a TTY;
  `BW_ALLOW_PRINT=0` blocks printing even with the flag. Agents must not print.
- Never print a prefix or suffix to verify a secret; use exit status, byte
  length or a hash. Do not enable shell tracing or log the child environment.
- Org scope is a filter, not a security boundary. Creates default to org scope.
- `run` does not itself print the value, but the child can print, log or save
  it. Trust and inspect the consumer; environment values are not a sandbox.

## Deliver to a consumer

```sh
# Child reads BW_SECRET; no secret appears in command arguments.
bw-secrets run "Example token" -- sh -c 'test -n "$BW_SECRET"'
# Child expects a specific application environment variable.
bw-secrets run "Example token" --as APP_TOKEN -- ./consumer
# A stdin consumer receives the value plus a newline.
bw-secrets run "Registry password" --stdin -- \
  docker login -u example --password-stdin registry.example.com
# A long-running service reads its secret at startup; no .env file.
exec bw-secrets run "Example database" --as DATABASE_URL -- ./app
```

`--` is mandatory. `--as` adds the alias alongside `BW_SECRET`; sensitive
vault, shell, loader and related names are rejected. With `--stdin`, neither
secret variable is set by the wrapper. By default inherited `BW_*` variables
and the named master-password environment variable are scrubbed from the child;
`--pass-env` explicitly opts out. Never expand a secret into a child program's
arguments: expanding inside `sh -c` does not make argv safe.

## Invoke from Python

Run the real consumer directly; it receives the variable without Python
capturing or displaying the value:

```python
import subprocess
subprocess.run(["bw-secrets", "run", "Example token", "--as", "APP_TOKEN",
                "--", "./consumer"], check=True)
```

## Select the right value

- The default field is `password`. Other fields: `username`, `notes`, `totp`
  (stored value, not a generated code), `url` (first URI), `custom:NAME`
  (case-sensitive), `json`, or a dotted path such as `login.uris.0.uri`.
- Empty fields fail unless `--allow-empty` is explicitly intended.
- Exact names match case-insensitively; `--fuzzy` opts into substring fallback.
- Set `BW_ORG_ID` for the default collection-based org filter. If unset, org
  scope covers all visible collections with a warning. If the collection list
  is empty, the org filter falls back to items having collection IDs.
- Use `--personal` for items without collection IDs, `--all` for all accessible
  items, or `--collection Infrastructure` to select that collection directly.
  Explicit collection selection overrides scope and can select another org;
  matching collection names prefer the configured org.
- A lookup syncs first; a failed sync warns and may use stale cached data.

## Interpret results

Wrapper codes: `0` success; `1` missing item, empty field or other error;
`2` ambiguous; `3` print refused. Lookup can fail before the print gate.
Once `run` starts the child, the child's exit status is returned, so these
codes can overlap; stdin-mode signal exits map to 128 plus the signal number.
`env` output is not shell-escaped; never source it. For setup or diagnosis,
see `bw-secrets-setup` and `bw-secrets-audit-and-troubleshoot`.

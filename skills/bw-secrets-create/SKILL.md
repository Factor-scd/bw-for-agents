---
name: bw-secrets-create
description: Use when creating a vault item from protected input with bw-secrets.
version: 4.2.0
---

# Create items with bw-secrets 4.2.0

## Protect the value

- Never print a secret or put it on a command line, in chat, logs, or a file.
- For reads, use `run` by default. `get`, `env`, and `org get` always require
  `--print`; `BW_ALLOW_PRINT=0` blocks it even when requested.
- Never verify with a prefix or suffix; use an exit status, byte length, or
  hash. Disable shell tracing before handling secrets.
- Org scope is a filter, not a security boundary; actual account permissions
  control access. Creation is org-scoped by default.

## Choose placement before writing

1. Set `BW_ORG_ID` to the intended default organization and inspect collections:

   ```sh
   bw-secrets org list
   bw-secrets org collections
   bw-secrets org items Infrastructure
   ```

2. Select a collection; an org item needs one. `--collection` may select a
   collection in another accessible org; its org becomes the destination.
   Matching names are case-insensitive and prefer the configured org when
   names collide. Inspect placement before creating.
3. Use `--personal` only for an intentional personal-vault item. It conflicts
   with `--collection`. If `BW_ORG_ID` is unset, an explicit collection or
   `--personal` is required; with an org configured, a collection is still
   required unless opting into personal.

## Supply the value without argv

For interactive input, run in a private TTY and enter the value twice at the
hidden prompts; do not paste it into agent chat:

```sh
bw-secrets create "Example token" --collection Infrastructure --username example
```

For a trusted producer, pipe its stdout directly into create:

```sh
./trusted-secret-producer | bw-secrets create "Example key" \
  --collection Infrastructure --field custom:API_KEY
```

There is no value flag. The default field is login `password`;
`--field custom:NAME` stores the value in a hidden custom field. Optional
`--username`, `--url`, and `--notes` are metadata arguments: do not put
secrets in them. Create constructs a login item and sends its encoded payload
to `bw create item` on stdin, not argv. Piped input loses one trailing newline
(or CRLF); empty input is rejected. A mismatched TTY confirmation creates nothing.

## Handle duplicates and verify

- An exact name match, case-insensitive, in the same collection or personal
  vault is refused. `--allow-duplicate` overrides this deliberately, but may
  make later reads ambiguous (exit 2). An identical name elsewhere is allowed.
- Success normally prints `created: <name> [<id>] in <where>`; `--quiet`
  suppresses that line. The server response containing the value is not shown.
- The tool warns if returned metadata explicitly shows the requested collection
  was dropped or a different org was returned. Missing or unparsable response
  metadata cannot prove placement; a warning does not itself make create fail.
- Inspect with `bw-secrets org items Infrastructure`, then use `run` and a
  trusted consumer to check the value without disclosure. A failed sync can
  leave cached metadata stale; investigate rather than blindly recreating.

See `bw-secrets-retrieve` and `bw-secrets-audit-and-troubleshoot`.

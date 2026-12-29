---
name: bw-secrets-audit-and-troubleshoot
description: Use when auditing vault access or troubleshooting bw-secrets errors.
version: 4.2.0
---

# Audit and troubleshoot bw-secrets 4.2.0

## Keep the audit safe

- Never print secrets or put them on a command line; use `run` for reads.
- `get`, `env`, and `org get` always require `--print`; `BW_ALLOW_PRINT=0`
  disables printing even with the flag. Do not enable it for an agent.
- Never print a secret prefix or suffix to verify it; use exit code, byte length,
  or a hash. Inspect consumers for logs and disable shell tracing.
- Org scope is a convenience filter, not a security boundary. Bitwarden account
  permissions are the boundary; creates are org-scoped by default.

## Audit visible metadata

```sh
bw-secrets status
bw-secrets sync
bw-secrets doctor
bw-secrets org list
bw-secrets org collections
bw-secrets org items Infrastructure
bw-secrets list example
bw-secrets list example --all
```

`status` reports the local profile without unlocking. `doctor` reports the
profile, password-source type, visible orgs and collections, and item counts;
review outside-org and personal counts, then narrow account permissions if
needed. `doctor` inventories the local cache, so sync first and heed warnings.
`doctor --no-unlock` skips inventory unless an exported `BW_SESSION` is valid.
`org collections` uses `BW_ORG_ID` unless given an org ID. `list` and `org
items` expose item names, types and IDs, not values; treat metadata as sensitive.
A successful empty list does not prove an item exists or is accessible.

Org reads normally filter by intersection of item collection IDs and the
configured org's collections, not by `organizationId`. With `BW_ORG_ID`
unset, org scope covers visible collections and warns. If the collection list
is empty, filtering falls back to items with collection IDs. `--personal`
selects items without collection IDs; `--all` selects everything the account
can access. Explicit `--collection` overrides scope and can select a different
org. `doctor` reveals exposure; it does not enforce permissions.

## Resolve common errors

| Symptom | Action |
|---|---|
| `no items found matching` | Check exact spelling, collection and scope; search metadata with `list example --all`. |
| `no item named exactly` | Use the exact name, or deliberately add `--fuzzy` to `run`, `get`, or `env`. |
| `ambiguous match` (2) | Narrow with `--collection` or choose a unique exact name. |
| `collection ... not found` | Check `bw-secrets org collections` and the account's permissions. |
| `field ... is empty` | Check item shape and field; use `--allow-empty` only if intentional. |
| `refusing to print` (3) | Use `run`; `BW_ALLOW_PRINT=0` also blocks an explicit `--print`. |
| `BW_SERVER is not set` or live server/account mismatch | Correct config or the signed-in `bw` profile; check `status`. |
| `no master password source and no unlocked session` | Configure trusted `BW_MASTER_PW_CMD`, supply a valid session, or use a private TTY prompt. |
| `an org item must belong to a collection` | Supply `--collection`, or choose `--personal` deliberately. |
| `bw sync failed` | Fix connectivity or credentials and retry; cached data may be stale. |
| Command not found | Install `bw` or configure `BW_BIN`; ensure `bw-secrets` is on PATH. |

Wrapper exit `0` means success, `1` error or missing item, `2` ambiguous, and
`3` refused print. After `run` starts its child, the child status is returned
and can overlap these codes. A lookup error can occur before the print gate.
See `bw-secrets-setup`, `bw-secrets-retrieve`, and `bw-secrets-create`.

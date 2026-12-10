#!/usr/bin/env bash
# install.sh — install bw-secrets to ~/.local/bin
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="${SRC_DIR}/bw-secrets"
DEST="${HOME}/.local/bin/bw-secrets"
CONFIG_DIR="${HOME}/.config/bw"
CONFIG="${CONFIG_DIR}/config.env"

mkdir -p "${HOME}/.local/bin"
install -m 700 "${SRC}" "${DEST}"
echo "Installed bw-secrets → ${DEST}"

# Offline tests, if the repo checkout includes them. Log goes to a private
# mktemp file, never a predictable /tmp path (symlink clobbering).
if [[ -f "${SRC_DIR}/tests/test_bw_secrets.py" ]]; then
  TESTLOG="$(mktemp "${TMPDIR:-/tmp}/bw-secrets-tests.XXXXXX")" || TESTLOG=""
  if [[ -n "${TESTLOG}" ]]; then
    trap 'rm -f "${TESTLOG}"' EXIT
    if python3 "${SRC_DIR}/tests/test_bw_secrets.py" >"${TESTLOG}" 2>&1; then
      echo "Tests: $(grep -oE 'Ran [0-9]+ tests' "${TESTLOG}" | tail -1) — OK"
      trap - EXIT
      rm -f "${TESTLOG}"
    else
      trap - EXIT
      echo "WARNING: offline tests failed — log kept at ${TESTLOG}" >&2
      TEST_FAILED=1
    fi
  else
    echo "WARNING: could not create a temp file; skipping the offline tests" >&2
  fi
fi

# Ensure ~/.local/bin is on PATH
case ":${PATH}:" in
  *":${HOME}/.local/bin:"*) ;;
  *) echo "NOTE: add ${HOME}/.local/bin to your PATH" ;;
esac

# Config template. No plaintext master password path: unlocking prefers
# BW_MASTER_PW_CMD (a command that prints the password), then an env var, then
# an interactive prompt, then an already-exported BW_SESSION.
mkdir -p "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"
if [[ ! -f "${CONFIG}" ]]; then
  cat > "${CONFIG}" <<'EOF'
# bw-secrets configuration (chmod 600)
# BW_SERVER and BW_ORG_ID are required — set them to your vault.
# BW_SERVER=https://vault.example.com
# BW_ORG_ID=<your-org-id>
# BW_ACCOUNT_EMAIL=agent@example.com   # optional pin: refuse a session for
#                                      # a different account
#
# How to unlock. Pick ONE (no plaintext password file is needed):
# BW_MASTER_PW_CMD is run directly (no shell) and its command line is visible
# in `ps` — never put the password itself in it, point it at pass/secret-tool/
# systemd-creds.
# BW_MASTER_PW_CMD=pass show bw/master
# BW_MASTER_PW_CMD=systemd-creds decrypt /etc/credstore/bw.cred -
# BW_MASTER_PW_ENV=BW_MASTER_PW
# A pre-exported BW_SESSION skips unlocking entirely.
#
# Secret printing always needs an explicit --print. Lock it off entirely
# (even --print) on agent hosts:
#   BW_ALLOW_PRINT=0
EOF
  chmod 600 "${CONFIG}"
  echo "Created config template → ${CONFIG}"
fi

# Flag a leftover plaintext master password from 3.x.
LEGACY="${CONFIG_DIR}/master_pw"
if [[ -f "${LEGACY}" ]]; then
  echo
  echo "WARNING: ${LEGACY} exists — that is a plaintext master password from v3."
  echo "         Move the secret behind BW_MASTER_PW_CMD, verify it works, then"
  echo "         shred -u ${LEGACY}"
fi

echo
echo "Next: set BW_SERVER, BW_ORG_ID and BW_MASTER_PW_CMD in ${CONFIG}"
echo "Then: bw-secrets doctor"
# The install itself is done; a failed smoke test must still fail the run.
exit "${TEST_FAILED:-0}"

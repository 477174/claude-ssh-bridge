#!/bin/sh
# Install the csb CLI with uv from a git repository.
# Usage: CSB_OWNER=<github-owner> sh install.sh
# Never pipes or prints secrets. Requires: python>=3.12, uv, ssh. cloudflared is optional (needed for tunnel.provider=cloudflare).
set -eu

OWNER="${CSB_OWNER:-}"
REPO="${CSB_REPO:-claude-ssh-bridge}"
REF="${CSB_REF:-main}"

if [ -z "$OWNER" ]; then
  echo "error: set CSB_OWNER to the GitHub owner of the repository, e.g. CSB_OWNER=<owner> sh install.sh" >&2
  exit 2
fi

fail=0

if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
  echo "ok: python3 >= 3.12"
else
  echo "missing: python3 >= 3.12 (install from your OS package manager or https://www.python.org/downloads/)" >&2
  fail=1
fi

if command -v uv >/dev/null 2>&1; then
  echo "ok: uv"
else
  echo "missing: uv — install per https://docs.astral.sh/uv/getting-started/installation/ then re-run" >&2
  fail=1
fi

if command -v ssh >/dev/null 2>&1; then
  echo "ok: ssh"
else
  echo "missing: ssh (OpenSSH client)" >&2
  fail=1
fi

if command -v cloudflared >/dev/null 2>&1; then
  echo "ok: cloudflared"
else
  echo "warn: cloudflared not found; required only for tunnel.provider=\"cloudflare\" — see docs/SETUP.md" >&2
fi

if [ "$fail" -ne 0 ]; then
  echo "aborted: fix the missing prerequisites above" >&2
  exit 1
fi

uv tool install --force "git+https://github.com/${OWNER}/${REPO}@${REF}"

echo "installed. next: csb init  (see docs/SETUP.md)"

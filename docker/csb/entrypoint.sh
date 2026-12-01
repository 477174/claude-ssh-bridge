#!/bin/sh
# Bridge container: generate bridge key, publish pubkey to sshd-target, pin its host key, render config, serve (restart loop
# so `csb off|on` and the panic-lock scenarios can restart the server without killing the container).
set -eu
CFG_DIR="$XDG_CONFIG_HOME/csb"; CFG="$CFG_DIR/config.toml"
PROFILE="${CSB_E2E_PROFILE:-oidc}"
case "$PROFILE" in oidc) CFG_SRC=config.toml ;; builtin) CFG_SRC=config.builtin.toml ;; *) echo "bad CSB_E2E_PROFILE" >&2; exit 1 ;; esac
as_csb() { setpriv --reuid=csb --regid=csb --init-groups "$@"; }
mkdir -p "$CFG_DIR" "$XDG_STATE_HOME/csb/ssh" "$XDG_STATE_HOME/csb/tickets" "$XDG_RUNTIME_DIR/csb" /data/ctl
chown -R csb: "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"; chmod 0700 "$XDG_RUNTIME_DIR" "$XDG_STATE_HOME/csb/tickets"; chmod 1777 /data/ctl
# config: owner root (admin), group csb, 0640 — service user cannot write it (S16)
echo '# placeholder' > "$CFG"; chown root:csb "$CFG_DIR"; chmod 0750 "$CFG_DIR"
KEY="$XDG_STATE_HOME/csb/ssh/id_ed25519"
ALIASES="web-1 web-strict web-inline web-badegress"
if [ ! -f /data/.provisioned ]; then
  # first start only: plaintext secrets are created here, then migrated into the vault (and shredded) below
  [ -f "$KEY" ] || as_csb ssh-keygen -q -t ed25519 -N '' -C 'csb-bridge@e2e' -f "$KEY"
  for a in $ALIASES; do
    f="$XDG_STATE_HOME/csb/tickets/$a.key"
    python -c 'import secrets; print(secrets.token_hex(32))' > "$f"; chown csb: "$f"; chmod 0600 "$f"
    cp "$f" "/shared/ticket.$a.key"; chmod 0644 "/shared/ticket.$a.key"
  done
  # TEST-ONLY vault passphrase, generated per run; root-only file read by mcp-sim (never printed)
  python -c 'import secrets; print(secrets.token_urlsafe(24))' > /shared/passphrase; chmod 0600 /shared/passphrase
fi
cp "$KEY.pub" /shared/csb_key.pub 2>/dev/null || cp "$XDG_STATE_HOME/csb/ssh/id_ed25519.pub" /shared/csb_key.pub
for f in host_key.pub host_key.web-strict.pub host_key.web-inline.pub; do
  i=0; while [ ! -s "/shared/$f" ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no $f" >&2; exit 1; }; sleep 1; done
done
fp() { ssh-keygen -lf "/shared/$1" | awk '{print $2}'; }
hk() { cut -d' ' -f1,2 "/shared/$1"; }
sed -e "s|__HOSTKEY_FP__|$(fp host_key.pub)|g" -e "s|__HOSTKEY__|$(hk host_key.pub)|g" \
    -e "s|__STRICT_FP__|$(fp host_key.web-strict.pub)|g" -e "s|__STRICT_HK__|$(hk host_key.web-strict.pub)|g" \
    -e "s|__INLINE_FP__|$(fp host_key.web-inline.pub)|g" -e "s|__INLINE_HK__|$(hk host_key.web-inline.pub)|g" \
    "/app/docker/csb/$CFG_SRC" > "$CFG"
chown root:csb "$CFG"; chmod 0640 "$CFG"
# known_hosts + ssh_config are GENERATED from the pinned host_key (part of drift detection); never hand-written
as_csb csb --config "$CFG" config apply
PTY="python /app/docker/mcp-sim/ptyrun.py --file /shared/passphrase --timeout 120 --"
if [ ! -f /data/.provisioned ]; then
  # H14: create the vault + migrate every plaintext secret (ssh key, ticket keys); plaintext is verified then shredded
  $PTY setpriv --reuid=csb --regid=csb --init-groups csb --config "$CFG" secrets encrypt > /tmp/prov.out || { cat /tmp/prov.out >&2; echo "vault provisioning failed" >&2; exit 1; }
fi
# trust the e2e CA published by fake-access (verifier keeps its https-only rule; httpx honours SSL_CERT_FILE)
i=0; while [ ! -s /shared/ca.pem ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no e2e CA" >&2; exit 1; }; sleep 1; done
export SSL_CERT_FILE=/shared/ca.pem CSB_TEST_CHECK_INTERVAL_S=5
(while :; do as_csb csb --config "$CFG" serve --start-enabled || true; sleep 1; done) &
# control requests from mcp-sim (shares /data): simulated host reboot (kill the service user's processes = serve + ssh-agent, wipe the
# runtime dir; the loop above restarts serve LOCKED) and an ssh-agent process count
(while :; do
  if [ -e /data/ctl/reboot ]; then
    pkill -KILL -u csb || true; sleep 1; rm -rf "$XDG_RUNTIME_DIR"/csb/* ; rm -f /data/ctl/reboot
  fi
  if [ -e /data/ctl/agents ]; then pgrep -c -u csb ssh-agent > /data/ctl/agents.out || true; rm -f /data/ctl/agents; fi
  sleep 0.5
done) &
if [ ! -f /data/.provisioned ]; then
  i=0; while [ ! -S "$XDG_STATE_HOME/csb/run/control.sock" ]; do i=$((i+1)); [ "$i" -gt 60 ] && { echo "server did not start" >&2; exit 1; }; sleep 1; done
  # the one and only unlock by the entrypoint (first start); every later start stays LOCKED until `csb on`
  $PTY setpriv --reuid=csb --regid=csb --init-groups csb --config "$CFG" on > /tmp/prov.out || { cat /tmp/prov.out >&2; echo "first unlock failed" >&2; exit 1; }
  if [ "$PROFILE" = builtin ]; then
    # TEST-ONLY TOTP secret: a NEW enrolment inside the unlocked vault (as the owner does after `csb secrets encrypt`), confirmed with a
    # code computed here. Base32 is shared with mcp-sim via the shared volume (the sim plays the owner's authenticator app).
    as_csb csb --config "$CFG" --json auth totp enroll --show-secret > /tmp/totp.json || { echo "totp enrol failed" >&2; exit 1; }
    python - /tmp/totp.json > /tmp/totp.code <<'PY'
import json, sys
from datetime import UTC, datetime
from csb.domain import totp
b32 = json.load(open(sys.argv[1]))["data"]["secret_b32"]
open("/shared/totp.b32", "w").write(b32)
print(totp.hotp(totp.from_b32(b32), totp.step_at(datetime.now(UTC)) - 1))  # previous step: the sim logs in later with a newer step (replay guard)
PY
    chmod 0644 /shared/totp.b32
    as_csb csb --config "$CFG" auth totp confirm "$(cat /tmp/totp.code)" || { echo "totp confirm failed" >&2; exit 1; }
    rm -f /tmp/totp.json /tmp/totp.code
  fi
  touch /data/.provisioned
fi
touch /data/ready
wait

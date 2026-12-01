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
if [ "$PROFILE" = builtin ] && [ ! -f /data/.provisioned ]; then
  # TEST-ONLY TOTP secret, generated per run; enrolled+confirmed file (migrated into the vault below). Base32 is shared
  # with mcp-sim via the shared volume (the sim plays the owner's authenticator app).
  TOTP="$XDG_STATE_HOME/csb/totp.secret"
  python - "$TOTP" <<'PY'
import base64, json, os, secrets, sys
b32 = base64.b32encode(secrets.token_bytes(20)).decode()
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump({"v": 1, "secret_b32": b32, "confirmed": True, "label": "csb", "account": "csb"}, f)
with open("/shared/totp.b32", "w") as f:
    f.write(b32)
PY
  chown csb: "$TOTP"; chmod 0600 "$TOTP"; chmod 0644 /shared/totp.b32
fi
PTY="python /app/docker/mcp-sim/ptyrun.py --file /shared/passphrase --timeout 120 --"
if [ ! -f /data/.provisioned ]; then
  # H14: create the vault + migrate every plaintext secret (ssh key, ticket keys, TOTP); plaintext is verified then shredded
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
  touch /data/.provisioned
fi
touch /data/ready
wait

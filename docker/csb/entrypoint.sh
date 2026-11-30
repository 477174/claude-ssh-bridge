#!/bin/sh
# Bridge container: generate bridge key, publish pubkey to sshd-target, pin its host key, render config, serve (restart loop
# so `csb off|on` and the panic-lock scenarios can restart the server without killing the container).
set -eu
CFG_DIR="$XDG_CONFIG_HOME/csb"; CFG="$CFG_DIR/config.toml"
PROFILE="${CSB_E2E_PROFILE:-oidc}"
case "$PROFILE" in oidc) CFG_SRC=config.toml ;; builtin) CFG_SRC=config.builtin.toml ;; *) echo "bad CSB_E2E_PROFILE" >&2; exit 1 ;; esac
as_csb() { setpriv --reuid=csb --regid=csb --init-groups "$@"; }
mkdir -p "$CFG_DIR" "$XDG_STATE_HOME/csb/ssh" "$XDG_RUNTIME_DIR/csb"
chown -R csb: "$XDG_STATE_HOME" "$XDG_RUNTIME_DIR"; chmod 0700 "$XDG_RUNTIME_DIR"
# config: owner root (admin), group csb, 0640 — service user cannot write it (S16)
echo '# placeholder' > "$CFG"; chown root:csb "$CFG_DIR"; chmod 0750 "$CFG_DIR"
KEY="$XDG_STATE_HOME/csb/ssh/id_ed25519"
[ -f "$KEY" ] || as_csb ssh-keygen -q -t ed25519 -N '' -C 'csb-bridge@e2e' -f "$KEY"
cp "$KEY.pub" /shared/csb_key.pub
i=0; while [ ! -s /shared/host_key.pub ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no host key" >&2; exit 1; }; sleep 1; done
FP=$(ssh-keygen -lf /shared/host_key.pub | awk '{print $2}')
HK=$(cut -d' ' -f1,2 /shared/host_key.pub)
sed -e "s|__HOSTKEY_FP__|$FP|g" -e "s|__HOSTKEY__|$HK|g" "/app/docker/csb/$CFG_SRC" > "$CFG"
chown root:csb "$CFG"; chmod 0640 "$CFG"
# known_hosts + ssh_config are GENERATED from the pinned host_key (part of drift detection); never hand-written
as_csb csb --config "$CFG" config apply
if [ "$PROFILE" = builtin ]; then
  # TEST-ONLY TOTP secret, generated per run; enrolled+confirmed file owned by the service user (0600). Base32 is shared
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
# trust the e2e CA published by fake-access (verifier keeps its https-only rule; httpx honours SSL_CERT_FILE)
i=0; while [ ! -s /shared/ca.pem ]; do i=$((i+1)); [ "$i" -gt 120 ] && { echo "no e2e CA" >&2; exit 1; }; sleep 1; done
export SSL_CERT_FILE=/shared/ca.pem
touch /data/ready
while :; do
  as_csb csb --config "$CFG" serve --start-enabled || true
  sleep 1
done

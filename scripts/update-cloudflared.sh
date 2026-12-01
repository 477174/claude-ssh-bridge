#!/bin/sh
# Update /usr/bin/cloudflared from the OFFICIAL GitHub release, checksum mandatory (refuses on mismatch).
# Usage (root): update-cloudflared.sh [<version>|latest]   env: CSB_UNIT (default csb), CSB_DEST (default /usr/bin/cloudflared)
# Checksum source: the sha256 digest GitHub publishes for the release asset (API field `digest`), compared with
# sha256sum of the downloaded file. No digest => abort. Keeps the previous binary as <dest>.csb-prev.
set -eu
VER="${1:-latest}"
DEST="${CSB_DEST:-/usr/bin/cloudflared}"
UNIT="${CSB_UNIT:-csb}"
REPO="cloudflare/cloudflared"
[ "$(id -u)" -eq 0 ] || { echo "must run as root" >&2; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
ASSET="cloudflared-linux-$ARCH"
if [ "$VER" = latest ]; then API="https://api.github.com/repos/$REPO/releases/latest"
else API="https://api.github.com/repos/$REPO/releases/tags/$VER"; fi
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 "$API" -o "$TMP/release.json"
TAG="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["tag_name"])' "$TMP/release.json")"
SUM="$(python3 -c '
import json,sys
for a in json.load(open(sys.argv[1]))["assets"]:
    if a["name"]==sys.argv[2]:
        d=a.get("digest") or ""
        print(d.split(":",1)[1] if d.startswith("sha256:") else "")
' "$TMP/release.json" "$ASSET")"
case "$SUM" in
  [0-9a-f]*) [ "${#SUM}" -eq 64 ] || SUM="" ;;
  *) SUM="" ;;
esac
[ -n "$SUM" ] || { echo "no published sha256 for $ASSET in $TAG; refusing" >&2; exit 1; }
curl -fsSL --proto '=https' --tlsv1.2 "https://github.com/$REPO/releases/download/$TAG/$ASSET" -o "$TMP/$ASSET"
echo "$SUM  $TMP/$ASSET" | sha256sum -c - >/dev/null || { echo "CHECKSUM MISMATCH for $ASSET $TAG; refusing" >&2; exit 1; }
chmod 0755 "$TMP/$ASSET"
"$TMP/$ASSET" --version >/dev/null || { echo "downloaded binary does not run; refusing" >&2; exit 1; }
[ -e "$DEST" ] && cp -p "$DEST" "$DEST.csb-prev"
install -m 0755 "$TMP/$ASSET" "$DEST"
"$DEST" --version
if command -v systemctl >/dev/null 2>&1 && systemctl cat "$UNIT" >/dev/null 2>&1; then systemctl restart "$UNIT"; fi
echo "installed $TAG ($ASSET sha256 $SUM); run: csb doctor"

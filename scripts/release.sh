#!/bin/sh
# release.sh — build static dist/guet-<ver>-linux-{amd64,arm64} + SHA256SUMS (zig cc, musl).
# Falls back to a host-only build when zig is missing (enough for tests).
set -eu
cd "$(dirname "$0")/.."
./build.sh >/dev/null
VER=$(bin/guet --version | cut -d' ' -f2)
rm -rf dist; mkdir -p dist
if [ -z "${GUET_HOST_ONLY:-}" ] && command -v zig >/dev/null 2>&1; then
  W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
  for t in x86_64:amd64 aarch64:arm64; do
    z=${t%%:*}; a=${t##*:}
    printf '#!/bin/sh\nexec zig cc -target %s-linux-musl "$@"\n' "$z" > "$W/cc-$a"; chmod +x "$W/cc-$a"
    CC="$W/cc-$a" machin build guet.mfl -o "dist/guet-$VER-linux-$a" >/dev/null
  done
else
  os=$(uname -s | tr 'A-Z' 'a-z'); arch=$(uname -m)
  case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  cp bin/guet "dist/guet-$VER-$os-$arch"
fi
( cd dist && sha256sum guet-* > SHA256SUMS )
ls -l dist

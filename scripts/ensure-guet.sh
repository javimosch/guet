#!/bin/sh
# ensure-guet.sh — lazy install of a PINNED guet, then run it.
#   GUET_VERSION   (required) exact version, never "latest"
#   GUET_BASE_URL  (required) directory URL holding guet-<ver>-<os>-<arch> and SHA256SUMS,
#                  OR  github:<owner>/<repo>  to read assets of release v<ver> (private repos: needs GUET_TOKEN)
#   GUET_SHA256    (optional) expected sha256 of this platform's binary (pin beyond the SUMS file)
#   GUET_TOKEN     (optional) bearer token for a private release host
#   GUET_CACHE     (optional) default ~/.cache/guet
# usage: ensure-guet.sh --path          print the binary path (installing if needed)
#        ensure-guet.sh <guet args...>  install if needed, then exec guet
set -eu
VER=${GUET_VERSION:?set GUET_VERSION to an exact version}
BASE=${GUET_BASE_URL:?set GUET_BASE_URL}
CACHE=${GUET_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/guet}
os=$(uname -s | tr 'A-Z' 'a-z')
arch=$(uname -m)
case $arch in x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; esac
name=guet-$VER-$os-$arch
bin=$CACHE/$VER/guet

gh_asset_url() { # asset name -> API url of that asset in release v$VER
  curl -fsSL --retry 2 -H "Authorization: Bearer ${GUET_TOKEN:?github: base needs GUET_TOKEN}" \
    "https://api.github.com/repos/${BASE#github:}/releases/tags/v$VER" |
    tr ',' '\n' | awk -v want="$1" '
      /"url": *"https:\/\/api.github.com\/repos\/[^"]*\/releases\/assets\/[0-9]+"/ { u=$0; sub(/.*"url": *"/,"",u); sub(/".*/,"",u) }
      /"name": *"/ { n=$0; sub(/.*"name": *"/,"",n); sub(/".*/,"",n); if (n==want && u!="") { print u; exit } }'
}

fetch() { # file-name dest
  case $BASE in
    github:*)
      u=$(gh_asset_url "$1") && [ -n "$u" ] || return 1
      curl -fsSL --retry 2 -H "Authorization: Bearer $GUET_TOKEN" -H "Accept: application/octet-stream" -o "$2" "$u"
      return ;;
  esac
  set -- "$BASE/$1" "$2"
  if [ -n "${GUET_TOKEN:-}" ]; then
    curl -fsSL --retry 2 -H "Authorization: Bearer $GUET_TOKEN" -o "$2" "$1"
  else
    curl -fsSL --retry 2 -o "$2" "$1"
  fi
}

if ! { [ -x "$bin" ] && [ "$("$bin" --version 2>/dev/null)" = "guet $VER" ]; }; then
  mkdir -p "$CACHE"
  tmp=$(mktemp -d "$CACHE/.dl.XXXXXX")
  trap 'rm -rf "$tmp"' EXIT
  fetch "$name" "$tmp/guet" || { echo "ensure-guet: download failed: $BASE/$name" >&2; exit 3; }
  fetch SHA256SUMS "$tmp/SUMS" || { echo "ensure-guet: SHA256SUMS missing at $BASE" >&2; exit 3; }
  want=$(grep " $name\$" "$tmp/SUMS" | cut -d' ' -f1)
  [ -n "$want" ] || { echo "ensure-guet: $name not in SHA256SUMS" >&2; exit 3; }
  if [ -n "${GUET_SHA256:-}" ] && [ "$GUET_SHA256" != "$want" ]; then
    echo "ensure-guet: SHA256SUMS disagrees with pinned GUET_SHA256" >&2; exit 3
  fi
  got=$(sha256sum "$tmp/guet" | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "ensure-guet: checksum mismatch for $name" >&2; exit 3; }
  chmod +x "$tmp/guet"
  [ "$("$tmp/guet" --version 2>/dev/null)" = "guet $VER" ] || { echo "ensure-guet: binary reports a different version" >&2; exit 3; }
  mkdir -p "$CACHE/$VER"
  mv -f "$tmp/guet" "$bin"
fi

if [ "${1:-}" = "--path" ]; then echo "$bin"; exit 0; fi
exec "$bin" "$@"

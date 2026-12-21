#!/bin/sh
# guet-publish-dashboard.sh — push the live findings dashboard to hart (curl only; no hart CLI needed).
# First run (or when the page template changed) publishes the template as a LIVE, PRIVATE artifact with a freshness SLA;
# every run then pushes only the data, so the same URL repaints in place.
#   env: GUET_STATE_DIR      state dir with ledger.json (default ~/.local/state/guet)
#        GUET_HART_OWNER     required  (e.g. your team namespace)
#        GUET_HART_KEY       required  the page's read password; never printed, never in argv
#        GUET_HART_ARTIFACT  default "findings"      GUET_HART_URL required
#        GUET_HART_OWNER_KEY optional  owner key if the namespace is claimed
#        GUET_HART_FRESH     seconds before hart flags the page stale (default 129600 = 36 h = 3 missed 12 h sweeps)
#        GUET_HART_TITLE     page title      GUET_HART_DEMO=1 mark the data as demo (no stale banner)
#             GUET_HART_REPUBLISH=1 force re-publishing the template
#        GUET_BIN            guet binary (default: guet on PATH)     GUET_FEEDS_DIR optional (counts rules needed)
set -eu
STATE=${GUET_STATE_DIR:-$HOME/.local/state/guet}
OWNER=${GUET_HART_OWNER:?set GUET_HART_OWNER}
KEY=${GUET_HART_KEY:?set GUET_HART_KEY}
ART=${GUET_HART_ARTIFACT:-findings}
HART=${GUET_HART_URL:?set GUET_HART_URL}
BIN=${GUET_BIN:-guet}
FRESH=${GUET_HART_FRESH:-129600}
ID="$OWNER/$ART"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

call() { # method-path-with-query  [curl args...]   (url and credentials go through a config on stdin, never argv)
  path=$1; shift
  { printf 'url = "%s%s"\n' "$HART" "$path"
    [ -n "${GUET_HART_OWNER_KEY:-}" ] && printf 'header = "Authorization: Bearer %s"\n' "$GUET_HART_OWNER_KEY"
    printf 'header = "X-Hart-Read-Key: %s"\n' "$KEY"
  } | curl -sS -K - -X POST --max-time 60 "$@" > "$TMP/resp" 2> "$TMP/err" || { echo "guet-publish-dashboard: request failed ($(sed 's/read_key=[^&" ]*/read_key=***/g' "$TMP/err" | head -c 200))" >&2; return 1; }
  grep -q '"ok":true' "$TMP/resp" || { echo "guet-publish-dashboard: hart refused: $(head -c 200 "$TMP/resp" | sed 's/read_key=[^&" ]*/read_key=***/g')" >&2; return 1; }
}
enc() { printf '%s' "$1" | sed 's/\//%2F/g'; }

"$BIN" dashboard html > "$TMP/tpl.html"
SUM=$(sha256sum "$TMP/tpl.html" | cut -d' ' -f1)
PUBLISHED=false
if [ "${GUET_HART_REPUBLISH:-}" = "1" ] || [ "$(cat "$STATE/hart.tplsha" 2>/dev/null || true)" != "$SUM" ]; then
  call "/v1/publish?format=html&owner=$OWNER&artifact=$ART&visibility=private&read_key=$KEY&live=1" -H 'content-type: text/html; charset=utf-8' --data-binary @"$TMP/tpl.html"
  call "/v1/fresh?id=$(enc "$ID")&ttl=$FRESH" || echo "guet-publish-dashboard: could not set the freshness SLA (continuing)" >&2
  mkdir -p "$STATE"; printf '%s' "$SUM" > "$STATE/hart.tplsha"
  PUBLISHED=true
fi
set -- dashboard data --state-dir "$STATE"
[ -n "${GUET_FEEDS_DIR:-}" ] && set -- "$@" --feeds-dir "$GUET_FEEDS_DIR"
[ -n "${GUET_HART_TITLE:-}" ] && set -- "$@" --title "$GUET_HART_TITLE"
[ "${GUET_HART_DEMO:-}" = "1" ] && set -- "$@" --demo
"$BIN" "$@" > "$TMP/data.json"
call "/v1/data?id=$(enc "$ID")" -H 'content-type: application/json' --data-binary @"$TMP/data.json"
printf '{"published_template":%s,"data_bytes":%s,"url":"%s/a/%s"}\n' "$PUBLISHED" "$(wc -c < "$TMP/data.json" | tr -d ' ')" "$HART" "$ID"

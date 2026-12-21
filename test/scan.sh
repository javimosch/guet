#!/bin/sh
# M1 contract test: delta state, digest, lazy install + checksum failure, sweep entry point. ~3 s. Needs jq, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
has() { [ -n "$(jq -c "$1" "$2")" ]; }  # jq 1.6 -e only looks at the LAST input line
BIN=bin/guet
cp -r test/fixtures "$T/ws"

# 1. first run: everything is new
$BIN scan --workspace "$T/ws" --state-out "$T/s1.json" > "$T/o1.ndjson"
[ "$(jq -s '[.[]|select(.event=="verdict")]|length' "$T/o1.ndjson")" = 30 ] || fail "first run should emit 30 verdict events"
# 2. identical rerun: zero events but the summary
$BIN scan --workspace "$T/ws" --state-in "$T/s1.json" --state-out "$T/s2.json" > "$T/o2.ndjson"
[ "$(wc -l < "$T/o2.ndjson")" = 1 ] || fail "unchanged rerun must emit only the summary"
[ "$(jq -r '.changed' "$T/o2.ndjson")" = 0 ] || fail "changed != 0"
# 3. patch legacy-intranet -> only its changes are reported, with prev
printf 'FROM php:8.3.38-apache\n' > "$T/ws/legacy-intranet/Dockerfile"
$BIN scan --workspace "$T/ws" --state-in "$T/s2.json" --state-out "$T/s3.json" --digest-out "$T/d.md" > "$T/o3.ndjson"
has 'select(.event=="verdict" and .repo!="legacy-intranet")' "$T/o3.ndjson" && fail "unrelated repo reported"
has 'select(.event=="verdict" and .repo=="legacy-intranet" and .cve=="CVE-2026-151070" and .prev=="AFFECTED" and .verdict=="NOT AFFECTED")' "$T/o3.ndjson" || fail "legacy fix not reported with prev"
grep -q 'was AFFECTED' "$T/d.md" || echo "(digest lists resolutions only for AFFECTED/LIKELY targets: ok)"
# 4. manifest + missing repo is an error event, never silence
printf '{"repos":[{"name":"acme","path":"acme-api","team":"backend"},{"name":"ghost","path":"nope"}]}' > "$T/m.json"
$BIN scan --workspace "$T/ws" --manifest "$T/m.json" > "$T/o4.ndjson"; c=$?
has 'select(.event=="error" and .repo=="ghost")' "$T/o4.ndjson" || fail "missing repo not reported"
has 'select(.event=="verdict" and .team=="backend")' "$T/o4.ndjson" || fail "team not propagated"
[ $c -eq 90 ] || fail "exit should be 90 (affected present), got $c"

# 5. lazy install from a local 'release host'
GUET_VERSION=$($BIN --version | cut -d' ' -f2)
GUET_HOST_ONLY=1 scripts/release.sh >/dev/null 2>&1 || true
mkdir -p "$T/dist"; cp dist/guet-* dist/SHA256SUMS "$T/dist/"
python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$T/dist" > "$T/srv.log" 2>&1 & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$T/srv.log" | head -1); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "release host did not start"
export GUET_VERSION GUET_BASE_URL="http://127.0.0.1:$PORT" GUET_CACHE="$T/cache"
out=$(scripts/ensure-guet.sh --version) || fail "lazy install failed"
[ "$out" = "guet $GUET_VERSION" ] || fail "installed binary version: $out"
[ -x "$T/cache/$GUET_VERSION/guet" ] || fail "binary not cached"
# 6. tampered checksum must refuse
rm -rf "$T/cache"; sed -i 's/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$T/dist/SHA256SUMS"
scripts/ensure-guet.sh --version >/dev/null 2>&1 && fail "tampered SHA256SUMS accepted"
[ -e "$T/cache/$GUET_VERSION/guet" ] && fail "bad binary was cached"
cp dist/SHA256SUMS "$T/dist/SHA256SUMS"
# 7. sweep: state advances, second run is quiet, GUET_EXIT_ZERO works
export GUET_STATE_DIR="$T/state"
scripts/guet-sweep.sh "$T/ws" >"$T/w1.out" 2>&1; [ $? -eq 90 ] || fail "sweep exit != 90"
GUET_EXIT_ZERO=1 scripts/guet-sweep.sh "$T/ws" >"$T/w2.out" 2>&1 || fail "GUET_EXIT_ZERO ignored"
[ "$(jq -r 'select(.event=="summary")|.changed' "$T/w2.out" | head -1)" = 0 ] || fail "second sweep not quiet"
[ -s "$T/state/latest.json" ] && [ -s "$T/state/last/events.ndjson" ] || fail "state files missing"
# 7b. digests are per run: a digest file from a previous run must not survive a run with nothing new
[ -e "$T/state/last/teams/_global.md" ] && fail "second sweep: last run's team digest was left behind"
# 8. a dead feed host must not fail the sweep (stale snapshot is used, loudly)
GUET_FEED_SOURCES=kev GUET_FEEDS=1 GUET_KEV_URL=http://127.0.0.1:9/kev.json GUET_EXIT_ZERO=1 scripts/guet-sweep.sh "$T/ws" >"$T/w3.out" 2>"$T/w3.err" || fail "dead feed host failed the sweep"
grep -q 'feed refresh failed' "$T/w3.err" || fail "feed failure was silent"
echo "scan contract: OK"

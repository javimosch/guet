#!/bin/sh
# M4 dashboard publishing: template once (live, private, freshness SLA), then data only; secrets stay out of argv/output;
# hart outage never fails a sweep. Against a fake hart. ~4 s. Needs jq, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""; SRV2=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; [ -n "$SRV2" ] && kill $SRV2 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=$(pwd)/bin/guet
NOW=$(./test/mkstate.sh "$T/s" "$T/w") || fail "mkstate"
KEY="SUPERSECRET-READ-KEY-123"
start() { python3 -u test/fakehart.py "$1" $2 > "$T/port.$3" & echo $! > "$T/pid.$3"; for i in 1 2 3 4 5 6 7 8 9 10; do P=$(head -1 "$T/port.$3"); [ -n "$P" ] && break; sleep 0.3; done; [ -n "$P" ] || fail "fake hart did not start"; echo "$P"; }
PORT=$(start "$T/log" "" 1); SRV=$(cat "$T/pid.1")
# a curl shim that records argv, then runs the real curl
mkdir -p "$T/bin"; REAL=$(command -v curl)
printf '#!/bin/sh\necho "$@" >> "%s/argv"\nexec %s "$@"\n' "$T" "$REAL" > "$T/bin/curl"; chmod +x "$T/bin/curl"
run() { PATH="$T/bin:$PATH" GUET_BIN="$BIN" GUET_STATE_DIR="$T/s" GUET_HART_URL="http://127.0.0.1:$PORT" GUET_HART_OWNER=acme GUET_HART_KEY="$KEY" GUET_HART_TITLE="Acme CVE watch" "$@" scripts/guet-publish-dashboard.sh; }

run env > "$T/o1" 2> "$T/e1" || fail "first publish failed: $(cat "$T/e1")"
[ "$(wc -l < "$T/log")" = 3 ] || fail "first run must make 3 requests (publish, fresh, data), got $(wc -l < "$T/log")"
jq -e -s '.[0].p|test("^/v1/publish\\?format=html&owner=acme&artifact=findings&visibility=private&read_key=<seen>&live=1$")' "$T/log" >/dev/null || fail "publish request: $(sed -n 1p "$T/log")"
jq -e -s '.[1].p=="/v1/fresh?id=acme%2Ffindings&ttl=129600"' "$T/log" >/dev/null || fail "fresh request: $(sed -n 2p "$T/log")"
jq -e -s '.[2].p=="/v1/data?id=acme%2Ffindings" and .[2].ct=="application/json"' "$T/log" >/dev/null || fail "data request: $(sed -n 3p "$T/log")"
jq -e -s '.[0].ct|startswith("text/html")' "$T/log" >/dev/null || fail "template content type"
jq -e -s '.[2].body|fromjson|.schema==1 and .title=="Acme CVE watch" and (.findings|length)==6' "$T/log" >/dev/null || fail "pushed data is the dashboard JSON"
jq -e 'select(.p|startswith("/v1/data"))|.read_hdr=="'"$KEY"'"' "$T/log" >/dev/null || fail "read key must travel as a header"
jq -e -s 'all(.[]; .auth=="")' "$T/log" >/dev/null || fail "no owner key configured: no Authorization header expected"
jq -e '.published_template==true and (.url|endswith("/a/acme/findings"))' "$T/o1" >/dev/null || fail "summary line: $(cat "$T/o1")"
# second run: the template is unchanged, so only the data moves
: > "$T/log"; run env > "$T/o2" 2>"$T/e2" || fail "second publish: $(cat "$T/e2")"
[ "$(wc -l < "$T/log")" = 1 ] && jq -e -s '.[0].p|startswith("/v1/data")' "$T/log" >/dev/null || fail "second run must push data only: $(cat "$T/log")"
jq -e '.published_template==false' "$T/o2" >/dev/null || fail "summary 2"
# changed template or forced -> publishes again
: > "$T/log"; run env GUET_HART_REPUBLISH=1 > /dev/null 2>&1 || fail "forced republish"
[ "$(wc -l < "$T/log")" = 3 ] || fail "forced republish = 3 requests"
printf 'stale' > "$T/s/hart.tplsha"; : > "$T/log"; run env > /dev/null 2>&1; [ "$(wc -l < "$T/log")" = 3 ] || fail "a different template hash must republish"
# owner key goes through Authorization, still not through argv
: > "$T/log"; run env GUET_HART_OWNER_KEY="OWNER-KEY-XYZ" > /dev/null 2>&1; jq -e -s 'all(.[]; .auth=="Bearer OWNER-KEY-XYZ")' "$T/log" >/dev/null || fail "owner key header"
# secrets: not in stdout/stderr, not in any curl argv
cat "$T/o1" "$T/e1" "$T/o2" "$T/e2" | grep -q "$KEY" && fail "read key leaked into output"
grep -q "$KEY\|OWNER-KEY-XYZ" "$T/argv" && fail "a secret was passed on the curl command line (visible in ps): $(grep -c . "$T/argv") calls"
[ -s "$T/argv" ] || fail "curl shim did not record anything"
# hart down / refusing: non-zero, readable, no secret, and the template is retried next time
kill $SRV; SRV=""
PORT2=$(start "$T/log2" fail 2); SRV2=$(cat "$T/pid.2"); rm -f "$T/s/hart.tplsha"
PORT=$PORT2 run env > "$T/o3" 2> "$T/e3" && fail "a refusing hart must fail the script"
grep -q 'hart refused' "$T/e3" || fail "error wording: $(cat "$T/e3")"
grep -q "$KEY" "$T/e3" "$T/o3" && fail "key leaked in the error"
[ ! -f "$T/s/hart.tplsha" ] || fail "template hash recorded after a failed publish (it would never be retried)"
kill $SRV2; SRV2=""
PORT=1 run env > "$T/o4" 2> "$T/e4" && fail "unreachable hart must fail the script"
grep -q "$KEY" "$T/e4" && fail "key leaked in the connection error"
# the sweep: publishes after a clean scan; a hart outage is only a warning
mkdir -p "$T/ws"; cp -r test/fixtures/acme-api "$T/ws/acme"
GUET_HOST_ONLY=1 scripts/release.sh >/dev/null 2>&1; VER=$($BIN --version | cut -d' ' -f2); mkdir -p "$T/dist"; cp dist/guet-* dist/SHA256SUMS "$T/dist/"
python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$T/dist" > "$T/relsrv.log" 2>&1 & REL=$!
for i in 1 2 3 4 5 6 7 8 9 10; do RP=$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$T/relsrv.log" | head -1); [ -n "$RP" ] && break; sleep 0.3; done
export GUET_VERSION="$VER" GUET_BASE_URL="http://127.0.0.1:$RP" GUET_CACHE="$T/cache" GUET_STATE_DIR="$T/sweepstate" GUET_EXIT_ZERO=1
PORT3=$(start "$T/log3" "" 3); SRV=$(cat "$T/pid.3")
GUET_HART_URL="http://127.0.0.1:$PORT3" GUET_HART_OWNER=acme GUET_HART_KEY="$KEY" scripts/guet-sweep.sh "$T/ws" > "$T/sw1.out" 2> "$T/sw1.err" || { kill $REL; fail "sweep with dashboard publish failed: $(cat "$T/sw1.err")"; }
[ "$(wc -l < "$T/log3")" = 3 ] || { kill $REL; fail "sweep must publish the dashboard (3 requests), got $(wc -l < "$T/log3")"; }
jq -e -s '.[2].body|fromjson|.findings|length>=1' "$T/log3" >/dev/null || { kill $REL; fail "sweep pushed an empty dashboard"; }
[ -s "$T/sweepstate/last/hart.json" ] || { kill $REL; fail "hart.json missing"; }
GUET_HART_URL="http://127.0.0.1:1" GUET_HART_OWNER=acme GUET_HART_KEY="$KEY" scripts/guet-sweep.sh "$T/ws" > "$T/sw2.out" 2> "$T/sw2.err"; c=$?; kill $REL
[ $c -eq 0 ] || fail "a hart outage must not fail the sweep (exit $c)"
grep -q 'dashboard publish failed' "$T/sw2.err" || fail "outage must be visible as a warning: $(cat "$T/sw2.err")"
grep -q "$KEY" "$T/sw2.err" "$T/sw2.out" "$T/sweepstate/last/hart.err" && fail "key leaked by the sweep"
echo "publish: OK"

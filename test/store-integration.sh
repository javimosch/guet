#!/bin/sh
# Opt-in integration smoke test against a REAL MongoDB. Skipped unless GUET_STORE_IT=1.
# Needs GUET_STORE (host:port/db), GUET_STORE_USER and GUET_STORE_PASS_FILE for an account that may write the guet_selftest_* collections
# of that database. Uses a private collection prefix guet_selftest_<timestamp>_ and drops ONLY collections that start with it.
cd "$(dirname "$0")/.." || exit 2
[ "$GUET_STORE_IT" = 1 ] || { echo "store-integration: skipped (set GUET_STORE_IT=1)"; exit 0; }
[ -n "$GUET_STORE" ] || { echo "store-integration: GUET_STORE is not set"; exit 2; }
T=$(mktemp -d); BIN=$(pwd)/bin/guet
export GUET_STORE_PREFIX="guet_selftest_$(date +%s)_"
ADM="$T/admin"
machin encode framework/json.src framework/bson.src framework/mongo.src src/mongostore.src test/store-it-admin.src > "$T/admin.mfl" && machin build "$T/admin.mfl" -o "$ADM" >/dev/null || { echo "cannot build the admin helper"; exit 2; }
cleanup() {
	"$ADM" drop >/dev/null 2>&1
	left=$("$ADM" list 2>&1); rc=$?
	rm -rf "$T"
	if [ "$rc" != 0 ]; then
		# never report a clean state that was not verified (a dead tunnel makes drop and list fail silently)
		echo "store-integration: CLEANUP NOT VERIFIED (admin list exit $rc): collections starting with ${GUET_STORE_PREFIX} may remain"
		exit 3
	fi
	[ -z "$left" ] || { echo "store-integration: LEFTOVER collections: $left"; exit 3; }
}
trap cleanup EXIT
ok=0; bad=0
chk() { if [ "$1" = 0 ]; then ok=$((ok + 1)); else bad=$((bad + 1)); echo "FAIL: $2"; fi; }
eq() { [ "$1" = "$2" ]; chk $? "$3 (got '$1', want '$2')"; }
S="$T/state"; WS="$T/ws"; R="$T/rules"
env -u GUET_STORE sh test/mkstate.sh "$S" "$WS" >/dev/null   # the fixture must not talk to the store
mkdir -p "$R/pending" "$R/approved" "$R/rejected"
printf '{"cve":"CVE-2026-9","approved_by":"x"}' > "$R/approved/CVE-2026-9.json"
printf '{"cve":"CVE-2026-8"}' > "$R/pending/CVE-2026-8.json"
printf '{"ts":10,"by":"a","action":"approve","count":1}\n' > "$S/approvals.ndjson"
printf '{"ts":20,"repo":"all","result":"ok"}\n{"ts":30,"repo":"x","result":"ok"}\n' > "$S/scans.ndjson"
nd=$(ls "$S/triage" | wc -l)
push() { "$BIN" store push --state-dir "$S" --rules-dir "$R" "$@"; }
sum() { jq -r "[.[]|.$1]|add"; }

echo "-- check + adoption push"
"$BIN" store check --state-dir "$S" >/dev/null 2>"$T/e"; chk $? "store check: $(head -c 200 "$T/e")"
push > "$T/p1" 2>"$T/e"; chk $? "first push: $(head -c 200 "$T/e")"
eq "$(sum pushed < "$T/p1")" $((nd + 2 + 1 + 2)) "adoption uploads everything"
echo "-- second push is idempotent"
push > "$T/p2" 2>&1; chk $? "second push"
eq "$(sum pushed < "$T/p2")" 0 "second push uploads nothing"
eq "$("$ADM" count decisions)" "$nd" "decision documents"
eq "$("$ADM" count rules)" 2 "rule documents"
eq "$("$ADM" count scans)" 2 "scan documents"
echo "-- a human action flushes right away"
"$BIN" triage reopen legacy CVE-2026-150630 --by me --state-dir "$S" >/dev/null 2>"$T/e"; chk $? "reopen: $(head -c 200 "$T/e")"
[ ! -s "$T/e" ]; chk $? "reopen flushed without a warning: $(head -c 200 "$T/e")"
eq "$("$ADM" count decisions)" $((nd + 1)) "the new decision reached the store"
echo "-- pull into an empty dir"
E="$T/empty"; mkdir -p "$E/rules"
"$BIN" store pull --state-dir "$E" --rules-dir "$E/rules" > "$T/pl" 2>&1; chk $? "pull"
eq "$(ls "$E/triage" | wc -l)" $((nd + 1)) "decisions restored"
cmp -s "$S/triage/$(ls "$S/triage" | head -1)" "$E/triage/$(ls "$S/triage" | head -1)"; chk $? "decision restored byte for byte"
eq "$(sort "$S/scans.ndjson" | md5sum)" "$(sort "$E/scans.ndjson" | md5sum)" "scan log restored"
[ -f "$E/rules/approved/CVE-2026-9.json" ] && [ -f "$E/rules/pending/CVE-2026-8.json" ]; chk $? "rules restored"
"$BIN" store pull --state-dir "$E" --rules-dir "$E/rules" > "$T/pl2" 2>&1; eq "$(sum pulled < "$T/pl2")" 0 "second pull changes nothing"
echo "-- conflict"
f=$(ls "$E/triage" | head -1); echo '{"edited":true}' > "$E/triage/$f"
"$BIN" store pull --state-dir "$E" --rules-dir "$E/rules" > "$T/pl3" 2>"$T/e"; eq $? 7 "conflict exits 7"
eq "$(cat "$E/triage/$f")" '{"edited":true}' "conflicting local file untouched"
echo "-- namespaces are isolated"
"$BIN" store pull --state-dir "$T/other" --store-ns other > "$T/pl4" 2>&1; eq "$(sum local < "$T/pl4")" 0 "another namespace sees nothing"
echo "-- wrong password"
printf 'definitely-wrong' > "$T/badpw"; chmod 600 "$T/badpw"
GUET_STORE_PASS_FILE="$T/badpw" "$BIN" store check --state-dir "$S" > "$T/o" 2>"$T/e"; eq $? 6 "wrong password exits 6"
grep -qi 'authentication failed' "$T/e"; chk $? "wrong password message: $(head -c 200 "$T/e")"
grep -q 'definitely-wrong' "$T/e" "$T/o" 2>/dev/null; [ $? -ne 0 ]; chk $? "password never echoed"
echo "-- store down"
"$BIN" triage ack legacy CVE-2026-150630 --by me --reason x --eta 2030-01-01 --state-dir "$S" --store 127.0.0.1:1/x >/dev/null 2>"$T/e"; eq $? 0 "down: exit 0 with a warning"
grep -q 'guet: store:' "$T/e"; chk $? "down: warning printed"
"$BIN" triage ack legacy CVE-2026-150630 --by me --reason y --eta 2030-01-01 --state-dir "$S" --store 127.0.0.1:1/x --store-required >/dev/null 2>&1; eq $? 6 "down + required: exit 6"
echo "store-integration: $ok passed, $bad failed"
[ "$bad" = 0 ]

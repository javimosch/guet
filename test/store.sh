#!/bin/sh
# MongoDB store, no network: pure module tests against an in-memory fake (machin test) + the CLI paths that need no server
# (zero regression without a store, refusals, offline = warn and continue, --store-required = exit 6). ~12 s. Needs jq.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=$(pwd)/bin/guet
GUET_ST_TMP=$T machin test framework/json.src framework/bson.src framework/mongo.src src/mongostore.src test/store_test.src > "$T/unit.out" 2>&1 || { cat "$T/unit.out"; fail "unit tests"; }
tail -1 "$T/unit.out"

S="$T/state"; WS="$T/ws"; sh test/mkstate.sh "$S" "$WS" >/dev/null
tri() { "$BIN" triage ack legacy CVE-2026-150630 --by me --reason x --eta 2030-01-01 --state-dir "$S" "$@"; }
n0=$(ls "$S/triage" | wc -l)
tri >/dev/null 2>"$T/e0" || fail "no store: exit $?"; [ ! -s "$T/e0" ] || fail "no store: stderr must be empty"
# offline: the local file is written, one warning, exit 0
tri --store 127.0.0.1:1/x >/dev/null 2>"$T/e1"; [ $? -eq 0 ] || fail "offline must exit 0"
[ "$(grep -c 'guet: store:' "$T/e1")" -eq 1 ] || fail "offline: exactly one warning: $(cat "$T/e1")"
[ "$(ls "$S/triage" | wc -l)" -eq $((n0 + 2)) ] || fail "offline: decisions not written locally"
# required: exit 6, the local file is still there
tri --store 127.0.0.1:1/x --store-required >/dev/null 2>"$T/e2"; [ $? -eq 6 ] || fail "required must exit 6"
[ "$(ls "$S/triage" | wc -l)" -eq $((n0 + 3)) ] || fail "required: local write must stay"
# env form
GUET_STORE=127.0.0.1:1/x GUET_STORE_REQUIRED=1 tri >/dev/null 2>&1; [ $? -eq 6 ] || fail "env required must exit 6"
# refusals (exit 2, nothing written)
n=$(ls "$S/triage" | wc -l)
tri --store 'u:p@127.0.0.1:1/x' >/dev/null 2>"$T/e3"; [ $? -eq 2 ] || fail "creds in url"; grep -q refused "$T/e3" || fail "creds msg"
tri --store 127.0.0.1:1/x --store-pass hunter2 >/dev/null 2>"$T/e4"; [ $? -eq 2 ] || fail "argv password"; grep -q hunter2 "$T/e4" && fail "password echoed"
GUET_STORE_PASS=hunter2 tri --store 127.0.0.1:1/x >/dev/null 2>"$T/e5"; [ $? -eq 2 ] || fail "env password"; grep -q hunter2 "$T/e5" && fail "password echoed"
tri --store-required >/dev/null 2>&1; [ $? -eq 2 ] || fail "required without store"
[ "$(ls "$S/triage" | wc -l)" -eq "$n" ] || fail "a refused command must not write"
# the verbs
"$BIN" store push --state-dir "$S" --store 127.0.0.1:1/x >/dev/null 2>&1; [ $? -eq 6 ] || fail "store push offline exit 6"
"$BIN" store push --state-dir "$S" >/dev/null 2>&1; [ $? -eq 2 ] || fail "store push without a store: exit 2"
echo "store: OK"

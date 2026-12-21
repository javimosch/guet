#!/bin/sh
# M4 triage + SLA test with time travel (--now). ~2 s. Needs jq.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
T0=$(date -u -d 2026-12-01 +%s)
at() { echo $((T0 + $1 * 86400)); }
S="$T/state"; WS="$T/ws"
mkdir -p "$S" "$WS"; cp -r test/fixtures/acme-api "$WS/acme"; cp -r test/fixtures/legacy-intranet "$WS/legacy"
printf '{"repos":[{"name":"acme","path":"acme","team":"backend","owner":"#backend"},{"name":"legacy","path":"legacy","team":"platform","owner":"marie@acme"}]}' > "$WS/repos.json"
printf '{"medium":10,"likely":4,"warn":2,"escalate":3}' > "$S/sla.json"
scan_at() { # day -> NDJSON in $T/out, exit code in $?
  prev=""; [ -f "$S/ledger.json" ] && prev="--ledger-in $S/ledger.json"
  $BIN scan --workspace "$WS" --manifest "$WS/repos.json" --now "$(at "$1")" --state-dir "$S" $prev --ledger-out "$S/ledger.next.json" --triage-dir "$S/triage" --sla-file "$S/sla.json" --digest-dir "$T/dig" > "$T/out" 2>/dev/null; c=$?
  mv "$S/ledger.next.json" "$S/ledger.json"; return $c
}
ev() { jq -c "select(.event==\"$1\" $2)" "$T/out"; }
sum() { jq -r "select(.event==\"summary\")|.$1" "$T/out"; }

# day 0: first sight starts the clocks; nothing is late
scan_at 0; [ $? -eq 90 ] || fail "day0 exit != 90"
[ "$(sum open)" = 4 ] || fail "day0 open != 4 (got $(sum open))"
[ "$(jq '.entries|length' "$S/ledger.json")" = 4 ] || fail "ledger entries != 4"
[ -z "$(ev sla)" ] || fail "day0 must not raise sla events"
[ "$(jq -r '[.entries[]|select(.cve=="CVE-2026-150630")][0].first_seen' "$S/ledger.json")" = "$(at 0)" ] || fail "first_seen"
# day 3: the LIKELY item (4-day policy) is due within the 2-day warning
scan_at 3
[ -n "$(ev sla 'and .state=="due_soon" and .repo=="legacy" and .cve=="CVE-2026-151113"')" ] || fail "day3 due_soon missing"
[ "$(ev sla | wc -l)" = 1 ] || fail "day3: only the LIKELY item is near its due date"
scan_at 4; [ -z "$(ev sla)" ] || fail "due_soon must be raised once"
# day 5: breached; routed to its owner; digest says so
scan_at 5
[ -n "$(ev sla 'and .state=="breached" and .cve=="CVE-2026-151113" and .owner=="marie@acme" and .days_over==1')" ] || fail "day5 breach: $(ev sla)"
sum digest | grep -q 'SLA BREACHED legacy CVE-2026-151113 (LIKELY, verify): due 2026-12-05, 1 day(s) overdue \[open\] -> marie@acme' || fail "digest line: $(sum digest)"
[ "$($BIN triage sla --state-dir "$S" --now "$(at 5)" | jq .breached)" = 1 ] || fail "sla breached count"
# not repeated every run: escalation every 3 days
scan_at 6; [ -z "$(ev sla)" ] || fail "breach repeated on day 6"
scan_at 7; [ -z "$(ev sla)" ] || fail "breach repeated on day 7"
scan_at 8; [ -n "$(ev sla 'and .state=="breached" and .days_over==4')" ] || fail "escalation on day 8"
# the AFFECTED ones (10-day policy) breach on day 11
scan_at 11
[ "$(ev sla '' | jq -s '[.[]|select(.state=="breached" and .days_over==1)]|length')" = 3 ] || fail "day11: 3 AFFECTED findings breach: $(ev sla)"

# triage: ack keeps the clock; accept-risk needs a reason, an expiry and a human
$BIN triage ack legacy CVE-2026-151113 --by marie --eta "$(fmt=$(date -u -d 2026-12-20 +%F); echo $fmt)" --state-dir "$S" --now "$(at 11)" >/dev/null || fail "ack"
[ "$($BIN triage list --state-dir "$S" --now "$(at 11)" | jq -r '[.[]|select(.cve=="CVE-2026-151113")][0].status')" = acked ] || fail "status acked"
[ "$($BIN triage list --state-dir "$S" --now "$(at 11)" | jq -r '[.[]|select(.cve=="CVE-2026-151113")][0].breached')" = true ] || fail "ack must not stop the SLA clock"
$BIN triage accept legacy CVE-2026-151113 --by marie --state-dir "$S" --now "$(at 11)" >/dev/null 2>&1 && fail "accept without reason/until"
$BIN triage accept legacy CVE-2026-151113 --by marie --reason "vendor fix in Q1" --until 2026-12-05 --state-dir "$S" --now "$(at 11)" >/dev/null 2>&1 && fail "accept with a past expiry"
$BIN triage accept legacy CVE-2026-151113 --by marie --reason r --until 2028-12-01 --state-dir "$S" --now "$(at 11)" >/dev/null 2>&1 && fail "accept for > 365 days"
GUET_NO_APPROVE=1 $BIN triage accept legacy CVE-2026-151113 --by bot --reason r --until 2026-12-30 --state-dir "$S" --now "$(at 11)" >/dev/null 2>&1; [ $? -eq 3 ] || fail "accept must refuse under GUET_NO_APPROVE=1"
GUET_NO_APPROVE=1 $BIN triage ack legacy CVE-2026-150630 --by bot --state-dir "$S" --now "$(at 11)" >/dev/null || fail "an agent may ack"
$BIN triage ack legacy CVE-9999-0001 --by x --state-dir "$S" --now "$(at 11)" >/dev/null 2>&1 && fail "ack of an unknown finding"
ACC=$(date -u -d 2026-12-14 +%s)
$BIN triage accept legacy CVE-2026-151113 --by marie --reason "vendor fix in Q1" --until 2026-12-14 --state-dir "$S" --now "$(at 11)" >/dev/null || fail "accept"
BEFORE=$(ls "$S/triage" | md5sum)
scan_at 12
[ "$(sum accepted)" = 1 ] || fail "accepted count"
[ -z "$(ev sla '' | jq -c 'select(.cve=="CVE-2026-151113")')" ] || fail "accepted finding still raising sla events"
[ "$(ls "$S/triage" | md5sum)" = "$BEFORE" ] || fail "a scan modified the triage directory"
# the decision survives a sweep that runs concurrently: the ledger never holds decisions
jq -e '[.entries[]|has("ack_by")]|any|not' "$S/ledger.json" >/dev/null || fail "ledger contains decisions"
# accepted + nothing else open -> exit code no longer fails (separate workspace, one LIKELY finding)
mkdir -p "$T/ws2/shop" "$T/s2"; cp -r test/fixtures/shop-front/. "$T/ws2/shop/"
$BIN scan --workspace "$T/ws2" --now "$(at 0)" --ledger-out "$T/s2/l1.json" --triage-dir "$T/s2/triage" >/dev/null 2>&1; [ $? -eq 91 ] || fail "shop-front exit != 91"
$BIN triage accept shop CVE-2026-150691 --by m --reason "not exposed" --until 2026-12-30 --ledger "$T/s2/l1.json" --triage-dir "$T/s2/triage" --now "$(at 0)" >/dev/null || fail "accept shop"
$BIN scan --workspace "$T/ws2" --now "$(at 1)" --ledger-in "$T/s2/l1.json" --ledger-out "$T/s2/l2.json" --triage-dir "$T/s2/triage" >/dev/null 2>&1; [ $? -eq 0 ] || fail "accepted risk must not fail the exit code"
# expiry: the clock restarts and it is announced once
scan_at 14
[ -n "$(ev sla '' | jq -c 'select(.cve=="CVE-2026-151113" and .state=="acceptance_expired")')" ] || fail "acceptance_expired: $(ev sla)"
sum digest | grep -q 'ACCEPTANCE EXPIRED legacy CVE-2026-151113' || fail "digest: acceptance expired"
[ "$($BIN triage list --state-dir "$S" --now "$(at 15)" | jq -r '[.[]|select(.cve=="CVE-2026-151113")][0].status')" = expired ] || fail "status expired"

# routing: one digest file per team, nothing leaks across teams
ls "$T/dig" | grep -q '^platform.md$' || fail "platform digest file"
grep -q 'legacy' "$T/dig/platform.md" && ! grep -q ' acme CVE' "$T/dig/platform.md" || fail "team digest content"
sum digest | grep -q '^### platform' || fail "grouped digest headings"

# fix is only real when a scan confirms it
printf 'FROM php:8.3.38-apache\n' > "$WS/legacy/Dockerfile"
$BIN triage list --state-dir "$S" --now "$(at 16)" | jq -e '[.[]|select(.repo=="legacy" and .status=="fixed")]|length==0' >/dev/null || fail "fixed before any scan confirmed it"
scan_at 16
[ "$(sum fixed)" = 3 ] || fail "3 findings confirmed fixed (got $(sum fixed))"
[ -n "$(ev fixed '' | jq -c 'select(.cve=="CVE-2026-150630" and .mttr_days==16)')" ] || fail "mttr 16 days: $(ev fixed)"
sum digest | grep -q 'FIXED legacy CVE-2026-150630 after 16 day(s)' || fail "digest fixed line"
[ "$($BIN triage list --state-dir "$S" --now "$(at 16)" | jq '[.[]|select(.repo=="legacy")]|length')" = 0 ] || fail "fixed findings must be hidden from the default list"
[ "$($BIN triage list --state-dir "$S" --status fixed --now "$(at 16)" | jq 'length')" = 3 ] || fail "--status fixed"
[ "$($BIN triage sla --state-dir "$S" --now "$(at 16)" | jq .mttr_days)" = 16 ] || fail "sla mttr"
# regression: reopened, a fresh clock, and the old decisions do not apply to the new period
printf 'FROM php:8.3.36-apache\n' > "$WS/legacy/Dockerfile"
scan_at 20
[ "$(sum reopened)" = 3 ] || fail "reopened count"
[ -n "$(ev reopened '' | jq -c 'select(.cve=="CVE-2026-151113")')" ] || fail "reopened event"
[ "$($BIN triage list --state-dir "$S" --now "$(at 20)" | jq -r '[.[]|select(.cve=="CVE-2026-151113")][0].status')" = open ] || fail "old accept/ack applied to a reopened finding"
[ "$($BIN triage list --state-dir "$S" --now "$(at 20)" | jq -r '[.[]|select(.cve=="CVE-2026-151113")][0].first_seen')" = "$(date -u -d '2026-12-21' +%F)" ] || fail "reopened finding keeps the old clock"
echo "triage: OK"

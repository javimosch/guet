#!/bin/sh
# mkstate.sh STATE_DIR WORKSPACE_DIR — builds a deterministic 12-day history (4 teams) for dashboard tests and the demo.
# Prints the final "now" (unix seconds) on stdout. Fixtures only; no real company data.
set -e
S=$1; WS=$2; R=$(cd "$(dirname "$0")/.." && pwd); BIN=${GUET:-$R/bin/guet}
mkdir -p "$S" "$WS"
cp -r "$R/test/fixtures/acme-api" "$WS/acme"; cp -r "$R/test/fixtures/legacy-intranet" "$WS/legacy"
cp -r "$R/test/fixtures/billing-worker" "$WS/billing"; cp -r "$R/test/fixtures/shop-front" "$WS/shop"
cp -r "$R/test/fixtures/patched-app" "$WS/patched"; cp -r "$R/test/fixtures/node-app" "$WS/node"
cat > "$WS/repos.json" <<J
{"repos":[
 {"name":"acme","path":"acme","team":"backend","owner":"#backend"},
 {"name":"legacy","path":"legacy","team":"platform","owner":"marie@example.com"},
 {"name":"billing","path":"billing","team":"finance-it","owner":"#finance-it"},
 {"name":"shop","path":"shop","team":"web","owner":"#web"},
 {"name":"patched","path":"patched","team":"backend","owner":"#backend"},
 {"name":"node","path":"node","team":"web","owner":"#web"}]}
J
printf '{"medium":10,"likely":4,"warn":2,"escalate":3}' > "$S/sla.json"
T0=$(date -u -d 2026-12-01 +%s)
run() { # day
  prev=""; [ -f "$S/ledger.json" ] && prev="--ledger-in $S/ledger.json"
  "$BIN" scan --workspace "$WS" --manifest "$WS/repos.json" --feeds-dir "$R/test/dash-feeds" --now $((T0 + $1 * 86400)) --state-dir "$S" $prev --ledger-out "$S/ledger.next.json" >/dev/null 2>&1 || true
  mv "$S/ledger.next.json" "$S/ledger.json"
}
run 0; run 3; run 6
"$BIN" triage ack legacy CVE-2026-150630 --by marie --reason "fix ships in the 3.4 release" --eta 2026-12-14 --state-dir "$S" --now $((T0 + 6 * 86400)) >/dev/null
"$BIN" triage accept shop CVE-2026-150691 --by javi --reason "internal tool, not reachable from the internet" --until 2027-01-15 --state-dir "$S" --now $((T0 + 6 * 86400)) >/dev/null
run 9
printf '{"php":"8.3.37","sapi":"cli","os":"linux"}\n' > "$WS/billing/guet.json"   # billing moved off Windows: confirmed fixed by the next scan
run 12
echo $((T0 + 12 * 86400)) > "$S/NOW"
cat "$S/NOW"

#!/bin/sh
# M4 live dashboard: data JSON from a realistic 12-day ledger + the real page driven in headless Chrome. ~8 s. Needs jq, node+playwright, Chrome.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
NOW=$(./test/mkstate.sh "$T/s" "$T/w") || fail "mkstate"
$BIN dashboard data --state-dir "$T/s" --feeds-dir test/dash-feeds --now "$NOW" > "$T/data.json" || fail "dashboard data"
$BIN dashboard html > "$T/tpl.html" || fail "dashboard html"
# data contract
jq -e '.schema==1 and .generated_at=='"$NOW"' and (.findings|length)==6 and (.teams|length)==2 and (.trend|length)==5' "$T/data.json" >/dev/null || fail "shape: $(jq -c '{schema,findings:(.findings|length),teams:(.teams|length),trend:(.trend|length)}' "$T/data.json")"
[ "$($BIN triage sla --state-dir "$T/s" --now "$NOW" | jq -c '[.open,.breached,.accepted,.fixed,.mttr_days]')" = "$(jq -c '[.kpis.open,.kpis.breached,.kpis.accepted,(.findings|map(select(.status=="fixed"))|length),.kpis.mttr_days]' "$T/data.json")" ] || fail "dashboard KPIs disagree with 'triage sla'"
jq -e '[.activity[].ts]|. == (sort|reverse)' "$T/data.json" >/dev/null || fail "activity must be newest first"
jq -e '.findings|map(select(.status=="accepted"))|length==1 and .[0].until>0 and .[0].by=="javi"' "$T/data.json" >/dev/null || fail "accepted finding carries its decision"
jq -e '.kpis.pending_rules==2' "$T/data.json" >/dev/null || fail "pending_rules from the feeds snapshot"
# decision log: every ack/accept/reopen, newest first, with who and why; --limit
$BIN triage log --state-dir "$T/s" | jq -e 'length>=1 and (map(.ts)|. == (sort|reverse)) and all(.[]; .by!="" and .repo!="" and .cve!="")' >/dev/null || fail "triage log shape/order"
[ "$($BIN triage log --state-dir "$T/s" --limit 1 | jq length)" = 1 ] || fail "triage log --limit"
# the page in slices, for a host that caps a command'"'"'s output: the slices put back together are the page, the hash says so, every slice plain ASCII
PF="--state-dir $T/s --feeds-dir test/dash-feeds --now $NOW"
$BIN dashboard page $PF > "$T/page.html" || fail "dashboard page"
PARTS=$($BIN dashboard page $PF --part 0 --part-size 4000 | jq -r .parts) || fail "page --part"
[ "$PARTS" -ge 5 ] || fail "page --part-size 4000 should give several slices, got $PARTS"
: > "$T/joined.html"; K=0; while [ "$K" -lt "$PARTS" ]; do
  $BIN dashboard page $PF --part "$K" --part-size 4000 > "$T/part.json" || fail "page --part $K"
  jq -e '.part=='"$K"' and .parts=='"$PARTS"' and (.b64|length)>0 and (.b64|length)<=5400 and (.b64|test("^[A-Za-z0-9+/=]*$"))' "$T/part.json" >/dev/null || fail "slice $K shape"
  jq -r .b64 "$T/part.json" | base64 -d >> "$T/joined.html"; K=$((K+1)); done
[ "$(sha256sum < "$T/joined.html" | cut -d' ' -f1)" = "$($BIN dashboard page $PF --part 0 --part-size 4000 | jq -r .sha256)" ] || fail "slices do not add up to the page hash"
cmp -s "$T/joined.html" "$T/page.html" || [ "$(wc -c < "$T/joined.html")" = "$(( $(wc -c < "$T/page.html") - 1 ))" ] || fail "slices differ from the page"
[ "$($BIN dashboard page $PF --part 99 --part-size 4000 | jq -r '.b64|length')" = 0 ] || fail "a slice past the end must be empty"
# privacy: no filesystem paths, no secrets, only what the page needs
grep -q '/tmp\|/home' "$T/data.json" && fail "data leaks filesystem paths"
[ "$(wc -c < "$T/data.json")" -lt 20000 ] || fail "data blob unexpectedly large"
# template: self-contained
grep -qE 'https?://' "$T/tpl.html" && [ "$(grep -oE 'https?://[^"'"'"' )]+' "$T/tpl.html" | sort -u | tr '\n' ' ')" != "https://github.com/javimosch/guet " ] && fail "template references external URLs: $(grep -oE 'https?://[^"'"'"' )]+' "$T/tpl.html" | sort -u)"
grep -q 'window.HART_DATA' "$T/tpl.html" && grep -q 'hart:data' "$T/tpl.html" || fail "template does not use HART_DATA / hart:data"
grep -qE '<script[^>]+src=|<link[^>]+href=|@import|fetch\(|XMLHttpRequest|WebSocket|eval\(' "$T/tpl.html" && fail "template makes requests or uses eval"
[ "$(wc -c < "$T/tpl.html")" -lt 64000 ] || fail "template grew past 64 KB"
SHOTS=${DASH_SHOTS:-$T/shots}; mkdir -p "$SHOTS"
NODE_PATH=${NODE_PATH:-$HOME/node_modules} timeout 90 node test/dashboard.js "$T/tpl.html" "$T/data.json" "$SHOTS" || fail "page"

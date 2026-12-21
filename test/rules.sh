#!/bin/sh
# M2 test: feeds snapshot (fake host) + the rule review loop end to end. ~3 s. Needs jq, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
mkdir -p "$T/srv/osv" "$T/ws"; cp -r test/fixtures/acme-api test/fixtures/legacy-intranet test/fixtures/node-app "$T/ws/"
cat > "$T/srv/kev.json" <<'J'
{"catalogVersion":"t1","vulnerabilities":[
{"cveID":"CVE-2099-0002","vendorProject":"PHP Group","product":"PHP","vulnerabilityName":"PHP unserialize gadget","dateAdded":"2026-12-16","shortDescription":"PHP allows RCE when unserialize() is used on user input."},
{"cveID":"CVE-2099-0003","vendorProject":"Apple","product":"iOS","vulnerabilityName":"Apple thing","dateAdded":"2026-12-16","shortDescription":"not ours"}]}
J
printf '{"id":"CVE-2099-0002","summary":"x","details":"y"}' > "$T/srv/osv/CVE-2099-0002.json"
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake feed host did not start"
export GUET_FEED_SOURCES=kev,epss,osv GUET_KEV_URL="http://127.0.0.1:$PORT/kev.json" GUET_EPSS_URL="http://127.0.0.1:$PORT/epss" GUET_OSV_URL="http://127.0.0.1:$PORT"
F="$T/feeds"; R="$T/rules"

# 1. fetch: only the PHP entry survives the product filter; KEV + EPSS recorded
$BIN feeds fetch --feeds-dir "$F" > "$T/f1.json" || fail "feeds fetch failed"
[ "$(jq -r '.advisories' "$T/f1.json")" = 1 ] || fail "expected 1 relevant advisory (php only)"
[ "$(jq -r '.advisories[0]|"\(.cve) \(.kev) \(.epss)"' "$F/advisories.json")" = "CVE-2099-0002 true 0.50000" ] || fail "snapshot content wrong"
# 2. pending lists it with the text an LLM needs; scan reports RULE NEEDED once, not per repo
[ "$($BIN rules pending --feeds-dir "$F" | jq -r '.[0].cve')" = "CVE-2099-0002" ] || fail "pending missing"
$BIN scan --workspace "$T/ws" --feeds-dir "$F" --rules-dir "$R" --state-out "$T/s1.json" --digest-out "$T/d1.md" > "$T/o1.ndjson"
grep -q 'RULE NEEDED CVE-2099-0002 \[KEV\]' "$T/d1.md" || fail "digest lacks RULE NEEDED"
[ "$(jq -s '[.[]|select(.event=="summary")][0].pending' "$T/o1.ndjson")" = 1 ] || fail "summary.pending != 1"
$BIN scan --workspace "$T/ws" --feeds-dir "$F" --rules-dir "$R" --state-in "$T/s1.json" --digest-out "$T/d2.md" >/dev/null
[ ! -s "$T/d2.md" ] || fail "RULE NEEDED repeated on an unchanged run"
# 3. a bad draft is refused with reasons
cat > "$T/bad.json" <<'J'
{"cve":"CVE-2099-0002","title":"t","product":"php","conditions":[{"kind":"match","name":"too broad","pattern":".*","exts":["php"]},{"kind":"shell","value":"rm -rf /"}]}
J
$BIN rules propose --file "$T/bad.json" --rules-dir "$R" --by llm > "$T/bad.out" 2>/dev/null && fail "invalid rule accepted"
grep -q 'matches (almost) everything' "$T/bad.out" || fail "broad pattern not flagged"
grep -q 'unknown condition type' "$T/bad.out" || fail "unknown kind not flagged"
# 3b. a rule can arrive on stdin (remote callers have no access to the host filesystem)
$BIN rules validate --file - < "$T/bad.json" >/dev/null 2>&1 && fail "invalid rule accepted on stdin"
printf '{"cve":"CVE-2099-0777","title":"t","product":"php","conditions":[{"kind":"version_lt","fixed":"9.0.0"}]}' | $BIN rules propose --file - --rules-dir "$R" --by stdin >/dev/null || fail "propose from stdin"
[ -f "$R/pending/CVE-2099-0777.json" ] || fail "stdin proposal not queued"
rm -f "$R/pending/CVE-2099-0777.json"
# 4. a built-in CVE cannot be shadowed by a proposal
sed 's/CVE-2026-150630/CVE-2026-150630/' rules/builtin/CVE-2026-150630.json > "$T/shadow.json"
$BIN rules propose --file "$T/shadow.json" --rules-dir "$R" >/dev/null 2>&1 && fail "builtin shadowed"
# 5. a good draft is queued, but pending never decides
cat > "$T/good.json" <<'J'
{"cve":"CVE-2099-0002","title":"PHP unserialize gadget","product":"php","fix":"php >= 8.3.38","mitigations":["do not unserialize user input"],"source":"kev",
 "conditions":[{"kind":"version_lt","fixed":"8.3.38"},{"kind":"match","name":"unserialize() on request data","pattern":"unserialize[[:space:]]*\\([^)]*\\$_(GET|POST|REQUEST|COOKIE)","exts":["php","inc"]}]}
J
$BIN rules propose --file "$T/good.json" --rules-dir "$R" --by llm >/dev/null || fail "good rule refused"
v=$($BIN ask --file "$T/good.json" --repo "$T/ws/acme-api" --rules-dir "$R" | jq -r '.results[0].verdict')
[ "$v" = "LIKELY" ] || fail "pending rule must stay LIKELY, got $v"
$BIN rules pending --feeds-dir "$F" --rules-dir "$R" | jq -e '.[0].state=="pending"' >/dev/null || fail "state not pending"
# 6. approval gate: refused without --by and when disabled; works for a human
$BIN rules approve CVE-2099-0002 --rules-dir "$R" >/dev/null 2>&1 && fail "approve without --by"
GUET_NO_APPROVE=1 $BIN rules approve CVE-2099-0002 --by x --rules-dir "$R" >/dev/null 2>&1 && fail "approve ignored GUET_NO_APPROVE"
$BIN rules approve CVE-2099-0002 --by javi --rules-dir "$R" >/dev/null || fail "approve failed"
# 7. approved rule decides, with evidence
printf '<?php\n$o = unserialize($_POST["x"]);\n' > "$T/ws/legacy-intranet/lib/cart.php"
printf 'FROM php:8.3.36-apache\n' > "$T/ws/legacy-intranet/Dockerfile"
$BIN scan --workspace "$T/ws" --feeds-dir "$F" --rules-dir "$R" > "$T/o3.ndjson"
[ -n "$(jq -c 'select(.event=="verdict" and .repo=="legacy-intranet" and .cve=="CVE-2099-0002" and .verdict=="AFFECTED")' "$T/o3.ndjson")" ] || fail "approved rule did not produce AFFECTED"
[ -n "$(jq -c 'select(.event=="verdict" and .repo=="node-app" and .cve=="CVE-2099-0002" and .verdict=="NOT AFFECTED")' "$T/o3.ndjson")" ] || fail "non-php repo not gated"
[ "$(jq -s '[.[]|select(.event=="summary")][0].pending' "$T/o3.ndjson")" = 0 ] || fail "pending should be 0 after approval"
# 8. reject path + offline scan keeps working with the snapshot only
kill $SRV; SRV=""
$BIN scan --workspace "$T/ws" --feeds-dir "$F" --rules-dir "$R" >/dev/null; [ $? -eq 90 ] || fail "offline scan broke"
# .NET Framework rule fixture: it validates; 'nofiles' makes a repo with no .csproj/.config NOT applicable instead of unknown
N="$T/nem"; mkdir -p "$N/web" "$N/core" "$N/php" "$N/rules/approved"
printf '<Project><PropertyGroup><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup></Project>\n' > "$N/web/App.csproj"
printf '<configuration><system.web><compilation targetFramework="4.7.2" /></system.web></configuration>\n' > "$N/web/Web.config"
printf '<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n' > "$N/core/App.csproj"; printf '<?php echo 1;\n' > "$N/php/index.php"
$BIN rules validate --file test/rules-fixtures/dotnet-framework.json | jq -e '.valid' >/dev/null || fail "the .NET rule fixture must validate"
cp test/rules-fixtures/dotnet-framework.json "$N/rules/approved/CVE-2099-0300.json"
nv() { echo CVE-2099-0300 | GUET_RULES_DIR="$N/rules" $BIN ask --file - --repo "$N/$1" | jq -r '.results[0].verdict'; }
[ "$(nv web)" = "LIKELY" ] || fail "framework web project is LIKELY (the host patch level is not visible): $(nv web)"
[ "$(nv core)" = "NOT REACHABLE" ] || fail "modern .NET is not affected: $(nv core)"
[ "$(nv php)" = "NOT REACHABLE" ] || fail "a PHP repo has no .NET files: not applicable, not unknown: $(nv php)"
echo "rules + feeds loop: OK"

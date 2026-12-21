#!/bin/sh
# M2 adapters test: php.net changelog + NVD + GHSA against a fake host (never touches the real network). ~2 s.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
TODAY=$(date -u +%F)
mkdir -p "$T/srv" "$T/ws/app"
cat > "$T/srv/phpnet.html" <<J
<h3>Version 8.3.99</h3>
<b><time class='releasedate' datetime='$TODAY'>today</time></b>
<ul><li>MySQLnd:
<ul>
  <li>Fixed <a href="https://x/GHSA-aaaa-bbbb-cccc">GHSA-aaaa-bbbb-cccc</a> (Widget parser overflow can lead to RCE). (CVE-2099-0100)</li>
  <li>Fixed something without a CVE.</li>
</ul></li>
<li>Core:
<ul>
  <li>Fixed <a href="https://x/GHSA-dddd-eeee-ffff">GHSA-dddd-eeee-ffff</a> (Gadget escape). (CVE-2099-0200)</li>
</ul></li></ul>
<h3>Version 8.2.88</h3>
<b><time class='releasedate' datetime='$TODAY'>today</time></b>
<ul><li>Core:
<ul>
  <li>Fixed <a href="https://x/GHSA-dddd-eeee-ffff">GHSA-dddd-eeee-ffff</a> (Gadget escape). (CVE-2099-0200)</li>
</ul></li></ul>
<h3>Version 8.3.1</h3>
<b><time class='releasedate' datetime='2020-01-01'>old</time></b>
<ul><li>Core:
<ul>
  <li>Fixed <a href="https://x/GHSA-old">GHSA-old</a> (Ancient bug). (CVE-2020-0001)</li>
</ul></li></ul>
J
cat > "$T/srv/nvd.json" <<'J'
{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"@ID","published":"2026-12-01T10:00:00.000",
"descriptions":[{"lang":"en","value":"NVD description of @ID"}],
"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*","versionEndExcluding":"8.3.99"}]}]}]}}]}
J
cat > "$T/srv/ghsa.json" <<'J'
[{"ghsa_id":"GHSA-1111-2222-3333","cve_id":"CVE-2099-0300","summary":"acme/lib path traversal","severity":"high","published_at":"2026-12-10T00:00:00Z",
  "vulnerabilities":[{"package":{"ecosystem":"composer","name":"acme/lib"},"vulnerable_version_range":"< 2.1.0","first_patched_version":"2.1.0"}]},
 {"ghsa_id":"GHSA-7777-8888-9999","cve_id":"CVE-2099-0400","summary":"monolog old bug","severity":"low","published_at":"2026-12-10T00:00:00Z",
  "vulnerabilities":[{"package":{"ecosystem":"composer","name":"monolog/monolog"},"vulnerable_version_range":"< 2.0.0","first_patched_version":"2.0.0"}]},
 {"ghsa_id":"GHSA-4444-5555-6666","cve_id":null,"summary":"no cve","severity":"low","published_at":"2026-12-10T00:00:00Z","vulnerabilities":[]}]
J
printf '{"packages":[{"name":"acme/lib","version":"2.0.0"},{"name":"monolog/monolog","version":"3.0.0"}]}' > "$T/ws/app/composer.lock"
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake host did not start"
export GUET_PHPNET_URL="http://127.0.0.1:$PORT/ChangeLog-8.php" GUET_NVD_URL="http://127.0.0.1:$PORT/nvd" GUET_GHSA_URL="http://127.0.0.1:$PORT" GUET_NVD_DELAY_MS=0 GUET_FEED_SOURCES=phpnet,nvd,ghsa
F="$T/f"
$BIN feeds fetch --feeds-dir "$F" --workspace "$T/ws" --nvd-max 5 > "$T/out.json" || fail "fetch failed: $(cat "$T/out.json")"
[ "$(jq '.errors|length' "$T/out.json")" = 0 ] || fail "adapter errors: $(jq -c .errors "$T/out.json")"
adv() { jq -c --arg c "$1" '.advisories[]|select(.cve==$c)' "$F/advisories.json"; }
# php.net: recent releases only, per-branch fixes, title from the changelog text, CVE-less lines ignored
[ -z "$(adv CVE-2020-0001)" ] || fail "release outside the window was ingested"
[ "$(adv CVE-2099-0200 | jq -r '.fixed_in|sort|join(",")')" = "8.2.88,8.3.99" ] || fail "per-branch fixed_in wrong: $(adv CVE-2099-0200)"
[ "$(adv CVE-2099-0100 | jq -r '.title')" = "Widget parser overflow can lead to RCE" ] || fail "title not taken from changelog"
adv CVE-2099-0100 | jq -e '.sources|index("phpnet")' >/dev/null || fail "phpnet source missing"
[ "$(adv CVE-2099-0100 | jq -r ".products[0]")" = "PHP MySQLnd" ] || fail "component not captured: $(adv CVE-2099-0100)"
# NVD: severity/cvss enrichment (and the custom-UA 400 quirk is avoided)
[ "$(adv CVE-2099-0100 | jq -r '"\(.severity) \(.cvss)"')" = "critical 9.8" ] || fail "nvd enrichment missing: $(adv CVE-2099-0100)"
[ -f "$T/srv/nvd_discovery_seen" ] || fail "nvd discovery not called"
# GHSA: only the workspace's composer packages are queried; CVE-less advisories skipped
[ "$(cat "$T/srv/ghsa_affects_composer")" = "acme/lib,monolog/monolog" ] || fail "ghsa affects=$(cat "$T/srv/ghsa_affects_composer")"
[ "$(adv CVE-2099-0300 | jq -r '.packages[0]')" = "acme/lib (< 2.1.0) fixed 2.1.0" ] || fail "ghsa package info: $(adv CVE-2099-0300)"
[ "$(jq '[.advisories[]|select(.cve==null or .cve=="")]|length' "$F/advisories.json")" = 0 ] || fail "cve-less advisory stored"
# pending exposes what an LLM needs to draft a rule
$BIN rules pending --feeds-dir "$F" > "$T/pend.json"; p=$(jq -c ".[]|select(.cve==\"CVE-2099-0200\")" "$T/pend.json")
[ "$(printf "%s" "$p" | jq -r '.fixed_in|length')" = 2 ] || fail "pending lacks fixed_in"
# GHSA relevance: only advisories whose range covers an INSTALLED version survive (monolog 3.0.0 is not < 2.0.0)
[ -z "$(adv CVE-2099-0400)" ] || fail "advisory irrelevant to installed versions was kept"
[ "$(adv CVE-2099-0300 | jq -r '.pkgs[0]|"\(.name) \(.affected) \(.fixed)"')" = "acme/lib < 2.1.0 2.1.0" ] || fail "structured pkgs wrong: $(adv CVE-2099-0300)"
$BIN rules pending --feeds-dir "$F" > "$T/p1.json"
[ -n "$(jq -c '.[]|select(.cve=="CVE-2099-0300")' "$T/p1.json")" ] || fail "composer advisory with an installed version in range must be ruleable"
# mechanical draft -> queue -> human approval -> verdict with lock evidence
$BIN rules draft CVE-2099-0300 --feeds-dir "$F" | jq -e '.conditions[0].kind=="package_version" and .product=="composer"' >/dev/null || fail "draft shape"
RD="$T/rules2"
$BIN rules draft CVE-2099-0300 --feeds-dir "$F" --rules-dir "$RD" --propose | jq -e '.mechanical==true' >/dev/null || fail "draft --propose"
[ "$($BIN rules show CVE-2099-0300 --rules-dir "$RD" | jq -r .proposed_by)" = "guet-draft" ] || fail "provenance missing"
v=$($BIN ask --file "$T/srv/ghsa.json" --repo "$T/ws/app" --rules-dir "$RD" | jq -r '.results[]|select(.cve=="CVE-2099-0300")|.verdict')
[ "$v" = "LIKELY" ] || fail "unapproved draft must stay LIKELY, got $v"
$BIN rules approve CVE-2099-0300 --by t --rules-dir "$RD" >/dev/null || fail "approve draft"
$BIN ask --file "$T/srv/ghsa.json" --repo "$T/ws/app" --rules-dir "$RD" | jq -e '.results[]|select(.cve=="CVE-2099-0300" and .verdict=="AFFECTED")|.conds[0].ev[0].file=="composer.lock"' >/dev/null || fail "approved draft did not give AFFECTED with lock evidence"
# multi-branch rule drawn from the changelog: 8.2.x and 8.3.x fixes both honoured, other branches unknown (never safe)
cat > "$T/r.json" <<'J'
{"cve":"CVE-2099-0200","title":"Gadget escape","product":"php","fix":"php >= 8.3.99 / 8.2.88","conditions":[{"kind":"version_lt","fixed":"8.3.99,8.2.88"},{"kind":"fact_is","key":"sapi","value":"fpm"}]}
J
R="$T/rules"; $BIN rules propose --file "$T/r.json" --rules-dir "$R" --by t >/dev/null || fail "multi-branch rule refused"
$BIN rules approve CVE-2099-0200 --by t --rules-dir "$R" >/dev/null || fail "approve"
verdict() { mkdir -p "$T/r/$1"; printf 'FROM php:%s\n' "$2" > "$T/r/$1/Dockerfile"; $BIN ask --file "$T/r.json" --repo "$T/r/$1" --rules-dir "$R" | jq -r '.results[0].verdict'; }
[ "$(verdict a 8.2.80-fpm)" = "AFFECTED" ] || fail "8.2.80 should be AFFECTED"
[ "$(verdict b 8.2.88-fpm)" = "NOT AFFECTED" ] || fail "8.2.88 is fixed"
[ "$(verdict c 8.3.50-fpm)" = "AFFECTED" ] || fail "8.3.50 should be AFFECTED"
[ "$(verdict d 8.1.10-fpm)" = "LIKELY" ] || fail "unlisted branch must be LIKELY"
echo "adapters: OK"

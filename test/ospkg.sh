#!/bin/sh
# OSV package check: exact name+version pairs go to OSV's batch endpoint, advisories become snapshot advisories with package ranges,
# non-CVE advisories are skipped, only the installed versions that are inside the range count. Fake OSV host, ~3 s. Needs jq, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""; trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=$(pwd)/bin/guet; F="$T/srv"; mkdir -p "$F/osv" "$T/ws/app"
# a repo with npm + composer + pypi + go
python3 - "$T/ws/app/package-lock.json" <<'PY'
import json, sys
json.dump({"name": "app", "lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.20"}, "node_modules/express": {"version": "4.21.2"}, "node_modules/minimist": {"version": "1.2.8"}, "node_modules/chai": {"version": "4.2.0", "dev": True}}}, open(sys.argv[1], 'w'), indent=2)
PY
python3 - "$T/ws/app/composer.lock" <<'PY'
import json, sys
json.dump({"packages": [{"name": "doctrine/dbal", "version": "2.5.13"}], "packages-dev": []}, open(sys.argv[1], 'w'), indent=4)
PY
printf 'requests==2.19.0\n' > "$T/ws/app/requirements.txt"
printf 'module x\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.6.0\n' > "$T/ws/app/go.mod"
python3 - "$F" <<'PY'
import json, sys
d = sys.argv[1]
def w(n, v): json.dump(v, open(d + '/' + n, 'w'))
w('osvpkg_hits.json', {'npm|lodash|4.17.20': ['GHSA-lodash-1', 'GHSA-nocve-9'], 'npm|chai|4.2.0': ['GHSA-chai-1'], 'Packagist|doctrine/dbal|2.5.13': ['GHSA-dbal-1'], 'PyPI|requests|2.19.0': ['PYSEC-req-1'], 'Go|github.com/gin-gonic/gin|1.6.0': ['GO-gin-1']})
w('osv/GHSA-lodash-1.json', {'id': 'GHSA-lodash-1', 'aliases': ['CVE-2099-1001'], 'summary': 'Prototype pollution in lodash', 'details': 'Long text of the advisory.', 'published': '2026-11-01T00:00:00Z', 'database_specific': {'severity': 'HIGH'},
  'affected': [{'package': {'name': 'lodash', 'ecosystem': 'npm'}, 'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '4.17.21'}]}]},
               {'package': {'name': 'lodash', 'ecosystem': 'npm'}, 'ranges': [{'type': 'GIT', 'events': [{'introduced': 'abcdef0123456789abcdef0123456789abcdef01'}, {'fixed': 'fedcba9876543210fedcba9876543210fedcba98'}]}]}]})
w('osv/GHSA-chai-1.json', {'id': 'GHSA-chai-1', 'aliases': ['CVE-2099-1005'], 'summary': 'chai flaw', 'database_specific': {'severity': 'CRITICAL'}, 'affected': [{'package': {'name': 'chai', 'ecosystem': 'npm'}, 'ranges': [{'events': [{'introduced': '0'}, {'fixed': '4.3.0'}]}]}]})
w('osv/GHSA-nocve-9.json', {'id': 'GHSA-nocve-9', 'aliases': [], 'summary': 'no CVE id', 'database_specific': {'severity': 'CRITICAL'}, 'affected': [{'package': {'name': 'lodash', 'ecosystem': 'npm'}, 'ranges': [{'events': [{'introduced': '0'}, {'fixed': '4.17.99'}]}]}]})
w('osv/GHSA-dbal-1.json', {'id': 'GHSA-dbal-1', 'aliases': ['CVE-2099-1002'], 'summary': 'dbal injection', 'database_specific': {'severity': 'MODERATE'},
  'affected': [{'package': {'name': 'doctrine/dbal', 'ecosystem': 'Packagist'}, 'ranges': [{'events': [{'introduced': '2.0.0'}, {'fixed': '2.5.14'}, {'introduced': '3.0.0'}, {'fixed': '3.1.2'}]}]}]})
w('osv/PYSEC-req-1.json', {'id': 'PYSEC-req-1', 'aliases': ['CVE-2099-1003'], 'summary': 'requests leaks', 'database_specific': {},
  'affected': [{'package': {'name': 'requests', 'ecosystem': 'PyPI'}, 'ranges': [{'events': [{'introduced': '0'}, {'fixed': '2.20.0'}]}]}]})
w('osv/GO-gin-1.json', {'id': 'GO-gin-1', 'aliases': ['CVE-2099-1004'], 'summary': 'gin dos', 'database_specific': {'severity': 'CRITICAL'},
  'affected': [{'package': {'name': 'github.com/gin-gonic/gin', 'ecosystem': 'Go'}, 'ranges': [{'events': [{'introduced': '0'}, {'last_affected': '1.7.0'}]}]}]})
PY
python3 test/feedsrv.py "$F" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do P=$(head -1 "$T/port" 2>/dev/null); [ -n "$P" ] && break; sleep 0.3; done; [ -n "$P" ] || fail "fake host did not start"
printf '{"repos":[{"name":"app","path":"%s/ws/app","team":"web"}]}' "$T" > "$T/m.json"
"$BIN" feeds fetch --feeds-dir "$T/fd" --manifest "$T/m.json" --sources ospkg --osv-url "http://127.0.0.1:$P" > "$T/o.json" || fail "feeds fetch"
if [ -n "$OSPKG_DEBUG" ]; then cat "$T/o.json"; ls "$F"; fi
S="$T/fd/advisories.json"
# exact pairs went to the batch endpoint, per ecosystem name used by OSV
for q in '"ecosystem":"npm"' '"ecosystem":"Packagist"' '"ecosystem":"PyPI"' '"ecosystem":"Go"'; do grep -q "$q" "$F/osvpkg_queries.log" || fail "no batch query for $q"; done
grep -q '"name":"lodash","ecosystem":"npm"},"version":"4.17.20"' "$F/osvpkg_queries.log" || fail "lodash must be queried with its exact version"
grep -q '"version":"1.2.8"' "$F/osvpkg_queries.log" || fail "every installed pair is queried (minimist 1.2.8)"
# advisories with a CVE alias, ranges in guet syntax, severity lower-cased
jq -e '[.advisories[]|select(.cve|test("CVE-2099-100"))]|length==5' "$S" >/dev/null || fail "five CVE advisories expected: $(jq -c '[.advisories[].cve]' "$S")"
jq -e '.advisories[]|select(.cve=="CVE-2099-1001")|.severity=="high" and .title=="Prototype pollution in lodash" and (.pkgs|length)==1 and .pkgs[0].affected=="< 4.17.21" and .pkgs[0].fixed=="4.17.21" and .pkgs[0].eco=="npm" and (.sources|index("ospkg"))' "$S" >/dev/null || fail "lodash advisory: $(jq -c '.advisories[]|select(.cve=="CVE-2099-1001")' "$S")"
jq -e '.advisories[]|select(.cve=="CVE-2099-1002")|(.pkgs|length)==1 and .pkgs[0].affected==">= 2.0.0, < 2.5.14 || >= 3.0.0, < 3.1.2" and .pkgs[0].fixed=="2.5.14"' "$S" >/dev/null || fail "several introduced/fixed pairs become one range with ||: $(jq -c '.advisories[]|select(.cve=="CVE-2099-1002")|.pkgs' "$S")"
jq -e '.advisories[]|select(.cve=="CVE-2099-1004")|.pkgs[0].affected=="<= 1.7.0"' "$S" >/dev/null || fail "last_affected becomes <="
jq -e '.advisories[]|select(.cve=="CVE-2099-1003")|.severity==""' "$S" >/dev/null || fail "unknown severity stays empty"
jq -e '[.advisories[].cve]|map(select(test("nocve")))|length==0' "$S" >/dev/null || fail "an advisory without a CVE id must be skipped"
jq -e '.errors|map(select(test("without a CVE id were skipped")))|length==1' "$S" >/dev/null || fail "the skipped advisory is reported: $(jq -c .errors "$S")"
jq -e '.advisories[]|select(.cve=="CVE-2099-1001")|.text=="Long text of the advisory."' "$S" >/dev/null || fail "the advisory text is stored (so the generic enrichment does not refetch it)"
jq -e '.advisories[]|select(.cve=="CVE-2099-1004")|.text=="gin dos"' "$S" >/dev/null || fail "no details: the summary is the text"
# details are cached: a second run makes no detail request
ls "$T/fd/osvpkg" | grep -q 'GHSA-lodash-1.json' || fail "details must be cached under <feeds>/osvpkg"
python3 - "$F" <<'PY'
import os, sys
for f in os.listdir(sys.argv[1] + '/osv'): os.remove(sys.argv[1] + '/osv/' + f)  # the host can no longer serve details: the cache must be enough
PY
"$BIN" feeds fetch --feeds-dir "$T/fd" --manifest "$T/m.json" --sources ospkg --osv-url "http://127.0.0.1:$P" > "$T/o2.json" || fail "second fetch"
jq -e '[.advisories[]|select(.cve|test("CVE-2099-100"))]|length==5' "$S" >/dev/null || fail "a cached run must keep the five advisories: $(cat "$T/o2.json" | head -c 300)"
# an advisory whose range does not contain any installed version is dropped (relevant()): express 4.21.2 has no entry here, and the git range of lodash was ignored
# nothing else came in (git ranges ignored, no empty package list)
jq -e '[.advisories[]|select(.pkgs|length==0)]|length==0' "$S" >/dev/null || fail "advisory without matching package"
# the review loop is unchanged: a mechanical rule can be drafted from it
"$BIN" rules draft CVE-2099-1001 --feeds-dir "$T/fd" --rules-dir "$T/rules" | jq -e '.conditions[0].kind=="package_version" and .conditions[0].packages[0].name=="lodash" and .product=="npm"' >/dev/null || fail "mechanical draft"
# bulk approval by a human: only mechanical package rules at or above the threshold; refused for an agent; unknown severity is never auto-approved
GUET_NO_APPROVE=1 "$BIN" rules approve-package --min-severity high --by ana --feeds-dir "$T/fd" --rules-dir "$T/rules" >/dev/null 2>&1; [ $? -eq 3 ] || fail "approve-package must be refused under GUET_NO_APPROVE=1"
"$BIN" rules approve-package --min-severity high --feeds-dir "$T/fd" --rules-dir "$T/rules" >/dev/null 2>&1; [ $? -ne 0 ] || fail "approve-package needs --by"
"$BIN" rules approve-package --by ana --feeds-dir "$T/fd" --rules-dir "$T/rules" >/dev/null 2>&1; [ $? -ne 0 ] || fail "approve-package needs --min-severity"
"$BIN" rules approve-package --min-severity high --by ana --feeds-dir "$T/fd" --rules-dir "$T/rules" > "$T/ap.json" || fail "approve-package"
jq -e '.approved==3 and (.cves|sort==["CVE-2099-1001","CVE-2099-1004","CVE-2099-1005"]) and .below_threshold==1 and .no_severity==1 and .by=="ana"' "$T/ap.json" >/dev/null || fail "only HIGH+CRITICAL are approved (lodash high, gin and chai critical; dbal moderate is below; requests has no severity): $(cat "$T/ap.json")"
jq -e '.approved_by=="ana" and .approved_at>0 and .proposed_by=="guet-draft" and .conditions[0].kind=="package_version"' "$T/rules/approved/CVE-2099-1001.json" >/dev/null || fail "approved rule records who approved it"
[ ! -e "$T/rules/approved/CVE-2099-1002.json" ] && [ ! -e "$T/rules/approved/CVE-2099-1003.json" ] || fail "below-threshold / unknown-severity rules must stay unapproved"
# and the scan now finds them, with the exact installed version in the evidence
"$BIN" scan --workspace "$T/ws" --feeds-dir "$T/fd" --rules-dir "$T/rules" --full > "$T/scan.ndjson"; [ $? -eq 90 ] || fail "scan exit 90 (affected)"
if [ -n "$OSPKG_DEBUG" ]; then jq -c "select(.event==\"verdict\")|{repo,cve,verdict,reason:.reason[0:100]}" "$T/scan.ndjson"; fi
[ "$(jq -r 'select(.event=="verdict" and .cve=="CVE-2099-1001")|.verdict' "$T/scan.ndjson")" = "AFFECTED" ] || fail "lodash 4.17.20 < 4.17.21 must be AFFECTED"
[ "$(jq -r 'select(.event=="verdict" and .cve=="CVE-2099-1004")|.verdict' "$T/scan.ndjson")" = "AFFECTED" ] || fail "gin v1.6.0 <= 1.7.0 must be AFFECTED"
[ "$(jq -r 'select(.event=="verdict" and .cve=="CVE-2099-1002")|.verdict' "$T/scan.ndjson")" != "AFFECTED" ] || fail "an unapproved rule must not decide"
# dev-only: chai 4.2.0 is only a dev dependency (the lock says "dev": true): LIKELY (not AFFECTED), flagged dev_only in the ledger and the dashboard data; lodash (production) is not
[ "$(jq -r 'select(.event=="verdict" and .cve=="CVE-2099-1005")|.verdict' "$T/scan.ndjson")" = "LIKELY" ] || fail "a dev-only affected package must not be AFFECTED: $(jq -r 'select(.cve=="CVE-2099-1005")|.verdict+" "+.reason' "$T/scan.ndjson")"
jq -r 'select(.event=="verdict" and .cve=="CVE-2099-1005")|.reason' "$T/scan.ndjson" | grep -q 'only in dev dependencies' || fail "the reason says it is only a dev dependency"
SW="$T/sw"; mkdir -p "$SW"; cp -r "$T/fd" "$SW/feeds"; cp -r "$T/rules" "$SW/rules"
"$BIN" sweep --state-dir "$SW" --manifest - < "$T/m.json" | jq -e '.success' >/dev/null || fail "sweep with package rules"
"$BIN" dashboard data --state-dir "$SW" --feeds-dir "$SW/feeds" > "$T/dd.json"
jq -e '[.findings[]|select(.cve=="CVE-2099-1005")][0]|.dev_only==true and .verdict=="LIKELY"' "$T/dd.json" >/dev/null || fail "dashboard data: dev_only finding: $(jq -c '[.findings[]|select(.cve=="CVE-2099-1005")]' "$T/dd.json")"
jq -e '[.findings[]|select(.cve=="CVE-2099-1001")][0]|.dev_only==false and .verdict=="AFFECTED"' "$T/dd.json" >/dev/null || fail "a production package is not dev_only"
jq -r '[.findings[]|select(.cve=="CVE-2099-1005")][0].trace' "$T/dd.json" | grep -q 'only a DEVELOPMENT dependency' || fail "the trace says the scope"
# summary, approvals log, undo
SD="$T/st"; mkdir -p "$SD"
"$BIN" rules summary --feeds-dir "$T/fd" --rules-dir "$T/rules" | jq -e '(.severities|map({(.severity):[.pending,.approved]})|add)|(.critical==[0,2] and .high==[0,1] and .medium==[1,0] and .low==[0,0])' >/dev/null || fail "summary per severity (critical: gin approved; high: lodash approved; medium: dbal pending; requests has no severity): $("$BIN" rules summary --feeds-dir "$T/fd" --rules-dir "$T/rules" | head -c 300)"
"$BIN" rules approve-package --min-severity medium --by bob --feeds-dir "$T/fd" --rules-dir "$T/rules" --state-dir "$SD" | jq -e '.approved==1 and .cves==["CVE-2099-1002"]' >/dev/null || fail "second batch (medium) approves dbal only"
"$BIN" approvals list --state-dir "$SD" | jq -e 'length==1 and .[0].by=="bob" and .[0].action=="approve" and .[0].count==1 and .[0].min_severity=="medium" and .[0].ts>0' >/dev/null || fail "approvals log: $("$BIN" approvals list --state-dir "$SD")"
GUET_NO_APPROVE=1 "$BIN" rules revoke-package --by bob --rules-dir "$T/rules" --state-dir "$SD" >/dev/null 2>&1; [ $? -eq 3 ] || fail "revoke is human-only"
"$BIN" rules revoke-package --rules-dir "$T/rules" --state-dir "$SD" >/dev/null 2>&1; [ $? -ne 0 ] || fail "revoke needs --by"
"$BIN" rules revoke-package --by ana --rules-dir "$T/rules" --state-dir "$SD" | jq -e '.revoked==1 and .batch_by=="bob" and .by=="ana"' >/dev/null || fail "revoke undoes the LAST batch"
[ ! -e "$T/rules/approved/CVE-2099-1002.json" ] && [ -e "$T/rules/approved/CVE-2099-1001.json" ] || fail "only the last batch's rules are removed; earlier approvals stay"
"$BIN" rules revoke-package --by ana --rules-dir "$T/rules" --state-dir "$SD" | jq -e '.revoked==0' >/dev/null || fail "a batch is undone once"
"$BIN" approvals list --state-dir "$SD" | jq -e 'length==2 and .[0].action=="revoke" and .[0].by=="ana" and .[0].count==1' >/dev/null || fail "the revoke is logged"
# the dashboard carries both
mkdir -p "$SD/rules"; cp -r "$T/rules/approved" "$SD/rules/"
"$BIN" dashboard data --state-dir "$SD" --feeds-dir "$T/fd" | jq -e '(.pkg_rules|map(select(.severity=="critical"))[0].approved==2) and (.approvals|length)==2 and (.approvals|all(.cves|length==0))' >/dev/null || fail "dashboard data: pkg_rules and approvals"
echo "ospkg: OK"

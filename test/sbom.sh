#!/bin/sh
# M3 SBOM test: CycloneDX / syft / SPDX JSON ingest, purl mapping, "an SBOM is a complete inventory" (absence = proof),
# php from an image SBOM, manifest-referenced (image) SBOMs, unreadable SBOM = error event, feeds from SBOMs, speed. ~4 s.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
FX=test/sbom-fixtures
rule() { # cve product name affected
  printf '{"cve":"%s","title":"t","product":"%s","conditions":[{"kind":"package_version","packages":[{"name":"%s","affected":"%s"}]}]}' "$1" "$2" "$3" "$4" > "$T/$1.json"
  $BIN rules propose --file "$T/$1.json" --rules-dir "$T/rules" --by t >/dev/null && $BIN rules approve "$1" --by t --rules-dir "$T/rules" >/dev/null || fail "rule $1 refused: $($BIN rules validate --file "$T/$1.json" 2>&1)"
}
ask() { $BIN ask --file "$T/$1.json" --repo "$2" --rules-dir "$T/rules" "${@:4}" 2>/dev/null | jq -r "${3:-.results[0].verdict}"; }
# (sh has no ${@:4}; keep it simple)
ask() { $BIN ask --file "$T/$1.json" --repo "$2" --rules-dir "$T/rules" 2>/dev/null | jq -r "${3:-.results[0].verdict}"; }

# purl mapping per ecosystem (CycloneDX)
C=$FX/cdx-app
rule CVE-2099-4001 npm lodash "< 4.17.21"
[ "$(ask CVE-2099-4001 $C)" = "AFFECTED" ] || fail "npm lodash from CycloneDX"
[ "$(ask CVE-2099-4001 $C '.results[0].conds[0].ev[0].file')" = "bom.json" ] || fail "evidence file"
[ "$(ask CVE-2099-4001 $C '.results[0].conds[0].ev[0].line')" = "$(grep -n '"purl": "pkg:npm/lodash@4.17.20"' $C/bom.json | head -1 | cut -d: -f1)" ] || fail "evidence line = the purl line"
rule CVE-2099-4002 npm "@babel/core" "< 7.1.0"
[ "$(ask CVE-2099-4002 $C)" = "AFFECTED" ] || fail "scoped npm name (%40) must decode"
rule CVE-2099-4003 maven org.apache.logging.log4j:log4j-core "< 2.17.0"
[ "$(ask CVE-2099-4003 $C)" = "AFFECTED" ] || fail "maven purl group/artifact"
rule CVE-2099-4004 go github.com/gin-gonic/gin "< 1.7.7"
[ "$(ask CVE-2099-4004 $C)" = "AFFECTED" ] || fail "golang purl"
rule CVE-2099-4005 pypi Django ">= 2.2, < 2.2.28"
[ "$(ask CVE-2099-4005 $C)" = "AFFECTED" ] || fail "pypi purl, name case"
rule CVE-2099-4006 composer guzzlehttp/guzzle "< 7.4.5"
[ "$(ask CVE-2099-4006 $C)" = "AFFECTED" ] || fail "composer purl"
rule CVE-2099-4007 npm jest "< 28"
[ "$(ask CVE-2099-4007 $C)" = "LIKELY" ] || fail "CycloneDX scope=excluded (nested component) must be dev -> LIKELY"
# an SBOM is a complete inventory of each ecosystem it covers
rule CVE-2099-4008 npm left-pad "< 9"
[ "$(ask CVE-2099-4008 $C)" = "NOT REACHABLE" ] || fail "absent npm package in an SBOM that lists npm packages = NOT REACHABLE"
rule CVE-2099-4009 pypi numpy "< 9"
[ "$(ask CVE-2099-4009 $C)" = "NOT REACHABLE" ] || fail "absent pypi package, pypi covered by the SBOM"
# syft JSON (image) and SPDX
Y=$FX/syft-image
rule CVE-2099-4010 pypi requests "< 2.20.0"
[ "$(ask CVE-2099-4010 $Y)" = "AFFECTED" ] || fail "syft pypi requests"
rule CVE-2099-4011 pypi urllib3 "< 1.24.2"
[ "$(ask CVE-2099-4011 $Y)" = "AFFECTED" ] || fail "syft transitive urllib3"
rule CVE-2099-4012 maven org.yaml:snakeyaml "< 1.31"
[ "$(ask CVE-2099-4012 $Y)" = "AFFECTED" ] || fail "syft maven"
rule CVE-2099-4013 npm express "< 4.17.3"
[ "$(ask CVE-2099-4013 $Y)" = "AFFECTED" ] || fail "syft npm"
S=$FX/spdx-app
[ "$(ask CVE-2099-4005 $S)" = "AFFECTED" ] || fail "SPDX purl externalRef (django)"
[ "$(ask CVE-2099-4003 $S)" = "AFFECTED" ] || fail "SPDX purl externalRef (log4j)"
[ "$(ask CVE-2099-4008 $S)" = "NOT AFFECTED" ] || fail "SBOM with no npm packages and no npm manifest: not an npm project"
echo CVE-2026-150630 > "$T/CVE-2026-150630.json"
# php: an upstream binary in the image SBOM sets the version; distro packages never do
ask CVE-2026-150630 $Y '.results[0].conds[0].ev[0].text' | grep -q 'SBOM binary' || fail "php version from pkg:generic/php"
[ "$(ask CVE-2026-150630 $Y '.results[0].conds[0].status')" = "true" ] || fail "php 8.3.36 < 8.3.38 from the SBOM"
# bad SBOM: warning on stderr, never silently ignored in scan
$BIN inventory --repo $FX/bad 2>&1 >/dev/null | grep -q 'unreadable' || fail "bad SBOM not reported"
# manifest-referenced SBOM (image SBOM not committed in the repo) + missing / unreadable SBOM = error events
$BIN scan --workspace $FX/ws --manifest $FX/ws/repos.json --rules-dir "$T/rules" > "$T/scan.ndjson"; code=$?
[ -n "$(jq -c 'select(.event=="verdict" and .repo=="img-svc" and .cve=="CVE-2099-4010" and .verdict=="AFFECTED")' "$T/scan.ndjson")" ] || fail "image SBOM via manifest did not decide: $(cat "$T/scan.ndjson" | head -c 400)"
[ -n "$(jq -c 'select(.event=="verdict" and .repo=="img-svc" and .cve=="CVE-2026-150630" and .verdict=="NOT REACHABLE")' "$T/scan.ndjson")" ] || fail "php rule on the image repo: the Dockerfile says fpm, so a mod_php-only CVE is NOT REACHABLE"
[ -n "$(jq -c 'select(.event=="error" and .repo=="ghost-sbom")' "$T/scan.ndjson")" ] || fail "missing sbom path must be an error event"
[ $code -ne 0 ] || fail "exit code with an error event"
mkdir -p "$T/w2/r"; cp $FX/bad/bom.json "$T/w2/r/"
$BIN scan --workspace "$T/w2" > "$T/s2.ndjson"; [ -n "$(jq -c 'select(.event=="error" and .repo=="r")' "$T/s2.ndjson")" ] || fail "unreadable committed SBOM must be an error event"

# feeds: GHSA asked for the packages found in committed SBOMs and manifest SBOMs
mkdir -p "$T/srv" "$T/ws/app" "$T/ws/sboms"; cp $C/bom.json "$T/ws/app/bom.json"; cp $FX/ws/sboms/img-svc.json "$T/ws/sboms/"
printf '{"repos":[{"name":"app","path":"app"},{"name":"img","path":"app","sbom":"sboms/img-svc.json"}]}' > "$T/ws/repos.json"
python3 - "$T/srv" <<'PY'
import json, sys
d = sys.argv[1]
def adv(cve, eco, pkg, rng, fixed): return {"ghsa_id": "GHSA-%s" % cve[-4:], "cve_id": cve, "summary": cve + " bug", "severity": "high", "published_at": "2026-12-01T00:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": eco, "name": pkg}, "vulnerable_version_range": rng, "first_patched_version": fixed}]}
json.dump([adv("CVE-2099-0900", "npm", "lodash", "< 4.17.21", "4.17.21"), adv("CVE-2099-0901", "npm", "lodash", ">= 5.0.0", "5.0.1")], open(d + "/ghsa_npm.json", "w"))
json.dump([adv("CVE-2099-0902", "pip", "requests", "< 2.20.0", "2.20.0")], open(d + "/ghsa_pip.json", "w"))
PY
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake host did not start"
export GUET_GHSA_URL="http://127.0.0.1:$PORT" GUET_FEED_SOURCES=ghsa
$BIN feeds fetch --feeds-dir "$T/f" --workspace "$T/ws" --manifest "$T/ws/repos.json" > "$T/out.json" || fail "fetch: $(cat "$T/out.json")"
[ "$(jq '.errors|length' "$T/out.json")" = 0 ] || fail "errors: $(jq -c .errors "$T/out.json")"
adv() { jq -c --arg c "$1" '.advisories[]|select(.cve==$c)' "$T/f/advisories.json"; }
[ -n "$(adv CVE-2099-0900)" ] || fail "lodash advisory from a committed SBOM lost"
[ -z "$(adv CVE-2099-0901)" ] || fail "advisory for a version we do not run was kept"
[ -n "$(adv CVE-2099-0902)" ] || fail "requests advisory (only in the manifest-referenced image SBOM) lost"

# speed: a 20,000-component CycloneDX
python3 - "$T/big" <<'PY'
import json, sys, os
d = sys.argv[1]; os.makedirs(d)
json.dump({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "pkg-%d" % i, "version": "1.%d.0" % i, "purl": "pkg:npm/pkg-%d@1.%d.0" % (i, i), "scope": "required"} for i in range(20000)]}, open(d + "/bom.json", "w"), indent=2)
PY
rule CVE-2099-4099 npm pkg-19999 "< 2.0.0"
start=$(date +%s%N); v=$(ask CVE-2099-4099 "$T/big"); end=$(date +%s%N)
[ "$v" = "AFFECTED" ] || fail "big SBOM verdict $v"
ms=$(( (end-start)/1000000 )); [ "$ms" -lt 6000 ] || fail "20k-component SBOM took ${ms} ms"
echo "sbom: OK (20k components in ${ms} ms)"

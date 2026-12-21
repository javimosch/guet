#!/bin/sh
# M3 python test: PEP 440 ordering, requirements.txt (compiled / hashed / hand-written / -r includes),
# poetry.lock (old category + new groups), "absence is not proof" for partial files, GHSA pip. ~2 s.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
pv() { got=$($BIN semver "$1" "$2" pep440 | jq -r .match); [ "$got" = "$3" ] || fail "pep440 '$1' '$2' = $got, want $3"; }
pv 1.0a1 "< 1.0" true; pv 1.0rc1 "> 1.0b2" true; pv 1.0 "< 1.0.post1" true; pv 1.0.dev1 "< 1.0a1" true
pv 1.0.0 "= 1.0" true; pv 1!1.0 "> 2.0" true; pv 1.0+local "= 1.0" true; pv 2.4 "< 2.10" true
pv 1.0-1 "> 1.0" true; pv 1.0.alpha1 "= 1.0a1" true; pv 1.0a2 "< 1.0a10" true; pv 1.0.post1.dev1 "< 1.0.post1" true
pv foo "< 1.0" unknown; pv 2.2 ">= 2.2, < 2.2.28" true; pv 2.2.28 ">= 2.2, < 2.2.28" false

rule() { # cve name affected
  printf '{"cve":"%s","title":"t","product":"pypi","conditions":[{"kind":"package_version","packages":[{"name":"%s","affected":"%s"}]}]}' "$1" "$2" "$3" > "$T/$1.json"
  $BIN rules propose --file "$T/$1.json" --rules-dir "$T/rules" --by t >/dev/null && $BIN rules approve "$1" --by t --rules-dir "$T/rules" >/dev/null || fail "rule $1 refused: $($BIN rules validate --file "$T/$1.json" 2>&1)"
}
ask() { $BIN ask --file "$T/$1.json" --repo "$2" --rules-dir "$T/rules" | jq -r "${3:-.results[0].verdict}"; }
FX=test/py-fixtures
rule CVE-2099-9001 requests "< 2.20.0"
[ "$(ask CVE-2099-9001 $FX/py-compiled)" = "AFFECTED" ] || fail "compiled requests 2.19.1"
[ "$(ask CVE-2099-9001 $FX/py-compiled '.results[0].conds[0].ev[0].line')" = "$(grep -n '^requests==' $FX/py-compiled/requirements.txt | cut -d: -f1)" ] || fail "compiled evidence line"
[ "$(ask CVE-2099-9001 $FX/py-hashed)" = "AFFECTED" ] || fail "hashed requests"
[ "$(ask CVE-2099-9001 $FX/py-hashed '.results[0].conds[0].ev[0].line')" = "$(grep -n '^requests==' $FX/py-hashed/requirements.txt | cut -d: -f1)" ] || fail "hashed evidence line"
rule CVE-2099-9002 urllib3 "< 1.24.2"
[ "$(ask CVE-2099-9002 $FX/py-compiled)" = "AFFECTED" ] || fail "transitive urllib3 1.23 in a compiled lock"
rule CVE-2099-9003 Django ">= 2.2, < 2.2.28"
[ "$(ask CVE-2099-9003 $FX/py-compiled)" = "AFFECTED" ] || fail "name case + 2.2 vs range (compiled)"
[ "$(ask CVE-2099-9003 $FX/py-poetry-new)" = "AFFECTED" ] || fail "poetry 2.x groups main+dev must be prod"
rule CVE-2099-9004 numpy "< 9.0.0"
[ "$(ask CVE-2099-9004 $FX/py-compiled)" = "NOT REACHABLE" ] || fail "absent package in a COMPLETE lock is NOT REACHABLE"
[ "$(ask CVE-2099-9004 $FX/py-poetry-old)" = "NOT REACHABLE" ] || fail "absent package in poetry.lock is NOT REACHABLE"
# a hand-written requirements.txt is NOT a complete lock: absence is not proof
[ "$(ask CVE-2099-9004 $FX/py-partial)" = "LIKELY" ] || fail "absence in a partial requirements.txt must be LIKELY"
[ "$(ask CVE-2099-9001 $FX/py-partial)" = "AFFECTED" ] || fail "pinned direct dep in a partial file is still AFFECTED"
rule CVE-2099-9005 flask "< 3.0"
[ "$(ask CVE-2099-9005 $FX/py-partial)" = "LIKELY" ] || fail "unpinned flask>=2.0 must be LIKELY"
rule CVE-2099-9006 pytest "< 8"
[ "$(ask CVE-2099-9006 $FX/py-partial)" = "LIKELY" ] || fail "dev-only pytest (-r requirements-dev.txt) must be LIKELY"
[ "$(ask CVE-2099-9006 $FX/py-poetry-old)" = "LIKELY" ] || fail "poetry category=dev must be LIKELY"
rule CVE-2099-9007 pytest-cov "< 5"
[ "$(ask CVE-2099-9007 $FX/py-poetry-new)" = "LIKELY" ] || fail "poetry groups=[dev] must be LIKELY"
rule CVE-2099-9008 typing-extensions "< 4.1.0"
[ "$(ask CVE-2099-9008 $FX/py-partial)" = "AFFECTED" ] || fail "Typing_Extensions normalisation + env marker"
rule CVE-2099-9009 django "< 99"
[ "$(ask CVE-2099-9009 $FX/py-partial)" = "LIKELY" ] || fail "direct reference (name @ url) must be LIKELY"
# environments and bare projects
[ "$(ask CVE-2099-9001 $FX/py-venv)" = "LIKELY" ] || fail ".venv requirements must not be read; app.py alone is unpinned -> LIKELY"
[ "$(ask CVE-2099-9001 $FX/py-bare)" = "LIKELY" ] || fail "python project without any manifest must be LIKELY"
[ "$(ask CVE-2099-9001 test/fixtures/node-app)" = "NOT AFFECTED" ] || fail "non-python repo must be NOT AFFECTED"
printf '{"cve":"CVE-2099-9100","title":"t","product":"pypi","conditions":[{"kind":"package_version","packages":[{"name":"-bad","affected":"< 1"}]}]}' > "$T/b.json"
$BIN rules validate --file "$T/b.json" >/dev/null 2>&1 && fail "bad pypi name accepted"

# feeds: GHSA for ecosystem=pip, names normalised, filtered by installed versions
mkdir -p "$T/srv" "$T/ws"; cp -r $FX/py-compiled $T/ws/svc
python3 - "$T/srv" <<'PY'
import json, sys
d = sys.argv[1]
def adv(cve, pkg, rng, fixed): return {"ghsa_id": "GHSA-%s" % cve[-4:], "cve_id": cve, "summary": cve + " bug", "severity": "high", "published_at": "2026-12-01T00:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": "pip", "name": pkg}, "vulnerable_version_range": rng, "first_patched_version": fixed}]}
json.dump([adv("CVE-2099-0600", "Django", ">= 2.2, < 2.2.28", "2.2.28"), adv("CVE-2099-0601", "django", ">= 3.0, < 3.2", "3.2"), adv("CVE-2099-0602", "urllib3", "< 1.26.5", "1.26.5")], open(d + "/ghsa_pip.json", "w"))
PY
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake host did not start"
export GUET_GHSA_URL="http://127.0.0.1:$PORT" GUET_FEED_SOURCES=ghsa
$BIN feeds fetch --feeds-dir "$T/f" --workspace "$T/ws" > "$T/out.json" || fail "fetch: $(cat "$T/out.json")"
[ "$(jq '.errors|length' "$T/out.json")" = 0 ] || fail "errors: $(jq -c .errors "$T/out.json")"
tr "," "\n" < "$T/srv/ghsa_affects_pip" | grep -qx "django" && tr "," "\n" < "$T/srv/ghsa_affects_pip" | grep -qx "urllib3" || fail "pip affects list: $(cat "$T/srv/ghsa_affects_pip")"
adv() { jq -c --arg c "$1" '.advisories[]|select(.cve==$c)' "$T/f/advisories.json"; }
[ -n "$(adv CVE-2099-0600)" ] || fail "Django advisory (name case) lost"
[ -z "$(adv CVE-2099-0601)" ] || fail "django 3.x advisory kept although only 2.2 is installed"
[ "$(adv CVE-2099-0600 | jq -r '.pkgs[0]|"\(.eco) \(.name)"')" = "pypi django" ] || fail "pkgs eco/name: $(adv CVE-2099-0600)"
RD="$T/rules2"
$BIN rules draft CVE-2099-0602 --feeds-dir "$T/f" --rules-dir "$RD" --propose >/dev/null || fail "draft"
$BIN rules approve CVE-2099-0602 --by t --rules-dir "$RD" >/dev/null
[ -n "$($BIN scan --workspace "$T/ws" --feeds-dir "$T/f" --rules-dir "$RD" | jq -c 'select(.event=="verdict" and .cve=="CVE-2099-0602" and .verdict=="AFFECTED")')" ] || fail "scan: urllib3 1.23 must be AFFECTED"
echo "python: OK"

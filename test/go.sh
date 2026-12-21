#!/bin/sh
# M3 go test: go.mod (require / replace / indirect / +incompatible / pseudo-versions), go.sum inference for go < 1.17,
# completeness (go >= 1.17), GHSA ecosystem=go. Fixtures generated with the real go toolchain. ~2 s.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
sv() { got=$($BIN semver "$1" "$2" | jq -r .match); [ "$got" = "$3" ] || fail "semver '$1' '$2' = $got, want $3"; }
sv v1.7.0 "< 1.7.7" true;  sv v1.7.7 "< 1.7.7" false;  sv v2.0.0+incompatible "< 2.1.0" true
sv v0.0.0-20210405180319-a5a99cb37ef4 "< 0.0.0-20210510120150-4163338589ed" true
sv v0.0.0-20210510120150-4163338589ed "< 0.0.0-20210510120150-4163338589ed" false
sv v1.2.4-0.20210101000000-abcdef123456 "< 1.2.4" true;  sv v0.5.1 ">= 0.5.0, < 0.5.2" true

rule() { # cve name affected
  printf '{"cve":"%s","title":"t","product":"go","conditions":[{"kind":"package_version","packages":[{"name":"%s","affected":"%s"}]}]}' "$1" "$2" "$3" > "$T/$1.json"
  $BIN rules propose --file "$T/$1.json" --rules-dir "$T/rules" --by t >/dev/null && $BIN rules approve "$1" --by t --rules-dir "$T/rules" >/dev/null || fail "rule $1 refused: $($BIN rules validate --file "$T/$1.json" 2>&1)"
}
ask() { $BIN ask --file "$T/$1.json" --repo "$2" --rules-dir "$T/rules" | jq -r "${3:-.results[0].verdict}"; }
FX=test/go-fixtures
rule CVE-2099-6001 github.com/gin-gonic/gin "< 1.7.7"
[ "$(ask CVE-2099-6001 $FX/go-modern)" = "AFFECTED" ] || fail "gin v1.7.0 (// indirect still builds) must be AFFECTED"
[ "$(ask CVE-2099-6001 $FX/go-modern '.results[0].conds[0].ev[0].line')" = "$(grep -n 'gin-gonic/gin' $FX/go-modern/go.mod | cut -d: -f1)" ] || fail "evidence line"
rule CVE-2099-6002 golang.org/x/net "< 0.0.0-20210510120150-4163338589ed"
[ "$(ask CVE-2099-6002 $FX/go-modern)" = "AFFECTED" ] || fail "pseudo-version x/net must be AFFECTED"
rule CVE-2099-6003 gopkg.in/yaml.v2 "< 2.2.8"
[ "$(ask CVE-2099-6003 $FX/go-modern)" = "NOT REACHABLE" ] || fail "yaml.v2 v2.2.8 is fixed"
rule CVE-2099-6004 GitHub.com/Gin-Gonic/GIN ">= 1.0.0, < 1.7.1"
[ "$(ask CVE-2099-6004 $FX/go-modern)" = "AFFECTED" ] || fail "module path matching must be case-insensitive"
rule CVE-2099-6005 example.com/not/there "< 9.0.0"
[ "$(ask CVE-2099-6005 $FX/go-modern)" = "NOT REACHABLE" ] || fail "absent module in a go >= 1.17 go.mod is NOT REACHABLE"
# go < 1.17: go.mod lacks transitive modules -> go.sum is read as a labelled inference, absence is not proof
[ "$(ask CVE-2099-6002 $FX/go-old)" = "AFFECTED" ] || fail "go.sum inference should find x/net"
ask CVE-2099-6002 $FX/go-old '.results[0].conds[0].ev[0].text' | grep -q 'inferred from go.sum' || fail "inference not labelled"
[ "$(ask CVE-2099-6002 $FX/go-old '.results[0].conds[0].ev[0].file')" = "go.sum" ] || fail "inference evidence file"
[ "$(ask CVE-2099-6005 $FX/go-old)" = "LIKELY" ] || fail "absence in a go 1.16 module must be LIKELY"
[ "$(ask CVE-2099-6001 $FX/go-old)" = "AFFECTED" ] || fail "direct require in go.mod still decides (go 1.16)"
# replace directives
rule CVE-2099-6006 github.com/foo/lib "< 1.3.0"
[ "$(ask CVE-2099-6006 $FX/go-replace)" = "AFFECTED" ] || fail "plain require"
rule CVE-2099-6007 github.com/bar/other "< 2.1.0"
[ "$(ask CVE-2099-6007 $FX/go-replace)" = "AFFECTED" ] || fail "+incompatible version"
rule CVE-2099-6008 github.com/old/pkg "< 9.0.0"
[ "$(ask CVE-2099-6008 $FX/go-replace)" = "LIKELY" ] || fail "replaced module path must be LIKELY (the code is the fork's)"
rule CVE-2099-6009 github.com/fork/pkg "< 1.0.6"
[ "$(ask CVE-2099-6009 $FX/go-replace)" = "AFFECTED" ] || fail "replacement target version must be inventoried"
rule CVE-2099-6010 example.com/local "< 9.0.0"
[ "$(ask CVE-2099-6010 $FX/go-replace)" = "LIKELY" ] || fail "local-path replace must be LIKELY"
# bare / vendored / non-go
[ "$(ask CVE-2099-6001 $FX/go-bare)" = "LIKELY" ] || fail ".go files without go.mod must be LIKELY"
rule CVE-2099-6011 github.com/hidden/mod "< 9.0.0"
[ "$(ask CVE-2099-6011 $FX/go-vendor)" = "NOT REACHABLE" ] || fail "vendor/ must not be inventoried as the module's own deps"
[ "$(ask CVE-2099-6001 test/fixtures/node-app)" = "NOT AFFECTED" ] || fail "non-go repo must be NOT AFFECTED"
printf '{"cve":"CVE-2099-6100","title":"t","product":"go","conditions":[{"kind":"package_version","packages":[{"name":"bad module!","affected":"< 1"}]}]}' > "$T/b.json"
$BIN rules validate --file "$T/b.json" >/dev/null 2>&1 && fail "bad go module path accepted"

# feeds: GHSA ecosystem=go, filtered by installed versions
mkdir -p "$T/srv" "$T/ws"; cp -r $FX/go-modern $T/ws/svc
python3 - "$T/srv" <<'PY'
import json, sys
d = sys.argv[1]
def adv(cve, pkg, rng, fixed): return {"ghsa_id": "GHSA-%s" % cve[-4:], "cve_id": cve, "summary": cve + " bug", "severity": "high", "published_at": "2026-12-01T00:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": "go", "name": pkg}, "vulnerable_version_range": rng, "first_patched_version": fixed}]}
json.dump([adv("CVE-2099-0700", "github.com/gin-gonic/gin", "< 1.7.7", "1.7.7"), adv("CVE-2099-0701", "github.com/gin-gonic/gin", ">= 1.8.0, < 1.9.1", "1.9.1"), adv("CVE-2099-0702", "golang.org/x/net", "< 0.0.0-20210510120150-4163338589ed", "0.0.0-20210510120150-4163338589ed")], open(d + "/ghsa_go.json", "w"))
PY
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake host did not start"
export GUET_GHSA_URL="http://127.0.0.1:$PORT" GUET_FEED_SOURCES=ghsa
$BIN feeds fetch --feeds-dir "$T/f" --workspace "$T/ws" > "$T/out.json" || fail "fetch: $(cat "$T/out.json")"
[ "$(jq '.errors|length' "$T/out.json")" = 0 ] || fail "errors: $(jq -c .errors "$T/out.json")"
tr "," "\n" < "$T/srv/ghsa_affects_go" | grep -qx "github.com/gin-gonic/gin" || fail "go affects list: $(cat "$T/srv/ghsa_affects_go")"
adv() { jq -c --arg c "$1" '.advisories[]|select(.cve==$c)' "$T/f/advisories.json"; }
[ -n "$(adv CVE-2099-0700)" ] || fail "relevant gin advisory lost"
[ -z "$(adv CVE-2099-0701)" ] || fail "gin 1.8-1.9 advisory kept although v1.7.0 is installed"
[ "$(adv CVE-2099-0702 | jq -r '.pkgs[0].eco')" = "go" ] || fail "eco not recorded"
RD="$T/rules2"
$BIN rules draft CVE-2099-0702 --feeds-dir "$T/f" --rules-dir "$RD" --propose >/dev/null || fail "draft"
$BIN rules approve CVE-2099-0702 --by t --rules-dir "$RD" >/dev/null
[ -n "$($BIN scan --workspace "$T/ws" --feeds-dir "$T/f" --rules-dir "$RD" | jq -c 'select(.event=="verdict" and .cve=="CVE-2099-0702" and .verdict=="AFFECTED")')" ] || fail "scan: x/net must be AFFECTED"
echo "go: OK"

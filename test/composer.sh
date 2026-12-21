#!/bin/sh
# M3 test: version-range engine + the package_version condition on composer.lock. ~1 s. Needs jq.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
n=0
sv() { # version range expected
  got=$($BIN semver "$1" "$2" | jq -r .match); n=$((n+1))
  [ "$got" = "$3" ] || fail "semver '$1' '$2' = $got, want $3"
}
sv 1.0.0 "< 2.0.0" true;            sv 2.0.0 "< 2.0.0" false;        sv 2.0.0 "<= 2.0.0" true
sv 1.5 "< 1.5.1" true;              sv v1.2.3 ">= 1.2.3, < 1.2.4" true; sv 1.2.4 ">= 1.2.3, < 1.2.4" false
sv 0.9.0 ">= 1.0.0, < 1.5.2 || < 0.9.4" true;  sv 1.7.0 ">= 1.0.0, < 1.5.2 || < 0.9.4" false
sv 1.0.0-beta "< 1.0.0" true;       sv 1.0.0-rc2 "> 1.0.0-rc1" true;  sv 1.0.0 "> 1.0.0-rc1" true
sv dev-main "< 2.0.0" unknown;      sv 10.x-dev "< 2.0.0" unknown;    sv 2.0.0 "= 2.0.0" true
sv 2.0.0 "2.0.0" true;              sv 2.0.1 "!= 2.0.0" true;         sv 1.0.0 "< abc" unknown
sv 12.10.0 "< 12.9.0" false;        sv 12.9.0 "< 12.10.0" true;       sv 1.2.3.4 "< 1.2.3.5" true
sv 1.2.3+build5 "= 1.2.3" true;     sv 3.0.0 ">= 8.7.0, < 8.8.0" false

RULE='{"cve":"CVE-2099-7000","title":"acme/lib path traversal","product":"composer","fix":"acme/lib >= 2.1.0","conditions":[{"kind":"package_version","name":"acme/lib in range","packages":[{"name":"acme/lib","affected":"< 2.1.0"},{"name":"acme/other","affected":">= 1.0.0, < 1.4.0"}]}]}'
printf '%s' "$RULE" > "$T/rule.json"
R="$T/rules"
$BIN rules validate --file "$T/rule.json" >/dev/null || fail "valid rule refused"
$BIN rules propose --file "$T/rule.json" --rules-dir "$R" --by t >/dev/null && $BIN rules approve CVE-2099-7000 --by t --rules-dir "$R" >/dev/null || fail "propose/approve"
mk() { mkdir -p "$T/r/$1"; printf '%s' "$2" > "$T/r/$1/composer.lock"; printf '{}' > "$T/r/$1/composer.json"; }
ask() { $BIN ask --file "$T/rule.json" --repo "$T/r/$1" --rules-dir "$R" | jq -r '.results[0].verdict'; }
mk inrange   '{"packages":[{"name":"Acme/Lib","version":"v2.0.3"}],"packages-dev":[]}'
mk fixed     '{"packages":[{"name":"acme/lib","version":"2.1.0"}],"packages-dev":[]}'
mk other     '{"packages":[{"name":"acme/other","version":"1.2.0"}],"packages-dev":[]}'
mk absent    '{"packages":[{"name":"monolog/monolog","version":"3.0.0"}],"packages-dev":[]}'
mk devonly   '{"packages":[],"packages-dev":[{"name":"acme/lib","version":"2.0.0"}]}'
mk devbranch '{"packages":[{"name":"acme/lib","version":"dev-main"}],"packages-dev":[]}'
mkdir -p "$T/r/nolock"; printf '{"require":{"acme/lib":"^2.0"}}' > "$T/r/nolock/composer.json"
mkdir -p "$T/r/nocomposer"; printf '{"name":"x"}' > "$T/r/nocomposer/package.json"
[ "$(ask inrange)" = "AFFECTED" ]      || fail "in range (case + v-prefix) must be AFFECTED"
[ "$(ask fixed)" = "NOT REACHABLE" ]   || fail "fixed version must be NOT REACHABLE"
[ "$(ask other)" = "AFFECTED" ]        || fail "second listed package (OR) must be AFFECTED"
[ "$(ask absent)" = "NOT REACHABLE" ]  || fail "package absent must be NOT REACHABLE"
[ "$(ask devonly)" = "LIKELY" ]        || fail "dev-only must be LIKELY (never safe)"
[ "$(ask devbranch)" = "LIKELY" ]      || fail "dev-main must be LIKELY"
[ "$(ask nolock)" = "LIKELY" ]         || fail "composer.json without a lock must be LIKELY"
[ "$(ask nocomposer)" = "NOT AFFECTED" ] || fail "non-composer repo must be NOT AFFECTED"
# evidence points at the lock line
mkdir -p "$T/r/pretty"; printf '{}' > "$T/r/pretty/composer.json"
cat > "$T/r/pretty/composer.lock" <<'J'
{
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "3.0.0"
        },
        {
            "name": "acme/lib",
            "version": "2.0.0"
        }
    ],
    "packages-dev": []
}
J
$BIN ask --file "$T/rule.json" --repo "$T/r/pretty" --rules-dir "$R" | jq -e '.results[0].conds[0].ev[0]|select(.file=="composer.lock" and .line==8)' >/dev/null || fail "evidence line wrong"
# validation
bad='{"cve":"CVE-2099-7001","title":"t","product":"composer","conditions":[{"kind":"package_version","packages":[{"name":"nope","affected":"< x"}]}]}'
printf '%s' "$bad" > "$T/bad.json"
$BIN rules validate --file "$T/bad.json" > "$T/bad.out" 2>/dev/null && fail "bad package rule accepted"
grep -q 'vendor/package' "$T/bad.out" && grep -q 'affected is not valid' "$T/bad.out" || fail "validation messages: $(cat "$T/bad.out")"
echo "composer: OK ($n semver cases + 9 repo cases)"

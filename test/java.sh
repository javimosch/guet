#!/bin/sh
# M3 java test: Maven ordering, pom.xml (parent, properties, dependencyManagement, exclusions, plugins, comments),
# Gradle (lockfile, build.gradle[.kts], version catalog, gradle.properties), completeness, GHSA maven. ~2 s.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""
trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=bin/guet
mv_() { got=$($BIN semver "$1" "$2" maven | jq -r .match); [ "$got" = "$3" ] || fail "maven '$1' '$2' = $got, want $3"; }
mv_ 1.0-rc1 "< 1.0" true; mv_ 1.0-alpha "< 1.0-beta" true; mv_ 1.0-SNAPSHOT "< 1.0" true; mv_ 1.0.0 "= 1.0" true
mv_ 4.3.9.RELEASE "= 4.3.9" true; mv_ 4.3.9.RELEASE "< 4.3.10.RELEASE" true; mv_ 1.0-sp1 "> 1.0" true; mv_ 1.0.1 "> 1.0-sp1" true
mv_ 2.9.10.8 "< 2.10" true; mv_ 1.0-m1 "< 1.0-rc1" true; mv_ 5.0.0.M1 "< 5.0.0.RC1" true; mv_ 1.0-foo "> 1.0" true
mv_ 1.2.3-beta-2 "< 1.2.3-beta-10" true; mv_ 1.0-CR1 "= 1.0-rc1" true; mv_ 3.12.1 ">= 3.0.0, < 3.12.1" false
mv_ '${x}' "< 1" unknown; mv_ '[1.0,2.0)' "< 3" unknown; mv_ 30.0-jre "< 32.0.0" true

rule() { # cve name affected
  printf '{"cve":"%s","title":"t","product":"maven","conditions":[{"kind":"package_version","packages":[{"name":"%s","affected":"%s"}]}]}' "$1" "$2" "$3" > "$T/$1.json"
  $BIN rules propose --file "$T/$1.json" --rules-dir "$T/rules" --by t >/dev/null && $BIN rules approve "$1" --by t --rules-dir "$T/rules" >/dev/null || fail "rule $1 refused: $($BIN rules validate --file "$T/$1.json" 2>&1)"
}
ask() { $BIN ask --file "$T/$1.json" --repo "$2" --rules-dir "$T/rules" | jq -r "${3:-.results[0].verdict}"; }
FX=test/java-fixtures
# ---- Maven
S=$FX/java-maven-spring
rule CVE-2099-5001 org.apache.commons:commons-text "< 1.10.0"
[ "$(ask CVE-2099-5001 $S)" = "AFFECTED" ] || fail "commons-text 1.9 must be AFFECTED"
[ "$(ask CVE-2099-5001 $S '.results[0].conds[0].ev[0].line')" = "$(grep -n '<artifactId>commons-text</artifactId>' $S/pom.xml | cut -d: -f1)" ] || fail "pom evidence line"
rule CVE-2099-5002 com.fasterxml.jackson.core:jackson-databind "< 2.13.4.1"
[ "$(ask CVE-2099-5002 $S)" = "AFFECTED" ] || fail "\${jackson.version} property must resolve (single-line dependency)"
rule CVE-2099-5003 org.springframework:spring-core "< 99"
[ "$(ask CVE-2099-5003 $S)" = "LIKELY" ] || fail "parent-managed version (parent not in repo) must be LIKELY"
ask CVE-2099-5003 $S '.results[0].conds[0].ev[0].text' | grep -q 'managed by parent' || fail "note about the parent missing"
rule CVE-2099-5004 org.managed.only:managed-lib "< 3.2.0"
[ "$(ask CVE-2099-5004 $S)" = "AFFECTED" ] || fail "same-file dependencyManagement version"
rule CVE-2099-5005 junit:junit "< 4.13.1"
[ "$(ask CVE-2099-5005 $S)" = "LIKELY" ] || fail "test scope must be LIKELY (dev only)"
rule CVE-2099-5006 org.plugin.only:plugin-dep "< 9"
[ "$(ask CVE-2099-5006 $S '.results[0].conds[0].ev|length')" = 0 ] || fail "plugin dependencies must not be inventoried"
rule CVE-2099-5007 org.excluded:excluded-lib "< 9"
[ "$(ask CVE-2099-5007 $S '.results[0].conds[0].ev|length')" = 0 ] || fail "exclusions must not be inventoried"
rule CVE-2099-5008 org.commented:commented-lib "< 9"
[ "$(ask CVE-2099-5008 $S '.results[0].conds[0].ev|length')" = 0 ] || fail "XML comments must not be inventoried"
[ "$(ask CVE-2099-5008 $S)" = "LIKELY" ] || fail "absence in a pom.xml is not proof (transitive deps): LIKELY"
M=$FX/java-maven-multi
rule CVE-2099-5009 org.apache.logging.log4j:log4j-core "< 2.17.0"
[ "$(ask CVE-2099-5009 $M)" = "AFFECTED" ] || fail "version managed by the parent pom in the repo"
[ "$(ask CVE-2099-5009 $M '.results[0].conds[0].ev[0].file')" = "svc/pom.xml" ] || fail "evidence file"
rule CVE-2099-5010 com.acme.libs:util "< 6"
[ "$(ask CVE-2099-5010 $M)" = "AFFECTED" ] || fail "property from the parent pom"
rule CVE-2099-5011 com.acme:sibling "= 1.0.0-SNAPSHOT"
[ "$(ask CVE-2099-5011 $M)" = "AFFECTED" ] || fail "\${project.groupId}/\${project.version} from the parent"
rule CVE-2099-5012 org.ranged:ranged-lib "< 9"
[ "$(ask CVE-2099-5012 $M)" = "LIKELY" ] || fail "version range [1.0,2.0) must be LIKELY"
# ---- Gradle
G=$FX/java-gradle-lock
[ "$(ask CVE-2099-5002 $G)" = "AFFECTED" ] || fail "gradle.lockfile jackson 2.13.0"
[ "$(ask CVE-2099-5002 $G '.results[0].conds[0].ev|length')" = 1 ] || fail "build.gradle must not double-count next to a lockfile"
[ "$(ask CVE-2099-5002 $G '.results[0].conds[0].ev[0].file')" = "gradle.lockfile" ] || fail "lockfile is the authority"
[ "$(ask CVE-2099-5005 $G)" = "LIKELY" ] || fail "junit only in test configurations must be LIKELY"
rule CVE-2099-5013 org.nope:nope "< 9"
[ "$(ask CVE-2099-5013 $G)" = "NOT REACHABLE" ] || fail "absence in a gradle.lockfile (complete) is NOT REACHABLE"
D=$FX/java-gradle-direct
rule CVE-2099-5014 org.yaml:snakeyaml "< 1.31"
[ "$(ask CVE-2099-5014 $D)" = "AFFECTED" ] || fail "build.gradle string notation"
rule CVE-2099-5015 com.google.guava:guava "< 32.0.0"
[ "$(ask CVE-2099-5015 $D)" = "AFFECTED" ] || fail "gradle.properties variable + 30.0-jre qualifier"
rule CVE-2099-5016 org.springframework:spring-web "< 99"
[ "$(ask CVE-2099-5016 $D)" = "LIKELY" ] || fail "BOM-managed (no version) must be LIKELY"
rule CVE-2099-5017 org.mockito:mockito-core "< 5"
[ "$(ask CVE-2099-5017 $D)" = "LIKELY" ] || fail "testImplementation must be LIKELY"
rule CVE-2099-5018 org.map:notation "< 2"
[ "$(ask CVE-2099-5018 $D)" = "AFFECTED" ] || fail "map notation"
rule CVE-2099-5019 io.netty:netty-codec-http "< 4.1.71"
[ "$(ask CVE-2099-5019 $D)" = "AFFECTED" ] || fail "build.gradle.kts"
rule CVE-2099-5020 com.google.code.gson:gson "< 2.8.9"
[ "$(ask CVE-2099-5020 $D)" = "AFFECTED" ] || fail "version catalog (string notation)"
rule CVE-2099-5021 com.squareup.okhttp3:okhttp "< 4.9.2"
[ "$(ask CVE-2099-5021 $D)" = "AFFECTED" ] || fail "version catalog version.ref"
rule CVE-2099-5022 com.squareup.retrofit2:retrofit "< 2.10"
[ "$(ask CVE-2099-5022 $D)" = "AFFECTED" ] || fail "version catalog group/name form"
rule CVE-2099-5023 org.projectlombok:lombok "< 2"
[ "$(ask CVE-2099-5023 $D)" = "LIKELY" ] || fail "compileOnly must be LIKELY"
[ "$(ask CVE-2099-5014 $FX/java-bare)" = "LIKELY" ] || fail ".java without a manifest must be LIKELY"
[ "$(ask CVE-2099-5014 test/fixtures/node-app)" = "NOT AFFECTED" ] || fail "non-java repo must be NOT AFFECTED"
printf '{"cve":"CVE-2099-5100","title":"t","product":"maven","conditions":[{"kind":"package_version","packages":[{"name":"onlyartifact","affected":"< 1"}]}]}' > "$T/b.json"
$BIN rules validate --file "$T/b.json" >/dev/null 2>&1 && fail "maven name without group accepted"

# ---- feeds: GHSA ecosystem=maven
mkdir -p "$T/srv" "$T/ws"; cp -r $G $T/ws/api
python3 - "$T/srv" <<'PY'
import json, sys
d = sys.argv[1]
def adv(cve, pkg, rng, fixed): return {"ghsa_id": "GHSA-%s" % cve[-4:], "cve_id": cve, "summary": cve + " bug", "severity": "high", "published_at": "2026-12-01T00:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": "maven", "name": pkg}, "vulnerable_version_range": rng, "first_patched_version": fixed}]}
json.dump([adv("CVE-2099-0800", "com.fasterxml.jackson.core:jackson-databind", ">= 2.13.0, < 2.13.4.1", "2.13.4.1"), adv("CVE-2099-0801", "com.fasterxml.jackson.core:jackson-databind", "< 2.12.0", "2.12.0"), adv("CVE-2099-0802", "junit:junit", ">= 4.7, < 4.13.1", "4.13.1")], open(d + "/ghsa_maven.json", "w"))
PY
python3 -u test/feedsrv.py "$T/srv" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do PORT=$(head -1 "$T/port"); [ -n "$PORT" ] && break; sleep 0.3; done
[ -n "$PORT" ] || fail "fake host did not start"
export GUET_GHSA_URL="http://127.0.0.1:$PORT" GUET_FEED_SOURCES=ghsa
$BIN feeds fetch --feeds-dir "$T/f" --workspace "$T/ws" > "$T/out.json" || fail "fetch: $(cat "$T/out.json")"
[ "$(jq '.errors|length' "$T/out.json")" = 0 ] || fail "errors: $(jq -c .errors "$T/out.json")"
tr "," "\n" < "$T/srv/ghsa_affects_maven" | grep -qx "com.fasterxml.jackson.core:jackson-databind" || fail "maven affects list: $(cat "$T/srv/ghsa_affects_maven")"
adv() { jq -c --arg c "$1" '.advisories[]|select(.cve==$c)' "$T/f/advisories.json"; }
[ -n "$(adv CVE-2099-0800)" ] || fail "relevant jackson advisory lost"
[ -z "$(adv CVE-2099-0801)" ] || fail "advisory for versions we do not run was kept"
[ "$(adv CVE-2099-0800 | jq -r '.pkgs[0].eco')" = "maven" ] || fail "eco not recorded"
RD="$T/rules2"
$BIN rules draft CVE-2099-0800 --feeds-dir "$T/f" --rules-dir "$RD" --propose >/dev/null || fail "draft"
$BIN rules approve CVE-2099-0800 --by t --rules-dir "$RD" >/dev/null
[ -n "$($BIN scan --workspace "$T/ws" --feeds-dir "$T/f" --rules-dir "$RD" | jq -c 'select(.event=="verdict" and .cve=="CVE-2099-0800" and .verdict=="AFFECTED")')" ] || fail "scan: jackson must be AFFECTED"
echo "java: OK"

#!/bin/sh
# `guet sweep`: the whole job in one command (stdin manifest, git worktree refresh, advance-on-clean, compact output,
# secrets from files, dashboard publish, repo-name lookup, feeds over manifest roots). ~8 s. Needs jq, git, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""; trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=$(pwd)/bin/guet; R=$(pwd); S="$T/state"
mf() { printf '{"repos":[%s]}' "$1"; }
sweep() { "$BIN" sweep --state-dir "$S" --manifest - "$@"; }

# 1. one compact document from a stdin manifest; the second run has nothing new
mf "{\"name\":\"acme\",\"path\":\"$R/test/fixtures/acme-api\",\"team\":\"backend\",\"owner\":\"#backend\"},{\"name\":\"legacy\",\"path\":\"$R/test/fixtures/legacy-intranet\",\"team\":\"platform\"}" > "$T/m.json"
sweep < "$T/m.json" > "$T/o1.json" || fail "first sweep exit $?"
[ "$(wc -c < "$T/o1.json")" -le 10000 ] || fail "output over the RemoteFS cut: $(wc -c < "$T/o1.json")"
jq -e '.success and .scan_exit==90 and .changed and .summary.repos==2 and (.summary|has("digest")|not) and .cut_level==0' "$T/o1.json" >/dev/null || fail "shape: $(cat "$T/o1.json" | head -c 400)"
[ "$(jq -r '[.deliveries[].key]|sort|join(",")' "$T/o1.json")" = "backend,platform" ] || fail "deliveries per team"
jq -r '.deliveries[]|select(.key=="platform").message' "$T/o1.json" | grep -q 'AFFECTED legacy CVE-2026-151070' || fail "platform digest content"
for f in latest.json ledger.json manifest.resolved.json; do [ -s "$S/$f" ] || fail "state file $f missing"; done
[ ! -e "$S/sweep.lock" ] && [ ! -e "$S/next.json" ] || fail "leftovers (lock / next.json)"
sweep < "$T/m.json" > "$T/o2.json"; jq -e '.success and (.changed|not) and .deliveries==[]' "$T/o2.json" >/dev/null || fail "second run must be quiet: $(head -c 300 "$T/o2.json")"

# 2. refusals are JSON, exit 1, and say why
printf 'not json' | "$BIN" sweep --state-dir "$S" --manifest - > "$T/e1.json"; [ $? -eq 1 ] && jq -e '.success==false and (.error|test("not JSON"))' "$T/e1.json" >/dev/null || fail "bad manifest"
"$BIN" sweep --manifest - < "$T/m.json" > "$T/e2.json"; jq -e '.success==false and (.error|test("state-dir"))' "$T/e2.json" >/dev/null || fail "missing state dir"
"$BIN" sweep --state-dir relative/path --manifest - < "$T/m.json" > "$T/e3.json"; jq -e '.success==false' "$T/e3.json" >/dev/null || fail "relative state dir must be refused"
# a fresh lock refuses, a stale one is taken over
date +%s > "$S/sweep.lock"; sweep < "$T/m.json" > "$T/l1.json"; jq -e '.success==false and (.error|test("already running"))' "$T/l1.json" >/dev/null || fail "fresh lock"
echo 1000 > "$S/sweep.lock"; sweep < "$T/m.json" | jq -e '.success' >/dev/null || fail "stale lock must be taken over"

# 2b. --only NAME: an on-demand, READ-ONLY scan of one repository (a host "scan this project" widget). No state moves.
SUM0=$(cd "$S" && sha256sum latest.json ledger.json manifest.resolved.json | sha256sum)
sweep --only legacy < "$T/m.json" > "$T/only.json" || fail "--only exit $?"
jq -e '.success and .only=="legacy" and .scan_exit==90 and ([.verdicts[].repo]|unique==["legacy"]) and (.verdicts|length)>=4 and (.verdicts|map(select(.verdict=="AFFECTED"))|length)>=1' "$T/only.json" >/dev/null || fail "--only result: $(head -c 400 "$T/only.json")"
[ "$(cd "$S" && sha256sum latest.json ledger.json manifest.resolved.json | sha256sum)" = "$SUM0" ] || fail "--only changed the persisted state"
[ ! -e "$S/sweep.lock" ] || fail "--only left the lock"
sweep --only nope < "$T/m.json" > "$T/only2.json"; [ $? -eq 1 ] && jq -e '.success==false and (.error|test("no repository named nope"))' "$T/only2.json" >/dev/null || fail "unknown --only name"
[ ! -e "$S/sweep.lock" ] || fail "unknown --only left the lock"
date +%s > "$S/sweep.lock"; sweep --only legacy < "$T/m.json" | jq -e '.success==false and (.error|test("already running"))' >/dev/null || fail "--only must respect the lock"; rm -f "$S/sweep.lock"
sweep < "$T/m.json" | jq -e '.success and (.changed|not)' >/dev/null || fail "a full sweep after --only must still be quiet"

# 2c. dashboard page: ONE self-contained document with the data inlined (no hart, no fetch), for a host html widget
"$BIN" dashboard page --state-dir "$S" --feeds-dir "$S/feeds" > "$T/page.html" || fail "dashboard page"
head -c 15 "$T/page.html" | grep -qi '<!doctype html>' || fail "page is not a document"
[ "$(grep -c 'window.HART_DATA=' "$T/page.html")" = 1 ] || fail "data not inlined exactly once"
grep -q 'CVE-2026-150630' "$T/page.html" || fail "the page carries no findings"
! grep -q 'https://hart\.' "$T/page.html" || fail "the page must be hart-free"
! sed 's|https://github.com/javimosch/guet||' "$T/page.html" | grep -qE 'src="https?:|href="https?:|fetch\(|XMLHttpRequest' || fail "the page makes network references"

# 2d. traces: every open finding carries a paste-ready trace (CVE link + title, repo link, file:line evidence with a blob link)
S2="$T/state-trace"
printf '{"repos":[{"name":"legacy","path":"%s/test/fixtures/legacy-intranet","team":"platform","url":"https://git.example.org/acme/legacy","ref":"prod"},{"name":"acme","path":"%s/test/fixtures/acme-api","url":"https://github.com/acme/api","ref":"main"},{"name":"bad","path":"%s/test/fixtures/node-app","url":"http://insecure.example/x"}]}' "$R" "$R" "$R" > "$T/tr.json"
"$BIN" sweep --state-dir "$S2" --manifest - < "$T/tr.json" > "$T/tr1.json"
jq -e '.success and (.warnings|map(test("bad: url must be an https link"))|any)' "$T/tr1.json" >/dev/null || fail "an http repo url must be refused with a warning: $(jq -c .warnings "$T/tr1.json")"
"$BIN" dashboard data --state-dir "$S2" --feeds-dir "$S2/feeds" > "$T/trd.json"
LT=$(jq -r '.findings[]|select(.repo=="legacy" and .cve=="CVE-2026-150630")|.trace' "$T/trd.json")
echo "$LT" | grep -q '^# CVE-2026-150630: ' || fail "trace must start with the CVE and its title"
echo "$LT" | grep -q 'https://nvd.nist.gov/vuln/detail/CVE-2026-150630' || fail "trace must link the CVE"
echo "$LT" | grep -q 'Repository: legacy (https://git.example.org/acme/legacy), ref prod' || fail "trace must name and link the repository"
echo "$LT" | grep -q 'Dockerfile:1 .*https://git.example.org/acme/legacy/-/blob/prod/Dockerfile#L1' || fail "trace must carry file:line evidence with a link"
echo "$LT" | grep -q '^## Task' || fail "trace must end with the task for the coding agent"
[ "$(jq -r '.findings[]|select(.repo=="legacy" and .cve=="CVE-2026-150630")|.repo_url' "$T/trd.json")" = "https://git.example.org/acme/legacy" ] || fail "finding repo_url"
jq -r '.findings[]|select(.repo=="acme")|.trace' "$T/trd.json" | grep -q 'https://github.com/acme/api/blob/main/' || fail "github blob link shape (no /-/)"
jq -e '[.findings[]|select(.repo=="bad")|.repo_url]|all(.=="")' "$T/trd.json" >/dev/null || fail "a refused url must not be stored"
jq -e '[.findings[]|.trace|length]|max <= 6000' "$T/trd.json" >/dev/null || fail "trace over 6000 chars"
"$BIN" dashboard page --state-dir "$S2" --feeds-dir "$S2/feeds" | grep -q 'Repository: legacy' || fail "the page must carry the traces"

# 2e. the scan log: who scanned what, when; repositories with no findings are listed with their last scan
S3="$T/state-log"
printf '{"repos":[{"name":"legacy","path":"%s/test/fixtures/legacy-intranet","team":"platform","url":"https://git.example.org/acme/legacy"},{"name":"clean","path":"%s/test/fixtures/patched-app","team":"web"}]}' "$R" "$R" > "$T/lg.json"
"$BIN" sweep --state-dir "$S3" --manifest - --by cron --trigger cron < "$T/lg.json" | jq -e '.success' >/dev/null || fail "logged full sweep"
"$BIN" sweep --state-dir "$S3" --manifest - --only legacy --by "ana@example.org" --trigger manual < "$T/lg.json" | jq -e '.success' >/dev/null || fail "logged --only"
"$BIN" sweep --state-dir "$S3" --manifest - --only legacy --by 'bad;rm -rf /' --trigger 'Man ual' < "$T/lg.json" | jq -e '.success' >/dev/null || fail "unsafe --by must not fail the scan"
"$BIN" sweep --state-dir "$S3" --manifest - --only nope --by x < "$T/lg.json" >/dev/null; [ $? -eq 1 ] || fail "unknown --only name exits 1"
"$BIN" scans list --state-dir "$S3" > "$T/sl.json" || fail "scans list"
jq -e 'length==3 and .[0].repo=="legacy" and .[0].by=="" and .[0].trigger=="manual" and .[1].by=="ana@example.org" and .[1].repo=="legacy" and .[2].repo=="all" and .[2].by=="cron" and .[2].trigger=="cron" and all(.[]; .result=="ok" and .ts>0)' "$T/sl.json" >/dev/null || fail "scan log: $(cat "$T/sl.json" | head -c 500)"
jq -e '.[1]|.affected>=1 and .secs>=0' "$T/sl.json" >/dev/null || fail "scan log carries the counts"
[ "$("$BIN" scans list --state-dir "$S3" --limit 1 | jq length)" = 1 ] || fail "scans list --limit"
"$BIN" dashboard data --state-dir "$S3" --feeds-dir "$S3/feeds" > "$T/lgd.json"
jq -e '(.repos|map(.name)==["clean","legacy"]) and (.repos[0].open==0) and (.repos[1].open>=1) and (.repos[1].url=="https://git.example.org/acme/legacy") and (.repos[1].last_by=="") and (.repos[0].last_by=="cron" or .repos[0].last_trigger=="cron")' "$T/lgd.json" >/dev/null || fail "dashboard repos: $(jq -c .repos "$T/lgd.json" | head -c 400)"
grep -q '/tmp\|/home' "$S3/scans.ndjson" && fail "the scan log must not hold filesystem paths"

# 2f. a PHP file inside a hidden tooling folder (.claude/skills/...) does not make the repo a PHP one: NOT AFFECTED, not LIKELY
mkdir -p "$T/tool/.claude/skills/x" "$T/tool/src"; printf '<?php echo 1;\n' > "$T/tool/.claude/skills/x/bench.php"; printf 'console.log(1)\n' > "$T/tool/src/a.js"
printf 'CVE-2026-150630\n' | "$BIN" ask --file - --repo "$T/tool" | jq -e '.results[0].verdict=="NOT AFFECTED"' >/dev/null || fail "a .php under a hidden folder must not count as a PHP footprint"
mkdir -p "$T/real"; printf '<?php echo 1;\n' > "$T/real/index.php"
printf 'CVE-2026-150630\n' | "$BIN" ask --file - --repo "$T/real" | jq -e '.results[0].verdict!="NOT AFFECTED"' >/dev/null || fail "a real .php file must still count"

# 3. git refresh: guet keeps its OWN worktree; the clone's HEAD and tree are never touched
O="$T/origin"; C="$T/clone"
git init -q -b main "$O"; git -C "$O" config user.email t@t; git -C "$O" config user.name t
printf 'FROM php:8.3.36-apache\n' > "$O/Dockerfile"; printf '<?php echo 1;\n' > "$O/index.php"
git -C "$O" add -A; git -C "$O" commit -q -m one
git clone -q "$O" "$C"; HEAD0=$(git -C "$C" rev-parse HEAD)
S="$T/state2"
mf "{\"name\":\"app\",\"clone\":\"$C\",\"branch\":\"main\",\"team\":\"web\"}" > "$T/g.json"
sweep < "$T/g.json" > "$T/g1.json"; jq -e '.success and .summary.affected>=1 and .warnings==[]' "$T/g1.json" >/dev/null || fail "git sweep 1: $(head -c 400 "$T/g1.json")"
[ -f "$S/ws/app/Dockerfile" ] && git -C "$C" worktree list | grep -q "$S/ws/app" || fail "guet worktree missing"
printf 'FROM php:8.3.38-apache\n' > "$O/Dockerfile"; git -C "$O" commit -q -am two
sweep < "$T/g.json" > "$T/g2.json"
jq -e '.success and (.events|map(select(.event=="fixed"))|length>=1)' "$T/g2.json" >/dev/null || fail "the fix upstream must be confirmed by the next sweep: $(head -c 500 "$T/g2.json")"
jq -r '.deliveries[0].message' "$T/g2.json" | grep -q 'FIXED app' || fail "digest says FIXED"
[ "$(git -C "$C" rev-parse HEAD)" = "$HEAD0" ] && [ -z "$(git -C "$C" status --porcelain)" ] || fail "the clone's own HEAD/tree was modified"
# fetch failure: a warning, the last worktree is still scanned
mv "$O" "$O.gone"; sweep < "$T/g.json" > "$T/g3.json"; jq -e '.success and (.warnings[0]|test("git fetch failed"))' "$T/g3.json" >/dev/null || fail "fetch failure: $(head -c 400 "$T/g3.json")"; mv "$O.gone" "$O"
# hostile clone/branch values never reach a shell
rm -f /tmp/guet-canary
mf "{\"name\":\"x1\",\"clone\":\"relative/path\",\"branch\":\"main\"},{\"name\":\"x2\",\"clone\":\"$C\",\"branch\":\"main;touch /tmp/guet-canary\"},{\"name\":\"x3\",\"clone\":\"$C';touch /tmp/guet-canary;'\",\"branch\":\"main\"}" > "$T/h.json"
sweep < "$T/h.json" > "$T/h1.json"; [ ! -e /tmp/guet-canary ] || fail "COMMAND INJECTION: canary created"
[ "$(jq '.warnings|length' "$T/h1.json")" -ge 3 ] || fail "hostile entries must each produce a warning: $(jq -c .warnings "$T/h1.json")"

# 4. the output stays under --max-output however much there is to say
S="$T/state3"; mkdir -p "$T/many"; ENTRIES=""
for i in $(seq 1 40); do cp -r test/fixtures/legacy-intranet "$T/many/r$i"; ENTRIES="$ENTRIES{\"name\":\"r$i\",\"path\":\"$T/many/r$i\",\"team\":\"team$((i % 3))\"},"; done
mf "${ENTRIES%,}" > "$T/big.json"
sweep --max-output 3000 < "$T/big.json" > "$T/b1.json"
[ "$(wc -c < "$T/b1.json")" -le 3000 ] || fail "output $(wc -c < "$T/b1.json") > 3000"
jq -e '.success and .cut_level>0 and .summary.repos==40 and .summary.affected>=40' "$T/b1.json" >/dev/null || fail "a cut document keeps its summary: $(head -c 300 "$T/b1.json")"

# 5. repo-name lookup (the caller names a repository, never a path)
S="$T/state"
printf 'CVE-2026-151070\n' | "$BIN" ask --file - --repo-name legacy --state-dir "$S" | jq -e '.results[0].verdict=="AFFECTED"' >/dev/null || fail "ask --repo-name"
printf 'CVE-2026-151070\n' | "$BIN" ask --file - --repo-name ../etc --state-dir "$S" >/dev/null 2>&1 && fail "path-like repo name accepted"
"$BIN" inventory --repo-name legacy --state-dir "$S" --eco composer >/dev/null || fail "inventory --repo-name"

# 6. dashboard publish: native, key from a file, template once
mkdir -p "$T/srv"; python3 -u test/fakehart.py "$T/hartlog" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do P=$(head -1 "$T/port"); [ -n "$P" ] && break; sleep 0.3; done
[ -n "$P" ] || fail "fake hart did not start"
printf 'SECRET-KEY-FROM-FILE\n' > "$T/key"; chmod 600 "$T/key"
export GUET_HART_OWNER=acme GUET_HART_KEY_FILE="$T/key" GUET_HART_URL="http://127.0.0.1:$P"
sweep < "$T/m.json" > "$T/h2.json"
jq -e '.dashboard.success and .dashboard.published_template' "$T/h2.json" >/dev/null || fail "dashboard in sweep: $(jq -c '{dashboard,warnings}' "$T/h2.json")"
[ "$(wc -l < "$T/hartlog")" = 3 ] || fail "publish + fresh + data expected: $(cat "$T/hartlog" | head -c 500)"
jq -e -s '.[0].p|test("visibility=private") and test("live=1")' "$T/hartlog" >/dev/null || fail "publish is private + live"
jq -e 'select(.p|startswith("/v1/data"))|.read_hdr=="SECRET-KEY-FROM-FILE"' "$T/hartlog" >/dev/null || fail "key must travel as a header"
grep -q 'SECRET-KEY-FROM-FILE' "$T/h2.json" && fail "the key leaked into the sweep output"
: > "$T/hartlog"; sweep < "$T/m.json" > "$T/h3.json"; [ "$(wc -l < "$T/hartlog")" = 1 ] || fail "second sweep must push data only"
kill $SRV; SRV=""
GUET_HART_URL="http://127.0.0.1:1" sweep < "$T/m.json" > "$T/h4.json"; jq -e '.success and (.warnings|map(select(test("dashboard publish failed")))|length==1)' "$T/h4.json" >/dev/null || fail "a hart outage is a warning"
grep -q 'SECRET-KEY-FROM-FILE' "$T/h4.json" && fail "key leaked in the outage warning"
# 7. runtime facts: php from apt packages in a Dockerfile (real-world shape: debian + sury, mod_php 5.6), and facts the manifest declares
S="$T/state7"; mkdir -p "$T/apt" "$T/decl"
cat > "$T/apt/Dockerfile" <<'D'
FROM debian:bullseye-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        apache2 \
        libapache2-mod-php5.6 \
        php5.6 \
        php5.6-mysql
D
printf '<?php echo 1;\n' > "$T/apt/index.php"; printf '<?php echo 2;\n' > "$T/decl/index.php"
mf "{\"name\":\"apt\",\"path\":\"$T/apt\"},{\"name\":\"decl\",\"path\":\"$T/decl\",\"php\":\"8.3.36\",\"sapi\":\"modphp\",\"os\":\"linux\"},{\"name\":\"both\",\"path\":\"$T/apt\",\"php\":\"8.3.36\"}" > "$T/r.json"
sweep < "$T/r.json" > "$T/r1.json"; jq -e '.success' "$T/r1.json" >/dev/null || fail "runtime sweep: $(head -c 300 "$T/r1.json")"
printf 'CVE-2026-150630\n' | "$BIN" ask --file - --repo-name apt --state-dir "$S" > "$T/a1.json"
jq -e '.results[0].verdict=="LIKELY"' "$T/a1.json" >/dev/null || fail "apt php 5.6 stays LIKELY"
jq -r '.results[0].conds[0].detail' "$T/a1.json" | grep -q 'php branch 5.6' || fail "reason must name the branch: $(jq -r '.results[0].conds[0].detail' "$T/a1.json")"
jq -r '.results[0].conds[0].detail' "$T/a1.json" | grep -q 'end of life' || fail "reason must say the branch is end of life"
jq -e '.results[0].conds[1].detail=="sapi = modphp"' "$T/a1.json" >/dev/null || fail "libapache2-mod-php5.6 means mod_php"
printf 'CVE-2026-150630\n' | "$BIN" ask --file - --repo-name decl --state-dir "$S" > "$T/a2.json"
jq -e '.results[0].verdict=="AFFECTED" and (.results[0].conds[0].ev[0].text|test("declared in the manifest"))' "$T/a2.json" >/dev/null || fail "declared php+sapi must decide, with that evidence: $(head -c 400 "$T/a2.json")"
printf 'CVE-2026-150630\n' | "$BIN" ask --file - --repo-name both --state-dir "$S" > "$T/a3.json"
jq -r '.results[0].conds[0].detail' "$T/a3.json" | grep -q 'php branch 5.6' || fail "a declared version must not override what the Dockerfile shows"
# 7b. a rule's "since": the JIT only exists from php 8.0, so a 5.6 repository is NOT AFFECTED by the JIT CVE (it used to be LIKELY)
printf 'CVE-2026-150691\n' | "$BIN" ask --file - --repo-name apt --state-dir "$S" > "$T/j1.json"
jq -e '.results[0].verdict=="NOT AFFECTED" and (.results[0].conds[0].detail|test("predates 8.0"))' "$T/j1.json" >/dev/null || fail "php 5.6 must not be hit by the JIT CVE: $(jq -c '.results[0]|{verdict,d:.conds[0].detail}' "$T/j1.json")"
printf 'CVE-2026-150691\n' | "$BIN" ask --file - --repo-name decl --state-dir "$S" > "$T/j2.json"
jq -e '.results[0].verdict!="NOT REACHABLE" and .results[0].verdict!="NOT AFFECTED"' "$T/j2.json" >/dev/null || fail "php 8.3.36 must still be evaluated for the JIT CVE: $(jq -c '.results[0]|{verdict,d:.conds[0].detail}' "$T/j2.json")"
# 8. feeds over manifest roots only (no workspace): GHSA must still be asked about the packages of every manifest repository
S="$T/state8"; mkdir -p "$T/fsrv" "$T/comp"
printf '{"packages":[{"name":"acme/lib","version":"2.0.0"}],"packages-dev":[]}' > "$T/comp/composer.lock"; printf '{}' > "$T/comp/composer.json"
python3 - "$T/fsrv" <<'PY'
import json, sys
json.dump([{"ghsa_id": "GHSA-1111-2222-3333", "cve_id": "CVE-2099-0300", "summary": "acme/lib path traversal", "severity": "high", "published_at": "2026-12-10T00:00:00Z",
  "vulnerabilities": [{"package": {"ecosystem": "composer", "name": "acme/lib"}, "vulnerable_version_range": "< 2.1.0", "first_patched_version": "2.1.0"}]}], open(sys.argv[1] + "/ghsa_composer.json", "w"))
PY
python3 -u test/feedsrv.py "$T/fsrv" > "$T/fport" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do FP=$(head -1 "$T/fport"); [ -n "$FP" ] && break; sleep 0.3; done
[ -n "$FP" ] || fail "fake feed host did not start"
mf "{\"name\":\"comp\",\"path\":\"$T/comp\",\"team\":\"web\"}" > "$T/f.json"
GUET_FEED_SOURCES=ghsa GUET_GHSA_URL="http://127.0.0.1:$FP" sweep --feeds < "$T/f.json" > "$T/f1.json"
kill $SRV; SRV=""
jq -e '.success and (.rules_needed|map(.cve)|index("CVE-2099-0300")!=null)' "$T/f1.json" >/dev/null || fail "GHSA was not asked for the manifest repository's packages: $(head -c 400 "$T/f1.json")"
grep -q 'acme/lib' "$T/fsrv/ghsa_affects_composer" || fail "the manifest repo's package never reached the advisory API"
echo "sweep: OK"

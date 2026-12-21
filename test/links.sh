#!/bin/sh
# Ticket links: GitLab issues/MRs (group search) and EasyRedmine tickets that mention a finding's CVE. Fake servers, ~6 s. Needs jq, python3.
cd "$(dirname "$0")/.." || exit 2
T=$(mktemp -d); SRV=""; trap '[ -n "$SRV" ] && kill $SRV 2>/dev/null; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
BIN=$(pwd)/bin/guet; R=$(pwd); S="$T/state"; F="$T/srv"; mkdir -p "$F"
GT=glpat-TESTTOKEN-123456; RK=rmkey-TESTKEY-654321
# a state with findings: legacy (project acme/legacy) and copy (another project), both affected by CVE-2026-150630
printf '{"repos":[{"name":"legacy","path":"%s/test/fixtures/legacy-intranet","team":"platform","url":"https://git.example.org/acme/legacy"},{"name":"copy","path":"%s/test/fixtures/legacy-intranet","team":"backend","url":"https://git.example.org/acme/copy"}]}' "$R" "$R" > "$T/m.json"
"$BIN" sweep --state-dir "$S" --manifest - < "$T/m.json" | jq -e '.success' >/dev/null || fail "sweep for the state"
python3 - "$F" <<'PY'
import json, sys
d = sys.argv[1]; B = 'http://127.0.0.1:PORT'
def w(n, v): json.dump(v, open(d + '/' + n, 'w'))
CVE = 'CVE-2026-150630'
w('gl_issues_%s.json' % CVE, [
  {'iid': 412, 'title': 'Upgrade PHP: %s' % CVE, 'description': '', 'state': 'opened', 'web_url': B + '/acme/legacy/-/issues/412', 'updated_at': '2026-12-10T08:00:00Z', 'references': {'full': 'acme/legacy#412'}},
  {'iid': 9, 'title': 'Fuzzy match, no CVE in the text', 'description': 'about php in general', 'state': 'opened', 'web_url': B + '/acme/other/-/issues/9', 'updated_at': '2026-12-01T00:00:00Z', 'references': {'full': 'acme/other#9'}},
  {'iid': 3, 'title': 'Other project mentions it', 'description': 'see ' + CVE.lower(), 'state': 'closed', 'web_url': B + '/acme/tools/-/issues/3', 'updated_at': '2026-11-20T00:00:00Z', 'references': {'full': 'acme/tools#3'}},
  {'iid': 77, 'title': CVE + ' elsewhere', 'description': '', 'state': 'opened', 'web_url': 'https://evil.example/phish', 'updated_at': '2026-12-01T00:00:00Z', 'references': {'full': 'x/y#77'}}])
w('gl_mrs_%s.json' % CVE, [{'iid': 88, 'title': 'php 8.3.38 bump', 'description': 'Fixes %s' % CVE, 'state': 'merged', 'web_url': B + '/acme/legacy/-/merge_requests/88', 'updated_at': '2026-12-12T10:00:00Z', 'references': {'full': 'acme/legacy!88'}}])
w('rm_search_%s.json' % CVE, {'results': [{'id': 65001, 'title': '#65001: Task: patch PHP', 'description': 'Advisory %s on the intranet' % CVE}, {'id': 65002, 'title': 'unrelated', 'description': 'nothing'}]})
w('rm_issue_65001.json', {'issue': {'id': 65001, 'subject': 'Patch PHP (%s)' % CVE, 'status': {'name': 'En cours'}, 'project': {'name': 'Platform'}}})
PY
python3 test/linksrv.py "$F" "$GT" "$RK" > "$T/port" & SRV=$!
for i in 1 2 3 4 5 6 7 8 9 10; do P=$(head -1 "$T/port" 2>/dev/null); [ -n "$P" ] && break; sleep 0.3; done; [ -n "$P" ] || fail "fake server did not start"
sed -i "s/PORT/$P/g" "$F"/*.json
ENVS="GUET_GITLAB_URL=http://127.0.0.1:$P GUET_GITLAB_GROUP=acme GITLAB_TOKEN=$GT GUET_REDMINE_URL=http://127.0.0.1:$P EASYREDMINE_API_KEY=$RK"

# 1. not configured: nothing is written, the reason is said, the dashboard does not claim "untracked"
env -u GITLAB_TOKEN -u GITLAB_HOST -u EASYREDMINE_API_KEY -u EASYREDMINE_BASE_URL "$BIN" links refresh --state-dir "$S" > "$T/o0.json" || fail "unconfigured refresh exits 0"
jq -e '.success and .links==0 and (.warnings|length)==2' "$T/o0.json" >/dev/null || fail "unconfigured: $(cat "$T/o0.json")"
[ ! -e "$S/links.json" ] || fail "nothing configured: no links.json"
"$BIN" dashboard data --state-dir "$S" --feeds-dir "$S/feeds" | jq -e '.links_at==0 and (.findings|all(.links|length==0))' >/dev/null || fail "dashboard without links"

# 2. refresh: only tickets that really contain the CVE, on the configured host, with their state; credentials sent, never printed
env $ENVS "$BIN" links refresh --state-dir "$S" > "$T/o1.json" 2> "$T/e1.txt" || fail "refresh"
jq -e '.success and .links==4' "$T/o1.json" >/dev/null || fail "expected 4 links (2 issues, 1 mr, 1 redmine): $(cat "$T/o1.json")"
jq -e '.items|map(.ref)|sort==["!88","#3","#412","#65001"]' "$S/links.json" >/dev/null || fail "links.json refs: $(jq -c '.items|map(.ref)' "$S/links.json")"
jq -e '(.items[]|select(.ref=="#412")|.state=="open" and .kind=="issue" and .project=="acme/legacy") and (.items[]|select(.ref=="!88")|.state=="merged" and .kind=="mr") and (.items[]|select(.ref=="#65001")|.kind=="redmine" and .state=="en cours" and (.url|endswith("/issues/65001")))' "$S/links.json" >/dev/null || fail "link fields"
grep -q 'evil.example\|#9\|65002' "$S/links.json" && fail "a fuzzy hit, a foreign host or an unrelated ticket got through"
grep -q "$GT\|$RK" "$T/o1.json" "$T/e1.txt" "$S/links.json" && fail "a credential leaked"
grep -q 'gl_ok=True' "$F/requests.log" && grep -q 'rm_ok=True' "$F/requests.log" || fail "credentials were not sent"
! grep -q 'gl_ok=False.*groups\|rm_ok=False.*search' "$F/requests.log" || fail "a request went out without its credential"

# 3. the dashboard: own project first, then open ones; every finding of the CVE gets them
"$BIN" dashboard data --state-dir "$S" --feeds-dir "$S/feeds" > "$T/d.json"
jq -e '.links_at>0 and (.links_src|length)==2' "$T/d.json" >/dev/null || fail "links_at / links_src"
jq -e '[.findings[]|select(.repo=="legacy" and .cve=="CVE-2026-150630")][0].links|(.[0].same_repo and .[1].same_repo and (.[2].same_repo|not))' "$T/d.json" >/dev/null || fail "own-project tickets first: $(jq -c '[.findings[]|select(.repo=="legacy" and .cve=="CVE-2026-150630")][0].links|map(.ref)' "$T/d.json")"
jq -e '[.findings[]|select(.repo=="legacy" and .cve=="CVE-2026-150630")][0].links[0]|.state=="open" and .ref=="#412"' "$T/d.json" >/dev/null || fail "open before merged within the own project"
jq -e '[.findings[]|select(.repo=="copy" and .cve=="CVE-2026-150630")][0].links|length==4 and all(.same_repo|not)' "$T/d.json" >/dev/null || fail "another project's finding lists them as 'elsewhere'"
jq -e '[.findings[]|select(.cve!="CVE-2026-150630")]|all(.links|length==0)' "$T/d.json" >/dev/null || fail "other CVEs have no links"

# 4. the sweep refreshes links itself; an unreachable server gives ONE warning per source and never fails the sweep
rm -f "$S/links.json"
env $ENVS "$BIN" sweep --state-dir "$S" --manifest - < "$T/m.json" > "$T/sw.json"; jq -e '.success and (.warnings|length)==0' "$T/sw.json" >/dev/null || fail "sweep with links: $(jq -c .warnings "$T/sw.json")"
[ -s "$S/links.json" ] || fail "the sweep must refresh links"
kill $SRV; SRV=""; sleep 0.5
env $ENVS "$BIN" sweep --state-dir "$S" --manifest - < "$T/m.json" > "$T/sw2.json"; jq -e '.success and (.warnings|map(select(test("gitlab|redmine")))|length)==2' "$T/sw2.json" >/dev/null || fail "outage: one warning per source: $(jq -c .warnings "$T/sw2.json")"
grep -q "$GT\|$RK" "$T/sw2.json" && fail "credential in the sweep output"

# 5. only well-formed CVE ids are searched
env $ENVS "$BIN" links refresh --state-dir "$S" --cve 'x; rm -rf /,CVE-2026-1' | jq -e '.cves==0' >/dev/null || fail "malformed --cve must be ignored"
echo "links: OK"

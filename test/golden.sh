#!/bin/sh
# golden gate: every (repo, CVE) verdict must match test/golden/expected.txt. Needs jq. ~1 s.
cd "$(dirname "$0")/.." || exit 2
BIN=${GUET:-bin/guet}
got=$(for r in acme-api legacy-intranet shop-front patched-app billing-worker node-app; do
  $BIN ask --file test/advisory-php.txt --repo test/fixtures/$r | jq -r --arg r "$r" '.results[] | "\($r) \(.cve) \(.verdict)"'
done)
if [ "$got" = "$(cat test/golden/expected.txt)" ]; then echo "golden: 30/30 OK"; else
  echo "golden: MISMATCH"; echo "$got" | diff test/golden/expected.txt - ; exit 1; fi
# exit codes
$BIN ask --file test/advisory-php.txt --repo test/fixtures/patched-app >/dev/null; [ $? -eq 0 ] || { echo "exit patched-app != 0"; exit 1; }
$BIN ask --file test/advisory-php.txt --repo test/fixtures/legacy-intranet >/dev/null; [ $? -eq 90 ] || { echo "exit legacy != 90"; exit 1; }
$BIN ask --file test/advisory-php.txt --repo test/fixtures/shop-front >/dev/null; [ $? -eq 91 ] || { echo "exit shop != 91"; exit 1; }
# unknown CVE is never safe
v=$($BIN ask --file test/advisory-unknown.txt --repo test/fixtures/patched-app | jq -r '.results[] | select(.cve=="CVE-2099-0001") | .verdict')
[ "$v" = "LIKELY" ] || { echo "unknown CVE verdict=$v (want LIKELY)"; exit 1; }
echo "exit codes + unknown-CVE: OK"

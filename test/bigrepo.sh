#!/bin/sh
# Memory regression: scanning a large repository must not accumulate its text (machin frees loop allocations only when the
# goroutine ends, so every per-file read is wrapped in an arena). Before the fix a 94 MB PHP tree peaked at 773 MB (a real
# 659 MB repository was OOM-killed, exit 137); now it stays flat. ~6 s. Needs python3 and /usr/bin/time.
cd "$(dirname "$0")/.." || exit 2
[ -x /usr/bin/time ] || { echo "bigrepo: SKIP (no /usr/bin/time)"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
python3 - "$T" <<'PY'
import os, sys
d = sys.argv[1] + "/big"; os.makedirs(d)
body = "<?php\n" + "$x = mysqli_real_escape_string($db, $_GET['q']); // padding padding padding padding padding\n" * 700
for i in range(400):
    sub = "%s/d%02d" % (d, i % 40); os.makedirs(sub, exist_ok=True)
    open("%s/f%d.php" % (sub, i), "w").write(body)
open(d + "/Dockerfile", "w").write("FROM php:8.3.36-apache\n")
PY
printf 'CVE-2026-151070\n' > "$T/adv.txt"
/usr/bin/time -f '%M' bin/guet ask --file "$T/adv.txt" --repo "$T/big" > "$T/out.json" 2> "$T/time.txt"; rc=$?
[ $rc -eq 0 ] || [ $rc -eq 90 ] || [ $rc -eq 91 ] || fail "ask failed (exit $rc): $(tail -2 "$T/time.txt")"
KB=$(tail -1 "$T/time.txt")
[ "$KB" -lt 60000 ] || fail "peak memory ${KB} KB for a 25 MB tree (the arena-per-file fix keeps it under ~10 MB)"
jq -e '.results[0].verdict=="AFFECTED" or .results[0].verdict=="LIKELY"' "$T/out.json" >/dev/null || fail "verdict lost: $(head -c 200 "$T/out.json")"
jq -e '.results[0].conds[]|select(.kind=="match" and .status=="true")|.ev|length>0' "$T/out.json" >/dev/null || fail "evidence lost by the per-file arena"
echo "bigrepo: OK (peak ${KB} KB)"

#!/bin/sh
# leak-check.sh — fail when a file that would be committed contains a term from a private blocklist.
# The blocklist is NOT in this repository (it would list the very words it guards against): it is read from
# $GUET_LEAK_TERMS (default .internal/leak-terms.txt, which is gitignored). Without it the check is skipped with a notice.
# Used by the local pre-commit / pre-push hooks. usage: scripts/leak-check.sh [file...]   (default: every tracked or untracked, non-ignored file)
cd "$(dirname "$0")/.." || exit 2
T=${GUET_LEAK_TERMS:-.internal/leak-terms.txt}
[ -f "$T" ] || { echo "leak-check: no blocklist at $T, skipped" >&2; exit 0; }
FILES=$( [ $# -gt 0 ] && printf '%s\n' "$@" || git ls-files -co --exclude-standard )
bad=0
while IFS= read -r term; do
  case "$term" in ''|'#'*) continue ;; esac
  flag=-i; case "$term" in CS:*) flag=; term=${term#CS:} ;; esac
  hits=$(printf '%s\n' "$FILES" | while IFS= read -r f; do [ -f "$f" ] && grep -I -n $flag -E -- "$term" "$f" | sed "s|^|$f:|"; done | head -5)
  [ -n "$hits" ] && { echo "leak-check: blocked term /$term/:"; echo "$hits" | cut -c1-160; bad=1; }
done < "$T"
[ $bad -eq 0 ] && echo "leak-check: clean"
exit $bad

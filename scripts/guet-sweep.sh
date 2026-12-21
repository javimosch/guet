#!/bin/sh
# guet-sweep.sh — the single entry point a scheduler runs (an agent run, cron, CI).
#   usage: guet-sweep.sh <workspace-dir> [repos.json]
#   env:   GUET_VERSION GUET_BASE_URL [GUET_SHA256 GUET_TOKEN]   (see ensure-guet.sh)
#          GUET_STATE_DIR   default ~/.local/state/guet   (latest.json = last accepted state)
#          GUET_ADVISORY    optional advisory file; default = every CVE guet has a rule for
#          GUET_FEEDS=1     refresh advisory feeds (KEV/EPSS/OSV) into $GUET_STATE_DIR/feeds before scanning;
#                           a failed refresh is a warning (the last snapshot is used), never a failed sweep
#          GUET_RULES_DIR   approved/pending rules (default $GUET_STATE_DIR/rules)
#          GUET_NO_APPROVE=1 set this for the agent: rules may be proposed, never approved
#          $GUET_STATE_DIR/sla.json     optional SLA policy in days: kev critical high medium low likely warn escalate
#          $GUET_STATE_DIR/ledger.json  findings ledger (written by the sweep; humans never edit it)
#          $GUET_STATE_DIR/triage/      human decisions (guet triage ack|accept|reopen); the sweep only READS them
#          $GUET_STATE_DIR/last/teams/  one digest per team (<team>.md, _global.md) for routing
#          GUET_HART_OWNER + GUET_HART_KEY (+ GUET_HART_ARTIFACT …) publish the live dashboard after each clean sweep,
#                           see guet-publish-dashboard.sh; a failed publish is a warning, never a failed sweep
#          GUET_EXIT_ZERO=1 exit 0 when guet reports AFFECTED/LIKELY (90/91); real failures stay non-zero
# stdout: the final summary JSON line, then the delta digest (markdown). Full event stream is
#         kept in $GUET_STATE_DIR/last/events.ndjson so the agent's context stays small.
set -eu
WS=${1:?workspace dir}
MF=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
STATE=${GUET_STATE_DIR:-$HOME/.local/state/guet}
mkdir -p "$STATE/last"
BIN=$("$HERE/ensure-guet.sh" --path)
export GUET_FEEDS_DIR=${GUET_FEEDS_DIR:-$STATE/feeds}
export GUET_RULES_DIR=${GUET_RULES_DIR:-$STATE/rules}
if [ "${GUET_FEEDS:-}" = "1" ]; then
  "$BIN" feeds fetch --workspace "$WS" ${MF:+--manifest "$MF"} >"$STATE/last/feeds.json" 2>"$STATE/last/feeds.err" || echo "guet-sweep: feed refresh failed, using last snapshot (see $STATE/last/feeds.err)" >&2
fi
mkdir -p "$STATE/triage"
rm -rf "$STATE/last/teams"   # a team with nothing new must not inherit last run's digest
set -- scan --workspace "$WS" --state-out "$STATE/next.json" --digest-out "$STATE/last/digest.md" \
  --ledger-out "$STATE/ledger.next.json" --triage-dir "$STATE/triage" --digest-dir "$STATE/last/teams"
[ -f "$STATE/sla.json" ] && set -- "$@" --sla-file "$STATE/sla.json"
[ -f "$STATE/ledger.json" ] && set -- "$@" --ledger-in "$STATE/ledger.json"
[ -n "$MF" ] && set -- "$@" --manifest "$MF"
[ -n "${GUET_ADVISORY:-}" ] && set -- "$@" --advisory "$GUET_ADVISORY"
[ -f "$STATE/latest.json" ] && set -- "$@" --state-in "$STATE/latest.json"
set +e
"$BIN" "$@" > "$STATE/last/events.ndjson"
code=$?
set -e
if [ "$code" -ne 0 ] && [ "$code" -ne 90 ] && [ "$code" -ne 91 ]; then
  echo "guet-sweep: guet failed with exit $code; state NOT advanced" >&2; exit "$code"
fi
[ -f "$STATE/latest.json" ] && cp "$STATE/latest.json" "$STATE/prev.json"
mv -f "$STATE/next.json" "$STATE/latest.json"   # advance only after a clean scan
[ -f "$STATE/ledger.next.json" ] && mv -f "$STATE/ledger.next.json" "$STATE/ledger.json"
if [ -n "${GUET_HART_OWNER:-}" ] && [ -n "${GUET_HART_KEY:-}" ]; then   # live dashboard: a hart outage must never fail the sweep
  GUET_BIN="$BIN" GUET_STATE_DIR="$STATE" "$HERE/guet-publish-dashboard.sh" >"$STATE/last/hart.json" 2>"$STATE/last/hart.err" || echo "guet-sweep: dashboard publish failed (see $STATE/last/hart.err)" >&2
fi
sum=$(tail -n 1 "$STATE/last/events.ndjson")
echo "$sum"
[ -s "$STATE/last/digest.md" ] && { echo; cat "$STATE/last/digest.md"; echo; }
[ "${GUET_EXIT_ZERO:-}" = "1" ] && exit 0
exit "$code"

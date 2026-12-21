# guet: north star

> **For every advisory that matters, the team knows within one cycle, with evidence and a no-patch mitigation, whether it is concerned. Zero false "safe".**

## The numbers that say it works

| Metric | Target | Why |
|---|---|---|
| False NOT-REACHABLE on the golden set | **0, forever** (a gate on every release) | Trust is the whole product |
| Advisory published to verdict delivered | one scheduler cycle (12 h by default); minutes for KEV/critical once the fast lane exists | cron baseline, a trigger later |
| Actionable ratio (AFFECTED + LIKELY that a human agrees is real) | at least 80 % | Noise is what other scanners already sell |
| Notifications per repository per week at steady state | at most 3 | Delta-only: only *changed* verdicts notify |
| Cold run, 100 repositories | within 5 minutes | Must fit inside a scheduled job |
| Rules reviewed by a human before first use | 100 % until the false-safe rate is proven | The LLM proposes, a person approves |

## Constraints we hold

- **Determinism:** no verdict depends on an LLM call at scan time.
- **Egress:** only CVE and package identifiers leave the host (feeds are pulled, source is never uploaded). A scan can run fully offline from a feed snapshot.
- **Honest scope per ecosystem:** guet declares which ecosystems have *condition-aware* probes and which only have version matching, in `guet guide` and in every report. No implied coverage.
- **Statelessness at the edge:** the binary reads and writes plain files (a state directory of JSON); it needs no database server.

## The long shot

An advisory text pasted into a chat, or arriving over a webhook at 3 a.m., turns into a reviewed rule, runs against every repository and deployed configuration, and lands as one message: *"2 affected, here are the lines, here is the one-line mitigation"*, before anyone is awake to ask "are we concerned?".

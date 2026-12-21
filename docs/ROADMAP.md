# guet: roadmap

Milestones are exit criteria, not dates. Status as of December 2026.

## Integration shape

```
scheduler (cron, CI, an agent platform), every 12 h
  └─ guet sweep --state-dir S --manifest repos.json --feeds
       ├─ refresh repositories (git worktrees, read-only)
       ├─ refresh feeds (KEV, EPSS, NVD, php.net, OSV) into an offline snapshot
       ├─ scan every repository, diff against the previous state, advance the ledger
       ├─ link tickets (GitLab, Redmine), update SLA clocks
       └─ print one compact JSON (per-team digests, rules still needed)
  └─ a person (or an agent that only proposes) approves rules: guet rules ...
  └─ delivery is the host's job: chat, mail, tickets, the findings page
```

guet is the deterministic core: no LLM, no scheduler. Exit codes `90`/`91` let a plain cron or CI job use it with nothing else.

## Done

| Milestone | What shipped |
|---|---|
| M0 walking skeleton | `guet ask`: one advisory, one PHP repository, five golden CVE rules, a golden gate |
| M1 scan contract | `guet scan` (state in/out, delta NDJSON, markdown digest), pinned lazy install, `guet sweep`, a scheduler entry script |
| M2 feeds and rules | rules as JSON and a review loop (propose, approve, reject); KEV, EPSS, NVD, php.net, OSV adapters; product gate |
| M3 ecosystem depth | Composer, npm / yarn / pnpm, PyPI / Poetry, Go, Maven, SBOM input; `package_version` conditions with ecosystem version ranges; dev-only dependencies |
| M4 triage and lifecycle | findings ledger, SLA clocks, acknowledge / accept risk / reopen, ticket links, bulk package-rule approval, scan log, the self-contained findings page |

## Next

- **Fast lane:** a `guet watch` daemon and/or a webhook trigger so KEV and critical advisories are verdicted in minutes, not at the next cycle.
- **More ecosystems:** mobile lock files (`Podfile.lock`, `Package.resolved`, `pubspec.lock`), then others on request.
- **Runtime-feature CVEs:** trigger lists (functions, settings) for advisories that need more than a version match.
- **Dev/prod information** where lock files do not say it (`yarn.lock`, pnpm 9).
- **Suggestions as diffs:** patch and mitigation suggestions as unified diffs, never applied by guet.
- **Releases:** static builds for linux amd64 and arm64 (needs a static TLS client), tagged and checksummed.
- **Another host integration**, besides cron and CI.

## Risks we watch

| Risk | Mitigation |
|---|---|
| False NOT-REACHABLE | conservative defaults, golden gate, reviewed rules, evidence on every negative |
| Parsing PHP/JS in machin | start with token-level probes; add a real parser per probe only when a golden case needs one |
| Source is not production | inventory sources beyond repositories; verdict `LIKELY` plus "what would settle it" |
| Rule-authoring quality | human review gate; rules are versioned data with provenance |
| Latency on critical CVEs | the fast lane; the KEV flag surfaces on the next report regardless |
| Run time on many repositories | delta state, per-file arenas, feed snapshots |

## Decisions

- Rules are JSON data validated by guet (`guet rules schema`).
- guet never calls an LLM itself. A host may use one to draft a rule; a person approves it.
- State is a directory of JSON files, so a scheduler can keep it anywhere. A database is not planned.

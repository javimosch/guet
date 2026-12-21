# How guet came about

One line per original commit, oldest first (the private history was dropped when the project became open source). Dates are 2026.

| Date | What changed |
|---|---|
| 12-17 | docs: VISION, NORTH-STAR, ROADMAP |
| 12-17 | M0: guet ask over PHP repos, 5 golden CVE rules, golden gate (25/25) |
| 12-17 | artifact-host: dashboard generator + mockup source (key stays outside the repo) |
| 12-17 | M1: guet scan (state/delta NDJSON), lazy-install shim, sweep entry point, scheduler template |
| 12-17 | release v0.1.0: static amd64/arm64 builds, pinned lazy install, changelog |
| 12-17 | artifact-host: dashboard shows v0.1.0 released |
| 12-17 | M2: rules as JSON + review loop, KEV/EPSS/OSV feeds, product gate (v0.2.0, unreleased) |
| 12-17 | M2: php.net changelog, NVD and GitHub advisory adapters; per-branch version_lt; composer-only advisories kept out of RULE NEEDED |
| 12-17 | M3: composer package_version condition, version-range engine, GHSA relevance filter, rules draft |
| 12-17 | M3: npm package-lock.json inventory (v1/v2/v3), npm product, semver prerelease precedence, GHSA paging per ecosystem |
| 12-17 | M3: python requirements.txt + poetry.lock inventory, pypi product, PEP 440 ordering, GHSA pip |
| 12-17 | M3: go.mod inventory (require/replace/indirect), go.sum inference below go 1.17, go product, GHSA go |
| 12-17 | M3: java (maven pom + gradle) inventory, maven product + version ordering, GHSA maven, guet inventory |
| 12-17 | M3: SBOM ingest (CycloneDX, syft, SPDX JSON) by purl; SBOM = complete inventory; image SBOMs via manifest |
| 12-17 | M3: yarn.lock (classic + berry) and pnpm-lock.yaml (5.4/6.0/9.0) inventories, npm aliases, peer suffixes |
| 12-17 | M4: triage + SLA clocks: ledger, ack/accept-risk/reopen, owner routing, per-team digests, scan-confirmed FIXED with MTTR |
| 12-17 | M4: live artifact-host dashboard (guet dashboard html/data, publisher script, ledger history), verified in headless Chrome and on a real artifact host |
| 12-17 | docs: assistant-platform plugin replaces the shell design; fix stale per-team digests in guet-sweep.sh (+ test) |
| 12-17 | guet sweep: the whole job in one command (stdin manifest, git worktree refresh, advance-on-clean, compact output), native dashboard publish, --repo-name, secrets from *_FILE |
| 12-17 | guet: per-file arenas (fixes 8x memory blow-up / OOM on real repos), php branch + SAPI from apt packages, manifest-declared runtime facts.sh |
| 12-17 | guet: GHSA asks about the packages of every manifest repo (sweep has no workspace); rules --file - reads stdin |
| 12-17 | guet sweep --only NAME: read-only on-demand scan of one repository (no state, ledger, or digest touched) |
| 12-17 | guet: sweep --only (read-only one-repo scan), dashboard page (self-contained, artifact-host-free), stdin read before refusals (EPIPE with a streaming host) |
| 12-18 | guet: rule condition 'since' (JIT CVE no longer hits php 5.6); benchmark vs teammate analysis |
| 12-18 | guet: findings carry a paste-ready trace (CVE link+title, repo link, file:line evidence with blob links); dashboard shows repo/CVE links, Copy trace, Scan now (host action); manifest url/ref |
| 12-18 | guet: scan log (scans.ndjson, 'guet scans list', --by/--trigger on sweep), dashboard repositories card with last scan + who |
| 12-18 | guet: ticket links (GitLab issues/MRs + Redmine) for each open finding: links refresh, sweep integration, dashboard chips + tracked/untracked + related tickets in the copied trace |
| 12-18 | guet dashboard: suggested ticket (FR title + body quoting the CVE id, with evidence) for findings nobody tracks, Copy suggested ticket |
| 12-18 | guet: match 'nofiles' (no such files = not applicable), product dotnet; a rule draft for review + test |
| 12-18 | guet: PHP files inside hidden tooling folders no longer make a repo a PHP one |
| 12-18 | guet: OSV package check (feeds source ospkg: exact name+version to OSV querybatch, advisories with a CVE id become package rules input), rules approve-package (human bulk approval above a severity), GHSA only by default with a token |
| 12-18 | guet ospkg: cache advisory details for a week |
| 12-18 | docs: changelog for the OSV package check and bulk approval |
| 12-18 | guet dashboard: severity filter (KEV/critical/high/medium/low/unverified) with counts that follow the other filters, kept in the url |
| 12-18 | guet ospkg: store the advisory text so the generic OSV enrichment does not refetch every advisory |
| 12-18 | guet: approvals log + 'approvals list', rules summary, revoke-package (undo the last batch), dashboard Package rules card with confirm/undo/history |
| 12-18 | guet dashboard: Documentation button (host action 'docs'); framed-message tests wait for delivery |
| 12-18 | guet: dev-only package findings (affected install is a dev dependency): LIKELY + dev_only in ledger/dashboard/trace, Dependencies filter (all / production / development) |
| 12-21 | dashboard: acknowledge / accept / reopen from the page, tooltips on every control, triage log |

# Changelog

## Unreleased

- **MongoDB store, slice S1** (opt-in, `docs/store.md`): `--store host:port/db` / `GUET_STORE`, password only from `GUET_STORE_PASS_FILE`. Decisions, rules, approvals and the scan log are flushed to `guet_*` collections right after the local write (idempotent upsert, deterministic `_id`, namespace `ws`); offline = one warning and carry on, `--store-required` exits 6. `guet store push|pull|check` adopts an existing state directory and merges back what is missing locally, reporting (never overwriting) conflicts. No store configured = no change. Plain TCP in this version.
- **OSV package check** (`guet feeds fetch --sources ospkg`, part of the default feed sources): every package guet finds in lock files (npm, yarn, pnpm, Composer, PyPI, Go, Maven; exact name and version) is sent to OSV.dev's batch endpoint (free, no token). Advisories that carry a CVE id and whose range contains an installed version become snapshot advisories with package ranges, feeding the same review loop as before (`rules draft`, approval, scan). Details are cached for a week (repeat run over 20 repos: 38 s instead of 307 s). GitHub's advisory source is now a default only when `GUET_GITHUB_TOKEN` is set.
- `guet rules approve-package --min-severity critical|high|moderate|low --by NAME`: a human approves, in one auditable decision, every mechanical (version-only) package rule at or above the severity; unknown severity is never approved; refused under `GUET_NO_APPROVE=1`.
- `match` conditions accept `"nofiles": "false"` (no file with these extensions = not applicable), rule product `dotnet`, `guet links refresh`, `guet scans list`, `guet sweep --only`, suggested tickets, PHP files in hidden tooling folders no longer count as a PHP footprint.

## unreleased (M3, on top of the held v0.2.0)
- M4: live dashboard for hart: `guet dashboard html|data`, `scripts/guet-publish-dashboard.sh` (curl only; template once, then data; private + live + freshness SLA), ledger history for the burn-down trend; the sweep publishes it after each clean scan when `GUET_HART_OWNER`/`GUET_HART_KEY` are set.
- M4: `guet triage` (ack / accept-risk with expiry / reopen / list / sla), findings ledger, SLA clocks + owner routing + per-team digests, scan-confirmed FIXED with MTTR, REOPENED; exit code ignores accepted risks.
- npm: yarn.lock (classic + berry) and pnpm-lock.yaml (5.4/6.0/9.0) inventories incl. `npm:` aliases, peer suffixes, patch/workspace entries.
- sbom: CycloneDX / syft / SPDX JSON ingest by purl (composer, npm, pypi, go, maven); an SBOM is a complete inventory of the ecosystems it lists; manifest `sbom` field = image SBOM; `ask|inventory --sbom`; php version from `pkg:generic/php`.
- java: pom.xml (parent/properties/dependencyManagement) + Gradle (lockfile, build.gradle[.kts], version catalog) inventory, `product: "maven"`, Maven version ordering, GHSA maven; `guet inventory`.
- go: go.mod inventory (require/replace/indirect/pseudo-versions), go.sum inference below go 1.17, `product: "go"`, GHSA go.
- python: requirements*.txt + poetry.lock inventory, `product: "pypi"`, PEP 440 ordering, GHSA pip; absence only counts in a complete inventory.
- npm: `package-lock.json` v1/v2/v3 inventory, `product: "npm"`, semver prerelease precedence, GHSA per ecosystem with paging.
- `package_version` condition: composer.lock inventory (prod/dev), version ranges, `guet semver <version> <range>`.
- Rule `product` may be `composer`; repos with no composer manifest are NOT AFFECTED.
- GHSA adapter keeps only advisories whose range covers an installed version; structured `pkgs` in the snapshot.
- `guet rules draft CVE [--propose]`: mechanical version-only rule from GHSA data (still human-approved).
- A version-only AFFECTED says so in its reason ("no reachability probe").

## v0.2.0 (unreleased) — M2: feeds and the rule review loop
- Rules are JSON data (`guet rules schema`); the 5 built-in CVEs are `rules/builtin/*.json`, embedded at build. Golden gate 30/30.
- `guet rules propose|approve|reject|show|validate|pending|list`; pending rules never decide; `GUET_NO_APPROVE=1` blocks approval.
- `guet feeds fetch|ingest|status`: CISA KEV + EPSS + OSV into an offline snapshot; scan reports `RULE NEEDED` once per new advisory.
- Scan events carry `kev` / `epss`; summary carries `pending` / `pending_cves`; product gate for non-PHP repos.
- Adapters: php.net changelog (fixed-in per branch), NVD 2.0 (CVSS, CPE), GitHub advisories (workspace composer packages). `version_lt.fixed` accepts a per-branch list.
- Composer-only advisories are stored but listed only by `rules pending --all` (no package_version condition until M3).
- Sweep script: `GUET_FEEDS=1` refreshes feeds (a failure is a warning, not a failed sweep).

## v0.1.0 — 2026-12-17
- `guet ask`: CVE ids from advisory text -> verdicts with evidence (PHP/composer, 5 golden CVEs).
- `guet scan`: many repos, state in/out, delta NDJSON events + markdown digest (host-platform contract).
- `scripts/ensure-guet.sh` (pinned lazy install, sha256-verified; `github:<owner>/<repo>` private releases),
  `scripts/guet-sweep.sh`, `scripts/release.sh` (static musl linux amd64/arm64 via zig).
- Limits: probes see literal call sites only; ecosystems other than PHP are not covered.

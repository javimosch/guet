<p align="center"><img src="docs/icon.svg" width="112" alt="guet: a watching eye whose pupil is a blinking cursor"></p>

# guet

**Are we concerned by this CVE?** guet answers that for every repository you own, on a schedule, with the evidence.

Most scanners tell you a vulnerable version is installed. guet goes one step further: it reads the code and the configuration and says whether the conditions that make the CVE exploitable are actually there, and shows the file and line it matched. A CLI first, built for people and for agents: JSON on stdout, stable exit codes, no LLM in the verdict.

```
$ guet ask --file advisory.txt --repo ./legacy-intranet --text
AFFECTED  CVE-2026-151070  MySQLnd escaping bypass (gb18030) -> SQL injection
  all exploit conditions confirmed
  [Y] php version in affected range (< 8.3.38) — php 8.3.36 < 8.3.38
        Dockerfile:1  FROM php:8.3.36-apache
  [Y] connection charset is gb18030 — charset = gb18030
        lib/config.php:2  return ['host' => 'db', 'charset' => 'gb18030'];
  [Y] manual escaping (real_escape_string / quote) on input — 1 match(es) in 2 file(s)
        lib/search.php:3  $q = mysqli_real_escape_string($db, $_GET['q']);
  mitigate: use prepared statements for every query
```

## Verdicts

| Verdict | Meaning |
|---|---|
| `AFFECTED` | The version is in range and every exploit condition guet could check is confirmed. |
| `LIKELY` | In range, but a condition cannot be verified from the code (or there is no rule). Never treated as safe. |
| `NOT REACHABLE` | In range, but a condition is provably false. |
| `NOT AFFECTED` | The version is outside the affected range. |

Exit codes: `0` nothing affected or likely, `90` at least one AFFECTED, `91` LIKELY but none AFFECTED, `2` usage error.

## What it does

- **`guet ask`**: paste an advisory, get a verdict per CVE for one repository.
- **`guet scan` / `guet sweep`**: many repositories, state kept between runs, only the changes reported; SLA clocks per severity; per-team digests.
- **Rules are data.** A rule is a JSON file with conditions (`version_lt`, `package_version`, `ini`, `fact_is`, `match`, ...). Only built-in rules and rules a person approved decide verdicts; an agent can propose a rule, never approve one.
- **Package advisories.** Lock files (npm, yarn, pnpm, Composer, PyPI, Poetry, Go, Maven) are checked against [OSV](https://osv.dev); a dev-only dependency is reported as such.
- **Feeds.** CISA KEV, EPSS, NVD, php.net and OSV into an offline snapshot; scans only read the snapshot.
- **Findings workflow.** Acknowledge, accept a risk (reason + expiry, 365 days at most) or reopen; a finding is fixed only when a later scan confirms it.
- **Ticket links.** Finds GitLab issues/MRs and Redmine tickets that mention the CVE.
- **A live findings page** (`guet dashboard page`): one self-contained HTML document with filters, tooltips and copy-ready traces to hand to a coding agent. It can be embedded in a host that offers an html widget (see [docs/EMBEDDING.md](docs/EMBEDDING.md)) or published to a hart artifact-host instance (`guet dashboard publish`, set `GUET_HART_URL`).

Your source code never leaves the machine that runs guet. For package advisories it sends installed package names and versions to OSV.dev; feeds are queried by CVE id or product.

## Build

guet is written in [machin](https://github.com/javimosch/machin) (MFL) and builds to one native binary. You need `machin` and a C compiler.

```sh
./build.sh                       # -> bin/guet
bin/guet guide                   # the whole contract as JSON
test/golden.sh                   # golden gate, about 1 s (needs jq)
```

Tests (`test/*.sh`) need `jq`; the dashboard test also needs Node with Playwright and Chrome.

## Use

```sh
bin/guet ask --file advisory.txt --repo ./app [--text]
bin/guet scan --workspace ./repos --manifest repos.json --state-out state.json
bin/guet feeds fetch --feeds-dir ./feeds
bin/guet rules pending --feeds-dir ./feeds
bin/guet rules approve-package --min-severity critical --by you
bin/guet sweep --state-dir ./state --manifest repos.json --feeds
bin/guet triage list --state-dir ./state --status open
bin/guet triage accept <repo> <CVE> --by you --reason "behind the VPN" --until 2027-03-01
bin/guet dashboard page --state-dir ./state > findings.html
```

Run `bin/guet guide` for every command, option and exit code.

Optional durable store: set `GUET_STORE=host:port/db` (password from `GUET_STORE_PASS_FILE`) and decisions, rules, approvals and the scan log are also kept in MongoDB; the state directory stays the working copy and offline work carries on. See [docs/store.md](docs/store.md) (plain TCP in v1: read the security notes).

## Safety

- Verdicts come from deterministic probes over code, config and SBOMs, never from an LLM.
- `GUET_NO_APPROVE=1` makes every approve and accept command refuse: use it wherever an agent runs guet. Only a person approving on purpose lifts it.
- Secrets (tokens, API keys) are read from the environment or from files; they are never taken from arguments and never printed.

## Project

- [docs/VISION.md](docs/VISION.md), [docs/NORTH-STAR.md](docs/NORTH-STAR.md), [docs/ROADMAP.md](docs/ROADMAP.md): what it is for, how we judge it, what is next.
- [docs/ORIGIN.md](docs/ORIGIN.md): how the tool came about, one line per original commit.
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md).

MIT licensed, see [LICENSE](LICENSE).

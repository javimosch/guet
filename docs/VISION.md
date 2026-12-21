# guet: vision

**guet** answers one question for a team, continuously: **"are *we* concerned by this CVE?"**

Not "does a package in your tree match a version range": every scanner does that and drowns teams in noise. guet answers the question a human actually asks when an advisory lands: *do our versions, our configuration and our code meet the conditions needed to exploit it?*

It started from a single PHP advisory (five CVEs fixed in one release) and the hand analysis that followed: which of our repositories run which PHP, behind which SAPI, with which settings, calling which function? guet automates that analysis and keeps the evidence.

## The verdict model

Every (CVE x repository) pair gets one of four verdicts, with evidence:

| Verdict | Meaning | Exit code |
|---|---|---|
| **AFFECTED** | version in range **and** every exploit condition confirmed (`file:line`) | 90 |
| **LIKELY** | version in range, some conditions cannot be verified from what guet can see | 91 |
| **NOT REACHABLE** | version in range, a condition is provably false (evidence kept) | 0 |
| **NOT AFFECTED** | version outside the range | 0 |

Rules that never bend:
1. **Unverifiable is LIKELY, never safe.** A wrong "not reachable" is the one unforgivable error.
2. **Every verdict carries its evidence**, positive *and* negative.
3. **Verdicts are deterministic.** Same inputs, same output. An LLM may *write* a rule once; it never *decides* a verdict. Rules are reviewable data; verdicts come from probes.
4. **Every answer includes a way out without patching** (disable a feature, prepared statements, a different SAPI), because upgrades take days and exposure is now.

## Agent-first, CLI-first, UI-last

- The product is a **binary** with a JSON contract and semantic exit codes. `guet guide` prints the full surface.
- The first and primary caller is **an agent or a scheduler**, not a person at a terminal.
- The findings page is *rendered from the JSON*; it never holds logic.

## Hosts

guet is a deterministic, LLM-free core that any scheduler can call: cron, CI, or an agent platform. The host owns **scheduling, repository access, delivery and any LLM reasoning**; guet owns **inventory, feeds, rules, probes, verdicts and state**. The seam is a small, versioned, JSON-in/JSON-out contract (`guet scan`, `guet sweep`) plus the embeddable findings page ([EMBEDDING.md](EMBEDDING.md)).

## What guet is not

- Not a SAST/DAST suite or a secrets scanner. It reads *advisories* and checks *conditions*.
- Not a patching tool. It proposes fixes and mitigations; it never edits your code.
- Not an inventory-only SBOM tool (it reads SBOM data as an input).
- Not a daemon-first product: a stateless run on a schedule is the baseline.

## Why machin

One static binary that a small shim can fetch in a second and run anywhere, with no Node or Python on the scanned box. guet is written in [machin](https://github.com/javimosch/machin) and gaps found along the way are filed there.

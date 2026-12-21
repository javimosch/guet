# Contributing

Issues and pull requests are welcome.

- Build with `./build.sh` (needs machin and a C compiler), run the suites with `test/<name>.sh`; each runs in seconds. Run the ones your change touches and `test/golden.sh`.
- Keep a change small and add a test next to it. Rules are JSON under `rules/builtin/`; a new built-in rule needs a golden case.
- A verdict must come from evidence in the repository (a file and line, a version, a setting). Do not add heuristics that guess.
- Never read a secret from an argument and never print one.
- Run `scripts/leak-check.sh` before committing if you keep a private blocklist (see the script header).

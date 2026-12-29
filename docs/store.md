# MongoDB as guet's durable store

Status: slice S1 (push, pull, adoption, best-effort flush). Slice S2 adds the ledger (one document with a revision and snapshots), the lease, outbox hardening and the full `guet store ...` command set.

## Why

The state directory (`triage/` decisions, rules, approvals, scan log, ledger) lives on one machine. A database gives you a place that survives redeploys and can be shared by several runners, without changing the on-disk formats guet already uses.

**Option B: MongoDB is the system of record, the state directory stays the working copy.** The local files are also the outbox: a human action is written to disk first and flushed to MongoDB right after. The store layer never deletes or rewrites a local decision or rule file. With no store configured, guet behaves exactly as before.

## Configuration

| setting | flag | environment | default |
|---|---|---|---|
| address | `--store host:port/db[?authSource=NAME]` | `GUET_STORE` | none (store off) |
| user | `--store-user` | `GUET_STORE_USER` | none (no authentication) |
| password file | `--store-pass-file` | `GUET_STORE_PASS_FILE` | none |
| namespace | `--store-ns` | `GUET_STORE_NS` | `ws` |
| fail instead of continue | `--store-required` | `GUET_STORE_REQUIRED=1` | off |
| collection prefix | none | `GUET_STORE_PREFIX` | `guet_` |

The password is read only from a file. A password in the command line (`--store-pass...`), in the address (`user:pass@host`) or in an environment variable (`GUET_STORE_PASS`, `GUET_STORE_PASSWORD`) is refused with exit 2 and the value is never echoed. `authSource` defaults to the database in the address. The address has no scheme (`db.example.org:27017/guet`).

## Collections and documents

`guet_decisions`, `guet_rules`, `guet_approvals`, `guet_scans` (S1) and `guet_ledger`, `guet_meta` (indexes only in S1; logic in S2).

Every document has `ws` (namespace), `v` (schema version, 1) and `ts` (ms epoch of the push). `_id` is deterministic:

| collection | `_id` | other fields |
|---|---|---|
| decisions | `ws:<file name>` | `name`, `repo`, `cve`, `action`, `by`, `body` (the file, verbatim) |
| rules | `ws:<kind>:<cve>` (kind = pending, approved, rejected) | `kind`, `id`, `body` (the file, verbatim) |
| approvals | `ws:<sha256 of the line>` | `rts` (the record's own time), `line` |
| scans | `ws:<sha256 of the line>` | `rts`, `line` |

Files are stored verbatim in `body` so a pull restores them byte for byte. Indexes: decisions `(ws, repo, cve, ts)`; rules unique `(ws, kind, id)`; approvals and scans `(ws, rts desc)`; ledger and meta `(ws)`.

## Push, adoption, pull

- **Push** is an upsert with `$setOnInsert`: pushing twice changes nothing, and an existing document is never overwritten. Decisions are immutable by design; a rule that is approved later becomes a second document (`approved`) next to the `pending` one, which stays as history.
- **Adoption** is the first push of an existing state directory: everything not yet in the store is uploaded, nothing else changes.
- **Pull** merges into the local state directory the documents that are missing locally. It never overwrites a local file. If a local file and a document with the same `_id` differ, that is a conflict: both are left as they are and the command exits 7. Log files (approvals, scans) are unioned by line and ordered by record time. A `pending` rule that has an `approved` or `rejected` twin is not resurrected. Documents whose `_id`, name or kind do not match what guet would have produced (for example a name with `..`) are skipped, so a hostile store cannot write outside the state directory. Pull works in the namespace only.
- Minimal S1 commands: `guet store push|pull|check --state-dir D [--rules-dir R] [--dry-run]` (`--dry-run` for pull).

## Failure behaviour

Write paths (`triage ack|accept|reopen`, `rules propose|approve|approve-package|reject`, the approvals log, the scan log) call a hook right after the local write. If the store is unreachable or refuses, guet prints one line to stderr (`guet: store: ...`), keeps going and exits as it would have. With `--store-required` it exits 6 instead (the local write stays; push later). The hook is a no-op without a store. Connection reads time out after 10 seconds. After the first failure in a process the store is not retried.

Exit codes added: 6 store unreachable, refused or failed; 7 pull conflicts. A refused configuration exits 2.

## Security notes

- **Plaintext in v1.** machin's MongoDB client speaks plain TCP: no TLS, so credentials negotiate with SCRAM-SHA-256 but the data travels unencrypted. Use it on a trusted network or through an encrypted tunnel (SSH, VPN) until TLS support lands. This is a known limit, not a recommendation.
- **Password file.** Mode 0600, owned by the account that runs guet. Never put it in argv, in the address or in an environment variable (guet refuses). Error messages never contain the password or the host name.
- **Least privilege.** Create a dedicated user whose role is limited to the `guet_*` collections of one database (a custom role with `find`, `insert`, `update`, `createIndex` on that collection pattern; no `remove`/`drop` is needed). Never reuse an application account. Decisions and rules are audit data: treat write access to these collections like write access to the state directory.
- The server must accept SCRAM-SHA-256 (MongoDB 4.0+; tested against 4.2, wire version 8). A standalone server has no transactions: every write is a single-document upsert.
- Tests: `test/store.sh` needs no server. `test/store-integration.sh` runs only with `GUET_STORE_IT=1`, uses a private collection prefix `guet_selftest_<timestamp>_` and drops only collections that start with it.

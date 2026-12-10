# 0003 — SQLite is the default persistence backend

- Status: Accepted
- Date: 2026-12-07

## Context

A scan dashboard must persist hosts, report payloads, schedules, audit
records, and API tokens without turning a single-binary scanner into a
database deployment. Operators run Auditless on laptops, jump hosts,
and small fleet controllers. Those environments rarely provide a
managed database service.

## Decision

Use the Python standard library `sqlite3` module with a schema created
on first use:

- `$AUDITLESS_DATA_DIR/auditless.db` holds structured records.
- Private key material stays outside the database in `keys/<host_id>`
  with owner-only permissions. Only key metadata is stored in SQLite.
- Schema evolution uses additive `ALTER TABLE` migrations guarded by
  `PRAGMA table_info`, so an existing database keeps working.
- Backup is a consistent SQLite snapshot written under `backups/` and
  pruned to the newest copies.

No ORM and no database server are required.

## Consequences

- Installation stays a single Python package with no external service.
- Writes are serialized by SQLite; this is acceptable for the expected
  single-controller workload.
- Fleet-scale deployments that outgrow one writer need the optional
  Postgres backend planned in the roadmap, with a parity test proving
  the same report scores identically on both backends.
- Secrets stored in SQLite can be encrypted with `AUDITLESS_MASTER_KEY`;
  unset means legacy plaintext mode for backward compatibility.

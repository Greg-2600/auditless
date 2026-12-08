# Architecture Decision Records

This directory records the decisions that shape Auditless. Each record
is short, immutable once accepted, and explains the context and the
trade-offs behind a choice. New decisions get the next number; dated
revisions supersede an old record instead of rewriting it.

## Index

- [0001 — Auditless is the single product name](0001-naming.md) —
  Accepted, 2026-12-07
- [0002 — Cron parsing and the scheduler loop stay
  separate](0002-scheduler.md) — Accepted, 2026-12-07
- [0003 — SQLite is the default persistence backend](0003-store-backend.md)
  — Accepted, 2026-12-07
- [0004 — Bearer tokens are the dashboard authentication
  model](0004-auth-model.md) — Accepted, 2026-12-07

## Adding a decision

1. Copy the headings used by the existing records: Context, Decision,
   and Consequences.
2. Set `Status: Proposed` until the change is agreed, then flip it to
   `Status: Accepted` in the same pull request that lands the work.
3. Add the new record to the index above and keep it alphabetical by
   number.
4. Keep every line under 80 characters so the markdown lint gate stays
   clean.

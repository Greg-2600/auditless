# 0002 — Cron parsing and the scheduler loop stay separate

- Status: Accepted
- Date: 2026-12-07

## Context

Unattended scans need two different pieces of behaviour: translating a
five-field cron expression into the next firing time, and running due
schedules with overlap protection, drift diffs, and webhook delivery.
Keeping both concerns in one module made the parser hard to test in
isolation and mixed pure time arithmetic with network calls.

## Decision

Keep the responsibilities separate:

- `auditless/cron.py` is a dependency-free, pure 5-field parser. It
  expands `*`, ranges, steps, and lists, then computes the next minute
  after a supplied timestamp.
- `auditless/scheduler.py` owns the tick loop, the in-process running
  set that prevents overlapping runs of one schedule, report diffing,
  notification policy, and webhook delivery.
- Schedules live in SQLite with a persisted `next_run`. `store.py`
  recomputes `next_run` whenever a cron expression or run record
  changes, so a process restart does not replay or skip work silently.

Parsing errors are raised when a schedule is created or updated, never
from the background loop at run time.

## Consequences

- Parser tests do not need a database, clock mocking library, or network.
- The scheduler loop can be ticked directly in tests with a fake store
  and scan callable.
- The two modules must keep their contract in sync: the store validates
  cron strings with the parser before saving them.
- A future single-scheduler refactor must preserve the pure parser and
  the persisted `next_run` behaviour described here.

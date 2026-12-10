# 0001 — Auditless is the single product name

- Status: Accepted
- Date: 2026-12-07

## Context

The project went through several names before 4.0. Old distributions,
import paths, console scripts, config directories, and documentation
titles still carried the previous branding. Mixed names made upgrade
instructions ambiguous and caused packaging metadata to drift from the
repository name.

## Decision

Use **Auditless** everywhere users interact with the project:

- Distribution, console script, and import package: `auditless`
- Module entry point: `python -m auditless`
- Environment variable prefix: `AUDITLESS_*`
- Product, UI, and documentation titles: **Auditless**
- Repository and artifact names: `Greg-2600/auditless`, `auditless-*`

The 4.0 release removed the old aliases rather than keeping a permanent
compatibility shim. Historical analysis documents keep their original
content where rewriting would distort the record.

## Consequences

- There is one spelling to document, test, and support.
- Old import paths and console scripts fail loudly instead of silently
  loading a second copy of the package.
- Upgrades from 3.x require the steps in `docs/MIGRATION_v4.md`.
- Packaging tests assert the distribution name, import name, and console
  script stay aligned.

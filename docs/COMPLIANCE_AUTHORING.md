# Compliance Framework Authoring Guide

Built-in compliance frameworks live in `auditless/compliance.py`. Custom
frameworks are described in a small YAML file so mappings can be reviewed,
versioned and validated before they are contributed or shared. This guide
documents the schema and the offline `auditless compliance lint` command.

## YAML schema

Required top-level keys:

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Lowercase slug, not a built-in framework id. |
| `title` | string | Human-readable benchmark name. |
| `version` | string | Identifier: letters, digits, `.`, `_`, `-`. |
| `sections` | mapping | Section id to section title. |
| `controls` | mapping | Control id to `{title, checks}`. |

Optional keys:

- `description`: free-text note about the benchmark scope.
- `unmapped`: mapping of test ID to a non-empty reason for checks that are
  intentionally outside this framework's scope.

Each control entry has:

- `title`: non-empty control title.
- `checks`: non-empty mapping of canonical test ID to `direct` or `partial`.
  A check may prove more than one control by appearing under each control.

Control ids must fall under a section key: either the id equals a section
key or starts with `<section>.` (for example section `"3"` covers control
`"3.4"`). Quote section and control keys in YAML so values such as `"1.1"`
stay strings instead of becoming numbers:

```yaml
id: acme-linux-baseline
title: ACME Linux Baseline
version: v1.0.0
description: Minimal custom baseline used in the authoring guide.
sections:
  "1": Access control
  "3": Network security
controls:
  "1.1":
    title: SSH server hardened
    checks:
      SSH-7408: direct
      AUTH-9262: partial
  "3.4":
    title: Host firewall enabled
    checks:
      FIRE-4512: direct
unmapped:
  STOR-6310: Capacity monitoring is covered by a separate storage runbook.
```

The same example is checked in at
`examples/compliance/custom-baseline.yaml`.

## Validate a framework

Lint runs entirely offline against the live test-ID registry:

```bash
auditless compliance lint examples/compliance/custom-baseline.yaml
# compliance framework OK: examples/compliance/custom-baseline.yaml
```

Exit status is `0` when the file is valid (warnings do not fail), `1` when
the schema or references have problems, and `2` on usage errors or when
PyYAML is unavailable.

The linter checks:

- required and unknown top-level keys, plus value types and id/version
  shape (built-in framework ids are reserved);
- quoted string keys for sections and controls, and control-to-section
  prefixes;
- `direct` or `partial` levels on every check mapping;
- test IDs against `CHECK_TEST_IDS`, with did-you-mean suggestions for
  typos;
- overlap between mapped and unmapped test IDs;
- coverage warnings listing registry checks that are neither mapped nor
  explicitly listed in `unmapped`.

## Rules for a good mapping

1. **Direct means the check proves the control.** Use `partial` when the
   check is adjacent evidence. When several checks contribute to one
   control, the worst known verdict wins during scoring.
2. **Use canonical test IDs only.** Run `auditless checks list --format
   json` or read `auditless/test_ids.py`; never invent identifiers.
   Unknown IDs are lint errors rather than silent gaps.
3. **Keep gaps explicit.** Every registry check that is not mapped should
   appear in `unmapped` with a concrete reason, so coverage percentages
   cannot mislead.
4. **Respect section boundaries.** Match the benchmark's own numbering
   for sections and controls instead of inventing a parallel scheme.
5. **Review against real evidence.** Confirm a finding's details actually
   demonstrate the control before marking it `direct`, and rerun the
   linter after any edit.

The linted YAML file is the reviewable source for authoring a framework
mapping; the built-in catalog in `auditless/compliance.py` remains the
scoring source until a mapping is reviewed and merged.

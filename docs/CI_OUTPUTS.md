# CI machine-readable outputs

Auditless renders the normal report plus two CI ingestion formats from the
same scan result:

| Format | Flag | Intended consumer |
| ------ | ---- | ----------------- |
| SARIF 2.1.0 | `--format sarif` | Code-scanning dashboards |
| JUnit XML | `--format junit` | Test-tab / test-report ingestion |

Both formats are generated offline from the in-memory scan result. Nothing
is uploaded; point the output at your CI integration step.

## SARIF

```bash
python -m auditless HOST USER PASS --format sarif --output auditless.sarif
```

SARIF results include:

- every finding (`fail` becomes `error`, `warn` becomes `warning`, and
  `unknown` becomes `note`);
- passing checks in the rule catalog, without an alert;
- the test ID as `ruleId`, the check item and details as the message, and
  the recommendation in `properties.recommendation`;
- a stable `partialFingerprints` value so re-scans deduplicate alerts.

The synthetic location `auditless/<hostname>.json` records which archived
report produced the finding.

## JUnit XML

```bash
python -m auditless HOST USER PASS --format junit --output auditless.xml
```

JUnit mapping:

- `fail` -> `<failure>`;
- `warn` -> passing `<testcase>` with `<system-out>` diagnostics;
- `unknown` -> `<skipped>` (not assessed, not evidence of a problem).

The suite carries the hardening index and level as properties when they
are present in the report.

## Exit policy

A completed scan exits 0 by default, so existing automation keeps working
even when findings are present. Add one or more exit-policy flags to gate
the job on finding status without parsing JSON:

```bash
# Fail on FAIL only
python -m auditless HOST USER PASS --fail-on-fail

# Fail on WARN and FAIL
python -m auditless HOST USER PASS --fail-on-warn

# Fail on UNKNOWN and FAIL
python -m auditless HOST USER PASS --fail-on-unknown
```

Once any `--fail-on-*` flag is supplied, FAIL findings always count, and
each flag adds its own status; combining `--fail-on-warn` and
`--fail-on-unknown` fails on any non-pass result. A violation exits 1 and
prints a counted summary to stderr; SSH, argument and other errors keep
exit status 2. Archived reports can be gated separately with the offline
[policy gate](POLICY_GATE.md).

## SBOM artifacts

`auditless sbom` emits a dependency SBOM for the installed tool, so CI can
archive the same component inventory that backs the signed container. It
runs entirely offline from package metadata, sorts components by package
URL for reproducible diffs, and skips packages that are not installed
rather than guessing a version.

```bash
# CycloneDX 1.5 (default)
auditless sbom --format cyclonedx --output auditless.cdx.json

# SPDX 2.3
auditless sbom --format spdx --output auditless.spdx.json
```

The root component is `auditless` at its installed version, and each
runtime dependency is linked with a `pkg:pypi/name@version` package URL.
In a source checkout without installed metadata the generator falls back
to `requirements.txt`. Set `SOURCE_DATE_EPOCH` to pin the document
timestamp when byte-identical artifacts matter.

## Redaction

`--redact hosts,ips,users` still applies before the file is written, so CI
artifacts can be shared with the same redaction policy as JSON reports.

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

## Redaction

`--redact ips,users` still applies before the file is written, so CI
artifacts can be shared with the same redaction policy as JSON reports.

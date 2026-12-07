# Policy gates for JSON reports

Auditless JSON reports can gate a pipeline on policy rather than on a
single exit code. Two equivalent examples ship in this repository:

- `examples/opa/auditless.rego` for teams already running Open Policy
  Agent (OPA).
- `scripts/policy_gate.py` for pipelines that cannot add a runtime
  dependency (stdlib only).

Both read an archived `--format json` report and fail when a `FAIL`
finding appears in a selected category, optionally including `WARN`
findings and a minimum hardening index. Everything runs offline; nothing
is uploaded.

## Produce the report

```bash
auditless web-01 admin --ask-password \
  --format json --output report.json
```

The gate reads the normal report fields (`checks[].status`,
`checks[].category`, `checks[].test_id`, `checks[].item`, and
`summary.hardening_index`), so no Auditless-specific API is required.

## Python gate (no OPA)

Gate every category:

```bash
python scripts/policy_gate.py report.json
```

Gate only authentication findings and require an index of at least 70:

```bash
python scripts/policy_gate.py report.json \
  --fail-on-category Authentication --min-index 70
```

`--fail-on-category` is repeatable and also accepts a comma-separated
list. Quotes are needed for category names containing spaces, for
example `--fail-on-category "Boot/Kernel"`. Add `--fail-on-warn` to
treat `WARN` findings as failures too.

Exit codes are `0` (policy passed), `1` (violations), and `2` (missing
or invalid input). Violations are printed to stderr, for example:

```text
policy gate: FAIL AUTH-9328 [Authentication] Default umask
policy gate: hardening index 62 is below 70
policy gate: 2 violation(s)
```

## OPA / Rego gate

Copy `examples/opa/policy.json` and adjust the `auditless` object:

```json
{
  "auditless": {
    "categories": ["Authentication"],
    "fail_on_warn": false,
    "min_index": 70
  }
}
```

An empty `categories` list gates every category. Evaluate the policy:

```bash
opa eval \
  --data examples/opa/auditless.rego \
  --data examples/opa/policy.json \
  --input report.json \
  'data.auditless.gate.deny'
```

Add `--fail-defined` to make `opa eval` exit non-zero when `deny` is
non-empty:

```bash
opa eval --fail-defined \
  --data examples/opa/auditless.rego \
  --data examples/opa/policy.json \
  --input report.json \
  'data.auditless.gate.deny'
```

Both implementations use the same defaults: gate all categories, only
`FAIL` counts unless `fail_on_warn` is true, and no index floor unless
`min_index` is set. If you change one implementation, update the other
and the offline conformance test in `tests/test_policy_gate.py`.

## Pipeline example

The snippet below is documentation only; Auditless does not change your
CI configuration. Replace `report.json` with the file produced by the
scan step.

```yaml
- name: Auditless policy gate
  run: |
    python scripts/policy_gate.py report.json \
      --fail-on-category Authentication --min-index 70
```

OPA is a drop-in replacement for the last step when it is installed in
the runner image. The gate never calls a remote service, so it is safe
for air-gapped runners.

# 🛠️ Development & Testing Scripts

This directory contains utility scripts for Auditless development and testing.

## Scripts Overview

> **Note:** test IDs are now attached at runtime by the `CHECK_TEST_IDS`
> registry (`auditless/test_ids.py`); no source patching is needed.

**Requirements:** Python 3.11+

### test_json_output.py
**Purpose:** Testing script for validating JSON output format and structure compliance.

**Usage:**
```bash
python scripts/test_json_output.py [options]
```

**Features:**
- Validate JSON output structure
- Test JSON schema compliance
- Verify required fields
- Performance testing
- For development/QA purposes only

**Requirements:** Python 3.11+

### bench_checks.py
**Purpose:** Hermetic core-suite benchmark + CI performance gate (stdlib only).

**Usage:**
```bash
# Manual timing with simulated 50ms RTT
.venv/bin/python scripts/bench_checks.py --latency 0.05 --jobs 8

# CI gate: fail unless parallel speedup reaches 2.0x
.venv/bin/python scripts/bench_checks.py --check 2.0
```

The gate asserts the sequential/parallel **ratio**, not absolute
seconds, so results are comparable across machines (no rotting
baseline, no shared-runner flake). It catches orchestration
regressions (serialized pools, per-scan serial overhead); deliberate
workload growth (more checks) is versioned, not gated.

### bench_fleet.py
**Purpose:** Manual fleet benchmark (sequential vs parallel fleet scans).

**Usage:**
```bash
python scripts/bench_fleet.py [targets=3]
```

Stays **manual**: it boots throwaway containers and pulls registry
images, which is too heavy and flaky for a per-PR gate. Run it
locally before fleet-scale changes; the per-PR gate is
`bench_checks.py --check` (above).

## Label sync

`sync_labels.py` reads `.github/labels.yml` and creates or updates the
repository labels with the GitHub CLI. It prints the commands by default
and only changes GitHub when `--apply` is passed.

```bash
# Review the commands
python scripts/sync_labels.py

# Apply with an authenticated gh CLI
python scripts/sync_labels.py --apply
```

Issue templates and `dependabot.yml` reference these labels, so update
the YAML file rather than creating labels by hand.

## Running During Development

```bash
# Run all development tests
python scripts/test_json_output.py
```

## Integration with Main Tests

These scripts are supplementary to the main test suite located in `/tests/`. For comprehensive testing, see:
- **Unit Tests:** `pytest tests/`
- **Code Quality:** `black --check auditless/` and `ruff check auditless/`
- **Coverage:** `pytest tests/ --cov=auditless`

## Contributing

When adding new scripts:
1. Add docstrings explaining purpose and usage
2. Include error handling
3. Add to this README
4. Ensure compatibility with Python 3.11+
5. Follow Black and Pylint standards

For contribution guidelines, see [../.github/CONTRIBUTING.md](../.github/CONTRIBUTING.md)

---

**Note:** These scripts are development tools and are not required for normal operation of Auditless.

## Policy gate

`policy_gate.py` fails a pipeline on findings in an archived JSON report.
It is stdlib only; the OPA/Rego equivalent is in `examples/opa/`.

```bash
# Gate every category
python scripts/policy_gate.py report.json

# Gate one category and require a minimum hardening index
python scripts/policy_gate.py report.json \
  --fail-on-category Authentication --min-index 70
```

Exit codes are `0` (passed), `1` (violations), and `2` (bad input).
See [policy gates](../docs/POLICY_GATE.md) for the OPA example and
pipeline wiring.

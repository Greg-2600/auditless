# Check Authoring Guide

Auditless checks are small, read-only probes that turn one remote command
into a pass/warn/fail verdict with a remediation hint. This guide mirrors
[REMEDIATION_AUTHORING.md](REMEDIATION_AUTHORING.md) and pairs with the
`auditless new-check` scaffold generator.

## Quick start

Generate a copy-paste scaffold (nothing is written unless `--output` is
given):

```bash
auditless new-check disk_pressure --test-id STOR-6400 \
  --title "Disk pressure" --category "Storage"
```

The generator validates the function name and test ID against the live
registry and refuses to shadow an existing check or reuse an allocated
ID. It prints five sections: the check function, the registry entry, the
runner wiring, the compliance stance, and offline test stubs.

| Option | Meaning |
| --- | --- |
| `--test-id ID` | New Lynis-style identifier (required) |
| `--title TEXT` | Finding title shown in reports |
| `--category TEXT` | Report category (default `Custom`) |
| `--output PATH` | Write the scaffold to a file instead of stdout |
| `--force` | Overwrite an existing `--output` file |

Registered checks appear automatically in `auditless checks list`, its
`--format json` output, and `auditless checks show TEST-ID`; the catalog
reads the live docstring, category and verdict paths, so there is no
second metadata table to update.

## Where checks live

- Core checks live in `auditless/checks.py`; focused modules use
  `auditless/checks_audit.py`, `checks_container.py`, and so on.
- `auditless/test_ids.py` (`CHECK_TEST_IDS`) is the canonical function to
  test-ID registry. The decorator attaches IDs at runtime.
- `_check_thunks()` in `auditless/checks.py` lists core checks in report
  order. The sequential and parallel runners share it, so add one entry
  and both stay in sync.
- Dedicated modules expose their own `run_all_*` aggregator; wire that
  into the CLI where the module is merged.
- `auditless/compliance.py` must give every new ID a stance: map it in
  `TEST_CIS`, or list it in `UNMAPPED_REASONS` with a documented reason.
  The registry test fails on silent gaps.
- Unit tests live in `tests/test_checks_*.py` and never touch a host.

## Anatomy of a check

```python
def check_disk_pressure(
    client: "SSHSession", timeout: int = 60
) -> CheckResult:
    """Disk pressure.

    Test ID: STOR-6400
    Category: Storage
    """
    category = "Storage"
    test_id = "STOR-6400"
    try:
        exit_code, stdout, stderr = client.run(
            "df -P / | tail -1 | awk '{print $5}'", timeout=timeout
        )
        output = stdout.strip()
        if exit_code != 0:
            return _warn(
                "Disk pressure",
                f"Probe failed: {output or stderr.strip()}",
                "Investigate the probe failure first.",
                category,
                test_id,
            )
        if int(output.rstrip("%")) >= 90:
            return _fail(
                "Disk pressure",
                f"Root filesystem is {output} full.",
                "Free space or grow the filesystem.",
                category,
                test_id,
            )
        return _pass(
            "Disk pressure",
            f"Root filesystem is {output} full.",
            "No action needed.",
            category,
            test_id,
        )
    except Exception as exc:  # noqa: BLE001 - one check never aborts a scan
        return _fail(
            "Disk pressure",
            f"Error checking disk pressure: {exc}",
            "Verify SSH connectivity and permissions.",
            category,
            test_id,
        )
```

Result helpers live in `auditless/checks.py`:

- `_pass`: the secure state was assessed and proven.
- `_warn`: degraded, partial, or unverified-but-not-failed state.
- `_fail`: an assessed insecure state.
- `_unknown`: the check could not run (missing tool, no privilege,
  timeout). Unknown is excluded from scoring; never use it to hide a
  finding you actually observed.

Use `client.run(command, timeout=...)` for direct probes. If the check
may need `sudo` or benefits from the per-scan command cache, call `_run`
instead; it accepts the sudo password and a `command_timeout`.

## Probe rules

1. **Read-only.** No writes, service changes, or package installs.
2. **Bounded.** Prefer a single short command; cap output and parse only
   what the verdict needs. The runner enforces a global timeout anyway.
3. **Honest absence.** If the tool or file is missing, return `_warn` or
   `_unknown` with a clear reason, not `_pass`.
4. **No secrets.** Never print credentials, tokens, or full config files
   that may contain them; summarise the relevant setting instead.
5. **Deterministic.** Sort lists and avoid timestamps or hostnames in
   values that tests compare.

## Wiring checklist

1. Add the function to the right `checks*.py` module.
2. Add `"check_name": "CATEGORY-1234"` to `CHECK_TEST_IDS`.
3. Add `("check_name", lambda: check_name(ssh))` to `_check_thunks()`,
   or merge the module's `run_all_*` aggregator.
4. Add the compliance mapping or an `UNMAPPED_REASONS` entry.
5. Add offline tests covering pass, warn, fail, and exception paths.
6. Document any new profile option in `README.md` and the profile schema.

## Test pattern

Mock the client; the probe string is irrelevant to the assertion:

```python
from unittest.mock import Mock

from auditless.checks import check_disk_pressure


def test_disk_pressure_fails_above_threshold():
    client = Mock()
    client.run.return_value = (0, "95%", "")
    result = check_disk_pressure(client)
    assert result.status == "fail"
    assert result.test_id == "STOR-6400"
```

Run the focused suite and the registry/compliance guards:

```bash
pytest tests/test_check_authoring.py tests/test_checks_*.py \
  tests/test_compliance.py -q
ruff check auditless tests
black --check auditless tests
```

## Lint enforcement

A custom Pylint checker (`auditless/pylint_check_authoring.py`, loaded by
`.pylintrc`) enforces the authoring metadata on every top-level `check_*`
function in the `checks*.py` modules:

- `W9701` (`check-authoring-missing-category`): a non-empty literal
  `category = "..."` assignment is required.
- `W9702` (`check-authoring-missing-test-id`): the function must be
  registered in `CHECK_TEST_IDS` or assign a non-empty literal
  `test_id = "..."`.
- `W9703` (`check-authoring-missing-remediation`): every `_pass`, `_warn`,
  `_fail` and `_unknown` call needs a non-empty remediation/recommendation
  argument.

The normal `pylint auditless/ --fail-under=10.0` gate runs these checks
alongside the rest of the linters.

## Checklist before opening a PR

- [ ] New test ID is unique and registered (`CHECK_TEST_IDS`).
- [ ] The check is wired into the runtime path (thunk or aggregator).
- [ ] Compliance stance is mapped or explicitly unmapped with a reason.
- [ ] Pass, warn, fail, and exception paths have offline tests.
- [ ] Probe is read-only, bounded, and secret-free.
- [ ] `ruff`, `black`, `mypy`, and the focused tests pass.
- [ ] `ROADMAP.md` item is checked only after the PR merges.

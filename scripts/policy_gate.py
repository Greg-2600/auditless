#!/usr/bin/env python3
"""Fail a pipeline on archived Auditless JSON report findings.

This is the OPA-free companion to ``examples/opa/auditless.rego``: both
implement the same policy so a pipeline can gate on a report without any
extra runtime dependency. Categories are matched exactly against the
report's ``category`` field; omit ``--fail-on-category`` to gate every
category.

Exit codes: 0 = policy passed, 1 = policy violations, 2 = bad input.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any


def _categories(values: Iterable[str] | None) -> set[str]:
    """Flatten repeatable and comma-separated category arguments."""
    selected: set[str] = set()
    for value in values or ():
        selected.update(part.strip() for part in value.split(",") if part.strip())
    return selected


def evaluate(
    report: dict[str, Any],
    *,
    categories: Iterable[str] = (),
    fail_on_warn: bool = False,
    min_index: float | None = None,
) -> list[str]:
    """Return policy violations for one parsed report payload.

    Args:
        report: ``--format json`` report payload.
        categories: Exact category names to gate; empty means all.
        fail_on_warn: Treat WARN findings as failures too.
        min_index: Reject a missing or lower ``summary.hardening_index``.

    Returns:
        Human-readable violations in report order; empty when the policy
        passes.
    """
    selected = _categories(categories)
    statuses = {"fail"} | ({"warn"} if fail_on_warn else set())
    violations: list[str] = []

    checks = report.get("checks")
    if not isinstance(checks, list):
        checks = []
    for check in checks:
        if not isinstance(check, dict):
            continue
        status = check.get("status")
        if status not in statuses:
            continue
        category = check.get("category", "")
        if selected and category not in selected:
            continue
        violations.append(
            "{} {} [{}] {}".format(
                str(status).upper(),
                check.get("test_id", ""),
                category,
                check.get("item", ""),
            )
        )

    if min_index is not None:
        summary = report.get("summary")
        index = summary.get("hardening_index") if isinstance(summary, dict) else None
        if isinstance(index, bool) or not isinstance(index, (int, float)):
            violations.append(f"hardening index missing (required >= {min_index:g})")
        elif index < min_index:
            violations.append(f"hardening index {index:g} is below {min_index:g}")

    return violations


def main(argv: Sequence[str] | None = None) -> int:
    """Run the policy gate CLI and return its process exit code."""
    parser = argparse.ArgumentParser(
        description="Fail on findings in an Auditless JSON report."
    )
    parser.add_argument("report", help="Path to an --format json report")
    parser.add_argument(
        "--fail-on-category",
        action="append",
        default=[],
        metavar="CATEGORY",
        help="Gate only these exact categories (repeatable or comma-separated); "
        "default: every category",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Treat WARN findings as failures as well as FAIL",
    )
    parser.add_argument(
        "--min-index",
        type=float,
        default=None,
        metavar="N",
        help="Fail when summary.hardening_index is missing or below N",
    )
    options = parser.parse_args(argv)

    try:
        payload = json.loads(Path(options.report).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"policy gate: cannot read {options.report}: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"policy gate: invalid JSON in {options.report}: {exc}", file=sys.stderr)
        return 2
    if not isinstance(payload, dict):
        print("policy gate: report must be a JSON object", file=sys.stderr)
        return 2

    violations = evaluate(
        payload,
        categories=options.fail_on_category,
        fail_on_warn=options.fail_on_warn,
        min_index=options.min_index,
    )
    if not violations:
        print("policy gate: 0 violations")
        return 0

    for violation in violations:
        print(f"policy gate: {violation}", file=sys.stderr)
    print(f"policy gate: {len(violations)} violation(s)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

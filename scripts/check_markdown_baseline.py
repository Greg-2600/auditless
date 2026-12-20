"""Check markdownlint results against the checked in baseline."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from collections import Counter
from typing import Iterable

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = ROOT / ".markdownlint-baseline.json"
FINDING = re.compile(
    r"^(?P<file>[^:\r\n]+):(?P<line>\d+)(?::(?P<column>\d+))? "
    r"error (?P<rule>MD\d{3})/"
)

Finding = tuple[str, str, int]


def parse_findings(output: str) -> set[Finding]:
    findings: set[Finding] = set()
    for line in output.splitlines():
        match = FINDING.match(line)
        if match:
            findings.add(
                (match.group("file"), match.group("rule"), int(match.group("line")))
            )
    return findings


def load_baseline(path: pathlib.Path = BASELINE) -> set[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        (file_name, rule, line)
        for file_name, rules in data["findings"].items()
        for rule, lines in rules.items()
        for line in lines
    }


def write_baseline(findings: Iterable[Finding], path: pathlib.Path = BASELINE) -> None:
    grouped: dict[str, dict[str, list[int]]] = {}
    for file_name, rule, line in sorted(findings):
        grouped.setdefault(file_name, {}).setdefault(rule, []).append(line)
    payload = {"version": 1, "findings": grouped}
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


Delta = tuple[str, str, int]


def compare_findings(
    current: set[Finding], baseline: set[Finding]
) -> tuple[list[Delta], list[Delta]]:
    """Compare by file/rule counts so shifted line numbers are not new findings."""
    current_counts = Counter((file_name, rule) for file_name, rule, _ in current)
    baseline_counts = Counter((file_name, rule) for file_name, rule, _ in baseline)
    new = [
        (
            file_name,
            rule,
            current_counts[(file_name, rule)] - baseline_counts[(file_name, rule)],
        )
        for file_name, rule in sorted(current_counts)
        if current_counts[(file_name, rule)] > baseline_counts[(file_name, rule)]
    ]
    resolved = [
        (
            file_name,
            rule,
            baseline_counts[(file_name, rule)] - current_counts[(file_name, rule)],
        )
        for file_name, rule in sorted(baseline_counts)
        if baseline_counts[(file_name, rule)] > current_counts[(file_name, rule)]
    ]
    return new, resolved


def _unmatched_current_lines(
    baseline_lines: list[int], current_lines: list[int]
) -> list[int]:
    """Return current lines not paired with baseline lines (allowing shifts)."""
    if not baseline_lines:
        return list(current_lines)
    rows = len(baseline_lines)
    cols = len(current_lines)
    infinity = 10**9
    costs = [[infinity] * (cols + 1) for _ in range(rows + 1)]
    for col in range(cols + 1):
        costs[0][col] = 0
    for row in range(1, rows + 1):
        for col in range(row, cols + 1):
            skip = costs[row][col - 1]
            match = costs[row - 1][col - 1] + abs(
                baseline_lines[row - 1] - current_lines[col - 1]
            )
            costs[row][col] = min(skip, match)

    unmatched: list[int] = []
    row, col = rows, cols
    while row > 0:
        difference = abs(baseline_lines[row - 1] - current_lines[col - 1])
        match = costs[row - 1][col - 1] + difference
        if col > row and costs[row][col - 1] < match:
            unmatched.append(current_lines[col - 1])
            col -= 1
        else:
            row -= 1
            col -= 1
    unmatched.extend(current_lines[:col])
    return sorted(unmatched)


def new_finding_lines(current: set[Finding], baseline: set[Finding]) -> list[Finding]:
    """Return current findings beyond the baseline count for each file/rule."""
    baseline_by_key: dict[tuple[str, str], list[int]] = {}
    current_by_key: dict[tuple[str, str], list[int]] = {}
    for file_name, rule, line in baseline:
        baseline_by_key.setdefault((file_name, rule), []).append(line)
    for file_name, rule, line in current:
        current_by_key.setdefault((file_name, rule), []).append(line)

    new: list[Finding] = []
    for (file_name, rule), current_lines in sorted(current_by_key.items()):
        baseline_lines = baseline_by_key.get((file_name, rule), [])
        if len(current_lines) <= len(baseline_lines):
            continue
        for line in _unmatched_current_lines(
            sorted(baseline_lines), sorted(current_lines)
        ):
            new.append((file_name, rule, line))
    return new


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="rewrite the baseline")
    options = parser.parse_args()

    result = subprocess.run(
        ["markdownlint-cli2"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    if result.returncode == 2:
        return 2

    current = parse_findings(result.stdout + result.stderr)
    if options.update:
        write_baseline(current)
        print(f"Baseline updated with {len(current)} findings")
        return 0

    baseline = load_baseline()
    new, resolved = compare_findings(current, baseline)
    if resolved:
        count = sum(delta for _, _, delta in resolved)
        print(f"{count} baseline findings resolved, refresh the baseline")
    for file_name, rule, delta in new:
        print(f"NEW {file_name}:{rule} (+{delta})", file=sys.stderr)
    if new:
        details = new_finding_lines(current, baseline)
        for file_name, rule, line in details:
            print(f"  {file_name}:{line} error {rule}", file=sys.stderr)
        count = sum(delta for _, _, delta in new)
        print(f"{count} new markdownlint findings", file=sys.stderr)
        print(
            "Fix each listed line (wrap prose under 80 characters and keep "
            "blank lines around headings); do not refresh the baseline.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

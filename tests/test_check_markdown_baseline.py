"""Edge-case tests for the markdownlint baseline helper script.

Covers empty baselines, new/resolved findings and malformed input for
``scripts/check_markdown_baseline.py``. Everything is offline and uses
``tmp_path`` for file fixtures.
"""

import importlib.util
import json
import pathlib
import sys

import pytest

MODULE_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "scripts"
    / "check_markdown_baseline.py"
)
SPEC = importlib.util.spec_from_file_location(
    "check_markdown_baseline_edges", MODULE_PATH
)
assert SPEC is not None and SPEC.loader is not None
baseline_tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline_tool)


class _FakeResult:
    """Minimal stand-in for subprocess.CompletedProcess."""

    def __init__(self, stdout: str = "", stderr: str = "", returncode: int = 1) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


# --- parse_findings: malformed input ---------------------------------------


def test_parse_findings_empty_output_yields_nothing() -> None:
    assert baseline_tool.parse_findings("") == set()
    assert baseline_tool.parse_findings("\n\n") == set()


def test_parse_findings_ignores_non_finding_lines() -> None:
    output = (
        "markdownlint-cli2 v0.24.2\n"
        "Running lint on 3 files\n"
        "Summary: 0 issues in 0 files\n"
        "some random note: 12 error MDxyz/nope\n"
    )
    assert baseline_tool.parse_findings(output) == set()


def test_parse_findings_ignores_malformed_finding_lines() -> None:
    output = (
        "README.md:abc:81 error MD013/line-length bad line number\n"
        "README.md:7:81 warning MD013/line-length not an error\n"
        ":7:81 error MD013/line-length empty file name\n"
        "README.md:7:81 error MD13/line-length short rule id\n"
    )
    assert baseline_tool.parse_findings(output) == set()


def test_parse_findings_handles_missing_column() -> None:
    output = "docs/guide.md:12 error MD022/blanks-around-headings headings\n"
    assert baseline_tool.parse_findings(output) == {("docs/guide.md", "MD022", 12)}


def test_parse_findings_keeps_first_of_multiple_matches_per_line() -> None:
    output = (
        "README.md:7:81 error MD013/line-length first\n"
        "README.md:7:81 error MD013/line-length duplicate\n"
    )
    assert baseline_tool.parse_findings(output) == {("README.md", "MD013", 7)}


# --- load_baseline: empty and malformed baselines --------------------------


def test_load_baseline_empty_findings(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "baseline.json"
    target.write_text(json.dumps({"version": 1, "findings": {}}), encoding="utf-8")
    assert baseline_tool.load_baseline(target) == set()


def test_load_baseline_ignores_extra_top_level_keys(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "baseline.json"
    payload = {
        "version": 1,
        "generated": "2026-01-01",
        "findings": {"README.md": {"MD013": [7, 20]}},
    }
    target.write_text(json.dumps(payload), encoding="utf-8")
    assert baseline_tool.load_baseline(target) == {
        ("README.md", "MD013", 7),
        ("README.md", "MD013", 20),
    }


def test_load_baseline_raises_on_invalid_json(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "baseline.json"
    target.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        baseline_tool.load_baseline(target)


def test_load_baseline_raises_on_missing_findings_key(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "baseline.json"
    target.write_text(json.dumps({"version": 1}), encoding="utf-8")
    with pytest.raises(KeyError):
        baseline_tool.load_baseline(target)


def test_load_baseline_raises_when_findings_is_not_a_mapping(
    tmp_path: pathlib.Path,
) -> None:
    target = tmp_path / "baseline.json"
    target.write_text(json.dumps({"findings": ["not", "a", "dict"]}), encoding="utf-8")
    with pytest.raises(AttributeError):
        baseline_tool.load_baseline(target)


def test_write_baseline_empty_then_reload_round_trip(tmp_path: pathlib.Path) -> None:
    target = tmp_path / "baseline.json"
    baseline_tool.write_baseline(set(), target)
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload == {"version": 1, "findings": {}}
    assert baseline_tool.load_baseline(target) == set()


# --- compare_findings: empty sides -----------------------------------------


def test_compare_findings_both_empty() -> None:
    assert baseline_tool.compare_findings(set(), set()) == ([], [])


def test_compare_findings_empty_baseline_marks_everything_new() -> None:
    current = {("a.md", "MD013", 4), ("a.md", "MD013", 8), ("b.md", "MD022", 2)}
    assert baseline_tool.compare_findings(current, set()) == (
        [("a.md", "MD013", 2), ("b.md", "MD022", 1)],
        [],
    )


def test_compare_findings_empty_current_marks_everything_resolved() -> None:
    baseline = {("a.md", "MD013", 4), ("a.md", "MD013", 8), ("b.md", "MD022", 2)}
    assert baseline_tool.compare_findings(set(), baseline) == (
        [],
        [("a.md", "MD013", 2), ("b.md", "MD022", 1)],
    )


def test_new_finding_lines_empty_baseline_flags_all_current() -> None:
    current = {("b.md", "MD013", 9), ("a.md", "MD013", 4), ("a.md", "MD022", 2)}
    assert baseline_tool.new_finding_lines(current, set()) == [
        ("a.md", "MD013", 4),
        ("a.md", "MD022", 2),
        ("b.md", "MD013", 9),
    ]


def test_new_finding_lines_empty_current_flags_nothing() -> None:
    baseline = {("a.md", "MD013", 4)}
    assert baseline_tool.new_finding_lines(set(), baseline) == []


# --- compare_findings / new_finding_lines: new and resolved ----------------


def test_compare_findings_reports_new_count_beyond_baseline() -> None:
    baseline = {("a.md", "MD013", 4)}
    current = {
        ("a.md", "MD013", 4),
        ("a.md", "MD013", 9),
        ("a.md", "MD013", 12),
    }
    assert baseline_tool.compare_findings(current, baseline) == (
        [("a.md", "MD013", 2)],
        [],
    )


def test_compare_findings_reports_resolved_when_current_is_subset() -> None:
    baseline = {("a.md", "MD013", 4), ("a.md", "MD013", 5), ("b.md", "MD022", 2)}
    current = {("a.md", "MD013", 4)}
    assert baseline_tool.compare_findings(current, baseline) == (
        [],
        [("a.md", "MD013", 1), ("b.md", "MD022", 1)],
    )


def test_new_finding_lines_flags_extra_line_in_same_file_and_rule() -> None:
    baseline = {("README.md", "MD013", 10)}
    current = {("README.md", "MD013", 10), ("README.md", "MD013", 42)}
    assert baseline_tool.new_finding_lines(current, baseline) == [
        ("README.md", "MD013", 42)
    ]


def test_new_finding_lines_flags_multiple_new_lines_sorted() -> None:
    baseline = {("README.md", "MD013", 10), ("README.md", "MD013", 20)}
    current = {
        ("README.md", "MD013", 10),
        ("README.md", "MD013", 20),
        ("README.md", "MD013", 33),
        ("README.md", "MD013", 5),
    }
    assert baseline_tool.new_finding_lines(current, baseline) == [
        ("README.md", "MD013", 5),
        ("README.md", "MD013", 33),
    ]


def test_new_finding_lines_no_new_when_counts_match_despite_shift() -> None:
    baseline = {("docs/guide.md", "MD022", 12), ("docs/guide.md", "MD022", 40)}
    current = {("docs/guide.md", "MD022", 15), ("docs/guide.md", "MD022", 43)}
    assert baseline_tool.new_finding_lines(current, baseline) == []


# --- main(): empty baseline, new and resolved flows ------------------------


def test_main_with_empty_baseline_fails_on_any_finding(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        baseline_tool.subprocess,
        "run",
        lambda *args, **kwargs: _FakeResult(
            stdout="README.md:5 error MD013/line-length line too long\n"
        ),
    )
    monkeypatch.setattr(baseline_tool, "load_baseline", lambda: set())
    monkeypatch.setattr(sys, "argv", ["check_markdown_baseline.py"])
    assert baseline_tool.main() == 1
    captured = capsys.readouterr()
    assert "NEW README.md:MD013 (+1)" in captured.err
    assert "README.md:5 error MD013" in captured.err
    assert "1 new markdownlint findings" in captured.err


def test_main_with_only_resolved_findings_succeeds(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        baseline_tool.subprocess,
        "run",
        lambda *args, **kwargs: _FakeResult(
            stdout="docs/guide.md:3 error MD022/blanks-around-headings headings\n"
        ),
    )
    monkeypatch.setattr(
        baseline_tool,
        "load_baseline",
        lambda: {("docs/guide.md", "MD022", 3), ("README.md", "MD013", 7)},
    )
    monkeypatch.setattr(sys, "argv", ["check_markdown_baseline.py"])
    assert baseline_tool.main() == 0
    captured = capsys.readouterr()
    assert "1 baseline findings resolved, refresh the baseline" in captured.out
    assert "NEW" not in captured.err


def test_main_clean_run_without_baseline_findings(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        baseline_tool.subprocess,
        "run",
        lambda *args, **kwargs: _FakeResult(stdout="Summary: 0 issues in 0 files\n"),
    )
    monkeypatch.setattr(baseline_tool, "load_baseline", lambda: set())
    monkeypatch.setattr(sys, "argv", ["check_markdown_baseline.py"])
    assert baseline_tool.main() == 0
    captured = capsys.readouterr()
    assert "NEW" not in captured.err
    assert "resolved" not in captured.out


def test_main_propagates_tool_exit_code_2(monkeypatch) -> None:
    monkeypatch.setattr(
        baseline_tool.subprocess,
        "run",
        lambda *args, **kwargs: _FakeResult(stderr="config error\n", returncode=2),
    )
    monkeypatch.setattr(sys, "argv", ["check_markdown_baseline.py"])
    assert baseline_tool.main() == 2

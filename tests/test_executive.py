"""Offline tests for the executive-summary report template (roadmap item 114)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from auditless.cli import main
from auditless.executive import (
    executive_summary,
    load_report,
    rank_risks,
    render_executive_summary,
)


def _check(
    test_id: str,
    status: str,
    category: str = "Authentication",
    item: str = "A finding",
    recommendation: str = "Fix it",
) -> dict[str, Any]:
    return {
        "test_id": test_id,
        "category": category,
        "item": item,
        "status": status,
        "details": "",
        "recommendation": recommendation,
    }


def _report(
    index: int = 70,
    checks: list[dict[str, Any]] | None = None,
    categories: dict[str, Any] | None = None,
    hostname: str = "web-01",
) -> dict[str, Any]:
    checks = checks if checks is not None else [_check("AUTH-1", "fail")]
    return {
        "scan_info": {"generated_at": "2026-12-07T00:00:00+00:00"},
        "system": {"hostname": hostname, "os": "Ubuntu 22.04"},
        "summary": {
            "total_checks": 10,
            "passed": 6,
            "warned": 2,
            "failed": 1,
            "unknown": 1,
            "hardening_index": index,
            "hardening_level": "FAIR",
        },
        "hardening_by_category": categories or {},
        "checks": checks,
    }


def test_summary_reports_posture_and_counts() -> None:
    """The one-page data carries the index, level, counts and host metadata."""
    data = executive_summary(_report())
    assert data["hostname"] == "web-01"
    assert data["os"] == "Ubuntu 22.04"
    assert data["hardening_index"] == 70
    assert data["hardening_level"] == "FAIR"
    assert data["counts"] == {
        "total": 10,
        "passed": 6,
        "warned": 2,
        "failed": 1,
        "unknown": 1,
    }
    assert data["delta"] is None
    assert data["trend"] == "unknown"
    assert data["series"] == [70]


def test_rank_risks_uses_severity_times_exposure() -> None:
    """A FAIL in a weak category outranks a FAIL in a healthy one."""
    report = _report(
        categories={
            "Authentication": {"index": 20},
            "Firmware": {"index": 95},
        },
        checks=[
            _check("FW-1", "fail", "Firmware"),
            _check("AUTH-W", "warn", "Authentication"),
            _check("AUTH-F", "fail", "Authentication"),
            _check("PASS-1", "pass", "Authentication"),
        ],
    )
    risks = rank_risks(report)
    assert [risk["test_id"] for risk in risks] == ["AUTH-F", "AUTH-W", "FW-1"]
    assert risks[0]["score"] == pytest.approx(3 * 0.8)
    assert risks[1]["score"] == pytest.approx(1 * 0.8)
    assert risks[2]["score"] == pytest.approx(3 * 0.05)


def test_rank_risks_limit_and_ties_are_stable() -> None:
    """The limit applies after a deterministic tie-break."""
    report = _report(
        categories={"Authentication": {"index": 50}},
        checks=[
            _check("B-2", "warn"),
            _check("A-1", "fail"),
            _check("A-2", "fail"),
            _check("C-3", "warn"),
        ],
    )
    risks = rank_risks(report, limit=2)
    assert [risk["test_id"] for risk in risks] == ["A-1", "A-2"]
    assert rank_risks(report, limit=0) == []
    with pytest.raises(ValueError, match="non-negative"):
        rank_risks(report, limit=-1)


def test_rank_risks_skips_malformed_entries() -> None:
    """Non-object entries in a damaged checks array are ignored."""
    report = _report(checks=[_check("A-1", "fail"), "not-a-check"])  # type: ignore[list-item]
    assert [risk["test_id"] for risk in rank_risks(report)] == ["A-1"]
    report["hardening_by_category"] = []  # type: ignore[assignment]
    assert rank_risks(report)[0]["exposure"] == 1.0


def test_missing_category_or_index_defaults_to_full_exposure() -> None:
    """Unknown category exposure is treated as worst-case, not hidden."""
    report = _report(
        categories={"Authentication": {"index": "not-a-number"}},
        checks=[_check("AUTH-1", "fail")],
    )
    risks = rank_risks(report)
    assert risks[0]["exposure"] == 1.0
    assert risks[0]["score"] == 3.0


def test_delta_and_trend_from_previous_reports() -> None:
    """Chronological history produces delta from the latest and a trend."""
    older = _report(index=50, categories={})
    newer = _report(index=65, categories={})
    current = _report(index=70, categories={})
    data = executive_summary(current, previous=[older, newer])
    assert data["series"] == [50, 65, 70]
    assert data["delta"] == 5
    assert data["trend"] == "improving"

    regressing = executive_summary(current, previous=[_report(index=80)])
    assert regressing["delta"] == -10
    assert regressing["trend"] == "regressing"

    stable = executive_summary(current, previous=[_report(index=70)])
    assert stable["delta"] == 0
    assert stable["trend"] == "stable"


def test_previous_reports_must_match_host() -> None:
    """Mixing hosts raises instead of silently comparing unrelated systems."""
    with pytest.raises(ValueError, match="same hostname"):
        executive_summary(
            _report(hostname="web-01"), previous=[_report(hostname="db-01")]
        )
    with pytest.raises(ValueError, match="JSON objects"):
        executive_summary(_report(), previous=["not-a-report"])  # type: ignore[list-item]


def test_invalid_reports_raise_readable_errors() -> None:
    """Malformed evidence fails loudly before rendering a misleading summary."""
    with pytest.raises(ValueError, match="JSON object"):
        executive_summary("no")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="system.hostname"):
        executive_summary({"summary": {"hardening_index": 1}})
    with pytest.raises(ValueError, match="summary object"):
        executive_summary({"system": {"hostname": "h"}})
    with pytest.raises(ValueError, match="numeric"):
        executive_summary(
            {"system": {"hostname": "h"}, "summary": {"hardening_index": True}}
        )
    with pytest.raises(ValueError, match="checks array"):
        rank_risks({"checks": "nope"})


def test_counts_ignore_bad_values_and_negative_numbers() -> None:
    """Damaged counts degrade to zero instead of crashing the summary."""
    report = _report()
    report["summary"].update({"passed": "six", "warned": -2})
    data = executive_summary(report)
    assert data["counts"]["passed"] == 0
    assert data["counts"]["warned"] == 0


def test_render_markdown_one_page() -> None:
    """Markdown output names the risk, its rank and the next action."""
    report = _report(
        categories={"Authentication": {"index": 20}},
        checks=[_check("AUTH-1", "fail", recommendation="Disable root login")],
    )
    text = render_executive_summary(report)
    assert text.startswith("# Executive summary: web-01")
    assert "**70/100** (FAIR)" in text
    assert "| 1 | FAIL | AUTH-1 |" in text
    assert "Disable root login" in text
    assert "no previous report" in text


def test_render_markdown_without_risks_or_recommendations() -> None:
    """Clean reports and missing recommendations are handled honestly."""
    clean = render_executive_summary(_report(checks=[_check("A", "pass")]))
    assert "No failed or warned checks need action." in clean
    assert "## Next actions" not in clean
    risky = render_executive_summary(
        _report(checks=[_check("A", "fail", recommendation="")])
    )
    assert "## Next actions" not in risky


def test_render_json_is_deterministic_and_structured() -> None:
    """JSON output is stable, parseable and carries every summary field."""
    report = _report(
        index=70,
        categories={"Authentication": {"index": 20}},
        checks=[
            _check("AUTH-1", "fail", recommendation="Disable root login"),
            _check("AUTH-W", "warn"),
            _check("PASS-1", "pass"),
        ],
    )
    older = _report(index=55, categories={"Authentication": {"index": 20}})
    first = render_executive_summary(report, previous=[older], fmt="json")
    second = render_executive_summary(report, previous=[older], fmt="json")
    assert first == second
    assert first.endswith("\n")
    assert first == (
        json.dumps(
            executive_summary(report, previous=[older]),
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    data = json.loads(first)
    assert data["hostname"] == "web-01"
    assert data["hardening_index"] == 70
    assert data["counts"] == {
        "total": 10,
        "passed": 6,
        "warned": 2,
        "failed": 1,
        "unknown": 1,
    }
    assert data["delta"] == 15
    assert data["trend"] == "improving"
    assert data["series"] == [55, 70]
    assert [risk["test_id"] for risk in data["top_risks"]] == ["AUTH-1", "AUTH-W"]
    assert data["top_risks"][0]["recommendation"] == "Disable root login"


def test_render_text_and_unknown_format() -> None:
    """Plain text renders the same facts; bad formats are rejected."""
    text = render_executive_summary(_report(), fmt="text")
    assert text.startswith("=" * 72)
    assert "EXECUTIVE SUMMARY: web-01" in text
    assert "Hardening index: 70/100" in text
    assert "Next: Fix it" in text
    clean = render_executive_summary(_report(checks=[_check("A", "pass")]), fmt="text")
    assert "No failed or warned checks need action." in clean
    with pytest.raises(ValueError, match="unknown summary format"):
        render_executive_summary(_report(), fmt="pdf")


@pytest.mark.parametrize("fmt", ["md", "text"])
def test_render_omits_absent_optional_metadata(fmt: str) -> None:
    """Older reports without scan metadata still render without blank labels."""
    report = _report()
    report.pop("scan_info")
    report["system"].pop("os")
    text = render_executive_summary(report, fmt=fmt)
    assert "Generated:" not in text
    assert "OS:" not in text
    assert "web-01" in text
    assert "70/100" in text.replace("**", "")


def test_render_text_risk_without_recommendation() -> None:
    """A warned finding without advice renders rank and finding but no Next."""
    text = render_executive_summary(
        _report(checks=[_check("A", "warn", recommendation="")]), fmt="text"
    )
    assert "[WARN] A" in text
    assert "A finding" in text
    assert "Next:" not in text


def test_load_report_from_file_and_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reports load from disk and from stdin for pipeline use."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert load_report(str(path))["system"]["hostname"] == "web-01"
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_report(hostname="pipe"))))
    assert load_report("-")["system"]["hostname"] == "pipe"


def test_load_report_errors(tmp_path: Path) -> None:
    """Missing, invalid and non-object files produce actionable errors."""
    with pytest.raises(ValueError, match="cannot read report"):
        load_report(str(tmp_path / "missing.json"))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_report(str(bad))
    array = tmp_path / "array.json"
    array.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a JSON object"):
        load_report(str(array))


def test_cli_summary_to_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`auditless summary` renders the default Markdown template."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert main(["summary", str(path)]) == 0
    out = capsys.readouterr().out
    assert "# Executive summary: web-01" in out
    assert "| 1 | FAIL | AUTH-1 |" in out


def test_cli_summary_with_previous_and_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Repeated --previous feeds the trend and --output writes the page."""
    current = tmp_path / "current.json"
    current.write_text(json.dumps(_report(index=70)), encoding="utf-8")
    older = tmp_path / "older.json"
    older.write_text(json.dumps(_report(index=55)), encoding="utf-8")
    dest = tmp_path / "summary.md"
    assert (
        main(
            [
                "summary",
                str(current),
                "--previous",
                str(older),
                "--format",
                "text",
                "--output",
                str(dest),
            ]
        )
        == 0
    )
    assert "Executive summary written to" in capsys.readouterr().out
    text = dest.read_text(encoding="utf-8")
    assert "Delta:           +15 vs previous" in text
    assert "55 -> 70 (improving)" in text


def test_cli_summary_reads_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`-` lets a JSON scan pipe straight into the summary."""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_report(hostname="pipe"))))
    assert main(["summary", "-", "--format", "text"]) == 0
    assert "EXECUTIVE SUMMARY: pipe" in capsys.readouterr().out


def test_cli_summary_json_to_stdout_and_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--format json` emits deterministic JSON to stdout or --output."""
    current = tmp_path / "current.json"
    current.write_text(json.dumps(_report(index=70)), encoding="utf-8")
    older = tmp_path / "older.json"
    older.write_text(json.dumps(_report(index=55)), encoding="utf-8")

    assert (
        main(
            [
                "summary",
                str(current),
                "--previous",
                str(older),
                "--format",
                "json",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["hardening_index"] == 70
    assert data["delta"] == 15
    assert data["trend"] == "improving"
    assert data["top_risks"][0]["test_id"] == "AUTH-1"

    dest = tmp_path / "summary.json"
    assert (
        main(
            [
                "summary",
                str(current),
                "--previous",
                str(older),
                "--format",
                "json",
                "--output",
                str(dest),
            ]
        )
        == 0
    )
    assert "Executive summary written to" in capsys.readouterr().out
    assert dest.read_text(encoding="utf-8") == out


def test_cli_summary_rejects_bad_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Bad JSON, mismatched hosts and unreadable paths exit 2."""
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["summary", str(bad)]) == 2
    assert "invalid JSON" in capsys.readouterr().err

    current = tmp_path / "current.json"
    current.write_text(json.dumps(_report(hostname="web-01")), encoding="utf-8")
    other = tmp_path / "other.json"
    other.write_text(json.dumps(_report(hostname="db-01")), encoding="utf-8")
    assert main(["summary", str(current), "--previous", str(other)]) == 2
    assert "same hostname" in capsys.readouterr().err

    assert main(["summary", str(tmp_path / "missing.json")]) == 2
    assert "cannot read report" in capsys.readouterr().err


def test_cli_summary_help_and_unknown_format(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Help is available and formats are constrained to md/text/json."""
    assert main(["summary"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless summary" in out
    assert "--previous" in out
    assert "json" in out
    assert main(["summary", "x.json", "--format", "pdf"]) == 2
    assert "invalid choice" in capsys.readouterr().err

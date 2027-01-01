"""Offline edge-case tests for the executive summary renderer (issue #350).

Covers ``auditless/executive.py`` against degenerate inputs: empty scan
results, all-pass and all-fail fleets, severity rollups, score/exposure
boundaries and output stability. Purely in-memory: no network, SSH or
filesystem access beyond what the helpers already do.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from auditless.executive import (
    executive_summary,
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
) -> dict[str, Any]:
    checks = checks if checks is not None else [_check("AUTH-1", "fail")]
    return {
        "scan_info": {"generated_at": "2026-12-31T00:00:00+00:00"},
        "system": {"hostname": "edge-01", "os": "Debian 12"},
        "summary": {
            "total_checks": len(checks),
            "passed": sum(1 for c in checks if c["status"] == "pass"),
            "warned": sum(1 for c in checks if c["status"] == "warn"),
            "failed": sum(1 for c in checks if c["status"] == "fail"),
            "unknown": sum(1 for c in checks if c["status"] == "unknown"),
            "hardening_index": index,
            "hardening_level": "FAIR",
        },
        "hardening_by_category": categories or {},
        "checks": checks,
    }


def test_empty_scan_results_summarize_and_render_cleanly() -> None:
    """A report with zero checks yields zero risks and honest counts."""
    report = _report(checks=[])
    data = executive_summary(report)
    assert data["top_risks"] == []
    assert data["counts"] == {
        "total": 0,
        "passed": 0,
        "warned": 0,
        "failed": 0,
        "unknown": 0,
    }
    assert data["series"] == [70]
    assert data["delta"] is None
    assert data["trend"] == "unknown"

    markdown = render_executive_summary(report)
    assert "No failed or warned checks need action." in markdown
    assert "## Next actions" not in markdown
    text = render_executive_summary(report, fmt="text")
    assert "No failed or warned checks need action." in text
    payload = json.loads(render_executive_summary(report, fmt="json"))
    assert payload["top_risks"] == []
    assert payload["counts"]["total"] == 0


def test_empty_scan_with_stale_counts_does_not_invent_risks() -> None:
    """Damaged counts still read from summary; an empty checks list ranks nothing."""
    report = _report(checks=[])
    report["summary"].update({"total_checks": 99, "failed": 40})
    data = executive_summary(report)
    assert data["counts"]["total"] == 99
    assert data["counts"]["failed"] == 40
    assert data["top_risks"] == []
    assert rank_risks(report) == []


def test_all_pass_fleet_reports_clean_posture() -> None:
    """Every check passing leaves no actionable risk regardless of exposure."""
    checks = [
        _check("AUTH-1", "pass"),
        _check("AUTH-2", "pass"),
        _check("NET-1", "pass", category="Network"),
        _check("FW-1", "pass", category="Firmware"),
    ]
    report = _report(
        index=100,
        checks=checks,
        categories={
            "Authentication": {"index": 5},
            "Network": {"index": 50},
            "Firmware": {"index": 95},
        },
    )
    assert rank_risks(report, limit=10) == []
    data = executive_summary(report)
    assert data["top_risks"] == []
    assert data["counts"]["passed"] == 4
    markdown = render_executive_summary(report)
    assert "No failed or warned checks need action." in markdown
    assert "## Next actions" not in markdown


def test_all_fail_fleet_ranks_every_finding() -> None:
    """An all-fail fleet surfaces all findings, ordered by score then test ID."""
    checks = [_check(f"FAIL-{i}", "fail") for i in range(6)]
    report = _report(
        index=0,
        checks=checks,
        categories={"Authentication": {"index": 40}},
    )
    risks = rank_risks(report, limit=10)
    assert len(risks) == 6
    assert all(risk["status"] == "fail" for risk in risks)
    assert all(risk["score"] == pytest.approx(1.8) for risk in risks)
    assert [risk["test_id"] for risk in risks] == [f"FAIL-{i}" for i in range(6)]
    text = render_executive_summary(report, limit=10, fmt="text")
    for rank in range(1, 7):
        assert f"  {rank}. [FAIL] FAIL-{rank - 1}" in text
    payload = json.loads(render_executive_summary(report, limit=10, fmt="json"))
    assert len(payload["top_risks"]) == 6


def test_severity_rollup_orders_fails_above_warns() -> None:
    """FAIL (3x) outranks WARN (1x) at equal exposure; pass/unknown never rank."""
    report = _report(
        categories={"Authentication": {"index": 50}},
        checks=[
            _check("P-1", "pass"),
            _check("U-1", "unknown"),
            _check("W-1", "warn"),
            _check("F-1", "fail"),
            _check("W-2", "warn"),
        ],
    )
    risks = rank_risks(report, limit=10)
    assert [risk["test_id"] for risk in risks] == ["F-1", "W-1", "W-2"]
    assert risks[0]["severity"] == 3.0
    assert risks[1]["severity"] == 1.0
    assert risks[0]["score"] == pytest.approx(1.5)
    assert risks[1]["score"] == pytest.approx(0.5)
    data = executive_summary(report)
    assert data["counts"] == {
        "total": 5,
        "passed": 1,
        "warned": 2,
        "failed": 1,
        "unknown": 1,
    }


@pytest.mark.parametrize(
    ("category_index", "expected_exposure", "expected_score"),
    [
        (100, 0.0, 0.0),
        (0, 1.0, 3.0),
        (150, 0.0, 0.0),
        (-25, 1.0, 3.0),
        (50, 0.5, 1.5),
    ],
)
def test_score_boundaries_clamp_exposure(
    category_index: float,
    expected_exposure: float,
    expected_score: float,
) -> None:
    """Exposure clamps to [0, 1] so out-of-range indexes cannot skew scores."""
    report = _report(
        categories={"Authentication": {"index": category_index}},
        checks=[_check("AUTH-1", "fail")],
    )
    risk = rank_risks(report)[0]
    assert risk["exposure"] == pytest.approx(expected_exposure)
    assert risk["score"] == pytest.approx(expected_score)


def test_warn_at_perfect_category_scores_zero() -> None:
    """A WARN in a fully hardened category still carries a (zero) score."""
    report = _report(
        categories={"Authentication": {"index": 100}},
        checks=[_check("AUTH-1", "warn")],
    )
    risk = rank_risks(report)[0]
    assert risk["exposure"] == 0.0
    assert risk["score"] == 0.0
    assert risk["severity"] == 1.0


def test_score_rounds_to_four_decimals() -> None:
    """Exposure and score are rounded to four decimals for stable output."""
    report = _report(
        categories={"Authentication": {"index": 87.654321}},
        checks=[_check("AUTH-1", "fail")],
    )
    risk = rank_risks(report)[0]
    assert risk["exposure"] == 0.1235
    assert risk["score"] == 0.3704


def test_tied_scores_are_order_stable_against_input_permutations() -> None:
    """Equal scores fall back to status order then test ID, not input order."""
    checks = [
        _check("F-2", "fail"),
        _check("W-1", "warn"),
        _check("F-1", "fail"),
        _check("W-2", "warn"),
    ]
    first = _report(categories={"Authentication": {"index": 50}}, checks=checks)
    second = _report(
        categories={"Authentication": {"index": 50}}, checks=list(reversed(checks))
    )
    assert rank_risks(first) == rank_risks(second)
    assert [risk["test_id"] for risk in rank_risks(first)] == [
        "F-1",
        "F-2",
        "W-1",
        "W-2",
    ]


@pytest.mark.parametrize("fmt", ["md", "text", "json"])
def test_rendered_output_is_stable_across_calls(fmt: str) -> None:
    """Repeated renders of the same report are byte-identical for every format."""
    report = _report(
        categories={"Authentication": {"index": 20}},
        checks=[
            _check("AUTH-1", "fail", recommendation="Disable root login"),
            _check("AUTH-2", "warn"),
            _check("PASS-1", "pass"),
        ],
    )
    previous = [_report(index=55, categories={"Authentication": {"index": 20}})]
    first = render_executive_summary(report, previous=previous, fmt=fmt)
    second = render_executive_summary(report, previous=previous, fmt=fmt)
    assert first == second
    if fmt == "json":
        assert first.endswith("\n")
        assert json.loads(first)["hostname"] == "edge-01"


def test_limit_larger_than_fleet_returns_all_findings() -> None:
    """A limit beyond the fleet size simply returns every ranked finding."""
    report = _report(
        categories={"Authentication": {"index": 50}},
        checks=[_check("F-1", "fail"), _check("W-1", "warn")],
    )
    assert len(rank_risks(report, limit=100)) == 2
    assert len(executive_summary(report, limit=100)["top_risks"]) == 2

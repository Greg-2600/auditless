"""One-page executive summaries for stored JSON reports.

The renderer is deliberately input-only: it reads the same JSON document
written by ``auditless --format json`` and never contacts a target, store
or API. That keeps summaries reproducible from archived evidence.

A risk's rank is its severity weight (FAIL 3, WARN 1) multiplied by the
exposure of its category. Exposure is derived from the category hardening
index: a category scoring 20/100 is more exposed (0.80) than one scoring
90/100 (0.10), so a FAIL in a broadly weak area outranks the same FAIL in
an otherwise healthy one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterable

STATUS_WEIGHT = {"fail": 3.0, "warn": 1.0}
STATUS_ORDER = {"fail": 0, "warn": 1}

TREND_IMPROVING = "improving"
TREND_REGRESSING = "regressing"
TREND_STABLE = "stable"
TREND_UNKNOWN = "unknown"


def _number(value: Any, field: str) -> float:
    """Return a finite-ish number or raise a readable ValueError."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"report field {field!r} must be numeric")
    return float(value)


def _index(report: dict[str, Any]) -> int:
    """Extract a report's hardening index."""
    summary = report.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("report is missing a summary object")
    return int(
        round(_number(summary.get("hardening_index"), "summary.hardening_index"))
    )


def _hostname(report: dict[str, Any]) -> str:
    """Extract and validate a report's hostname."""
    system = report.get("system")
    if not isinstance(system, dict) or not system.get("hostname"):
        raise ValueError("report is missing system.hostname")
    return str(system["hostname"])


def _count(summary: dict[str, Any], name: str) -> int:
    """Read a non-negative check count, defaulting to zero."""
    value = summary.get(name, 0)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return max(0, int(value))


def _exposure(report: dict[str, Any], category: str) -> float:
    """Category exposure from its hardening index (0.0 = healthy, 1.0 = worst)."""
    categories = report.get("hardening_by_category")
    if not isinstance(categories, dict):
        return 1.0
    bucket = categories.get(category)
    if not isinstance(bucket, dict):
        return 1.0
    index = bucket.get("index")
    if isinstance(index, bool) or not isinstance(index, (int, float)):
        return 1.0
    return max(0.0, min(1.0, (100.0 - float(index)) / 100.0))


def rank_risks(report: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    """Rank FAIL/WARN findings by severity weight times category exposure.

    Only findings that need action are returned. Ties prefer FAIL over WARN,
    then the weaker category, then a stable test-ID/item order so archived
    summaries do not reshuffle between runs.
    """
    if limit < 0:
        raise ValueError("limit must be non-negative")
    checks = report.get("checks")
    if not isinstance(checks, list):
        raise ValueError("report is missing a checks array")

    ranked: list[dict[str, Any]] = []
    for check in checks:
        if not isinstance(check, dict):
            continue
        status = str(check.get("status", "")).lower()
        if status not in STATUS_WEIGHT:
            continue
        category = str(check.get("category", "Uncategorized"))
        exposure = _exposure(report, category)
        severity = STATUS_WEIGHT[status]
        ranked.append(
            {
                "test_id": str(check.get("test_id", "")),
                "category": category,
                "item": str(check.get("item", "")),
                "status": status,
                "details": str(check.get("details", "")),
                "recommendation": str(check.get("recommendation", "")),
                "severity": severity,
                "exposure": round(exposure, 4),
                "score": round(severity * exposure, 4),
            }
        )

    ranked.sort(
        key=lambda risk: (
            -risk["score"],
            STATUS_ORDER[risk["status"]],
            risk["test_id"],
            risk["item"],
        )
    )
    return ranked[:limit]


def executive_summary(
    report: dict[str, Any],
    previous: Iterable[dict[str, Any]] | None = None,
    limit: int = 5,
) -> dict[str, Any]:
    """Build the structured one-page summary for a stored report.

    ``previous`` accepts any number of older reports in chronological order.
    Every report must describe the same host; mixing hosts raises ValueError
    rather than silently comparing unrelated machines.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    hostname = _hostname(report)
    current_index = _index(report)
    summary: dict[str, Any] = report["summary"]

    history = list(previous or [])
    previous_indexes: list[int] = []
    for older in history:
        if not isinstance(older, dict):
            raise ValueError("previous reports must be JSON objects")
        if _hostname(older) != hostname:
            raise ValueError("previous reports must describe the same hostname")
        previous_indexes.append(_index(older))

    series = previous_indexes + [current_index]
    delta = current_index - previous_indexes[-1] if previous_indexes else None
    if delta is None:
        trend = TREND_UNKNOWN
    elif delta > 0:
        trend = TREND_IMPROVING
    elif delta < 0:
        trend = TREND_REGRESSING
    else:
        trend = TREND_STABLE

    return {
        "hostname": hostname,
        "os": str((report.get("system") or {}).get("os", "")),
        "generated_at": str((report.get("scan_info") or {}).get("generated_at", "")),
        "hardening_index": current_index,
        "hardening_level": str(summary.get("hardening_level", "")),
        "counts": {
            "total": _count(summary, "total_checks"),
            "passed": _count(summary, "passed"),
            "warned": _count(summary, "warned"),
            "failed": _count(summary, "failed"),
            "unknown": _count(summary, "unknown"),
        },
        "delta": delta,
        "trend": trend,
        "series": series,
        "top_risks": rank_risks(report, limit=limit),
    }


def _trend_line(data: dict[str, Any]) -> str:
    """Human-readable trend line (series plus direction)."""
    series = data["series"]
    if len(series) < 2:
        return "no previous report (pass --previous for delta/trend)"
    points = " -> ".join(str(index) for index in series)
    return f"{points} ({data['trend']})"


def render_executive_summary(
    report: dict[str, Any],
    previous: Iterable[dict[str, Any]] | None = None,
    limit: int = 5,
    fmt: str = "md",
) -> str:
    """Render a one-page summary as Markdown, plain text or stable JSON."""
    data = executive_summary(report, previous=previous, limit=limit)
    if fmt == "md":
        return _render_markdown(data)
    if fmt == "text":
        return _render_text(data)
    if fmt == "json":
        return json.dumps(data, indent=2, sort_keys=True) + "\n"
    raise ValueError(f"unknown summary format {fmt!r} (use md, text or json)")


def _render_markdown(data: dict[str, Any]) -> str:
    """Render the Markdown template."""
    counts = data["counts"]
    delta = data["delta"]
    delta_text = "n/a" if delta is None else f"{delta:+d}"
    lines = [
        f"# Executive summary: {data['hostname']}",
        "",
    ]
    if data["generated_at"]:
        lines.append(f"Generated: {data['generated_at']}")
    if data["os"]:
        lines.append(f"OS: {data['os']}")
    lines.extend(
        [
            "",
            "## Posture",
            f"- Hardening index: **{data['hardening_index']}/100**"
            f" ({data['hardening_level']})",
            f"- Delta: **{delta_text}** vs previous",
            f"- Trend: {_trend_line(data)}",
            f"- Checks: {counts['total']} total / {counts['passed']} pass /"
            f" {counts['warned']} warn / {counts['failed']} fail /"
            f" {counts['unknown']} unknown",
            "",
            "## Top risks (severity x exposure)",
        ]
    )
    if not data["top_risks"]:
        lines.append("No failed or warned checks need action.")
    else:
        lines.extend(
            [
                "| # | Status | Test | Category | Finding | Score |",
                "|---|--------|------|----------|---------|-------|",
            ]
        )
        for rank, risk in enumerate(data["top_risks"], start=1):
            lines.append(
                f"| {rank} | {risk['status'].upper()} | {risk['test_id']} |"
                f" {risk['category']} | {risk['item']} | {risk['score']:.2f} |"
            )
    recommendations = [risk for risk in data["top_risks"] if risk["recommendation"]]
    if recommendations:
        lines.extend(["", "## Next actions"])
        for rank, risk in enumerate(recommendations, start=1):
            lines.append(
                f"{rank}. **{risk['test_id']}** ({risk['category']}):"
                f" {risk['recommendation']}"
            )
    lines.append("")
    return "\n".join(lines)


def _render_text(data: dict[str, Any]) -> str:
    """Render the plain-text template."""
    counts = data["counts"]
    delta = data["delta"]
    delta_text = "n/a" if delta is None else f"{delta:+d}"
    lines = [
        "=" * 72,
        f"EXECUTIVE SUMMARY: {data['hostname']}",
        "=" * 72,
    ]
    if data["generated_at"]:
        lines.append(f"Generated: {data['generated_at']}")
    if data["os"]:
        lines.append(f"OS:        {data['os']}")
    lines.extend(
        [
            "",
            "POSTURE",
            f"  Hardening index: {data['hardening_index']}/100"
            f" ({data['hardening_level']})",
            f"  Delta:           {delta_text} vs previous",
            f"  Trend:           {_trend_line(data)}",
            f"  Checks:          {counts['total']} total / {counts['passed']} pass"
            f" / {counts['warned']} warn / {counts['failed']} fail"
            f" / {counts['unknown']} unknown",
            "",
            "TOP RISKS (severity x exposure)",
        ]
    )
    if not data["top_risks"]:
        lines.append("  No failed or warned checks need action.")
    else:
        for rank, risk in enumerate(data["top_risks"], start=1):
            lines.append(
                f"  {rank}. [{risk['status'].upper()}] {risk['test_id']}"
                f" ({risk['category']}): {risk['item']} [score"
                f" {risk['score']:.2f}]"
            )
            if risk["recommendation"]:
                lines.append(f"     Next: {risk['recommendation']}")
    lines.append("")
    return "\n".join(lines)


def load_report(path: str) -> dict[str, Any]:
    """Load a JSON report from a path, or stdin for ``-``."""
    try:
        text = (
            Path(path).read_text(encoding="utf-8") if path != "-" else sys.stdin.read()
        )
    except OSError as exc:
        raise ValueError(f"cannot read report {path!r}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {path!r}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"report {path!r} must be a JSON object")
    return data

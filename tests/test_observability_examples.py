"""Offline tests for roadmap item 108: Grafana and SIEM examples."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "examples" / "grafana" / "auditless-dashboard.json"
DOC = ROOT / "docs" / "OBSERVABILITY.md"
README = ROOT / "README.md"

# Every metric the guarded /metrics endpoint currently emits.
KNOWN_METRICS = {
    "auditless_reports_total",
    "auditless_reports_by_status",
    "auditless_hardening_index",
    "auditless_scan_duration_seconds",
    "auditless_scan_queue_depth",
}


def _dashboard() -> dict[str, Any]:
    data = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_dashboard_is_importable_grafana_json() -> None:
    data = _dashboard()
    assert data["title"] == "Auditless Security Overview"
    assert data["uid"] == "auditless-overview"
    assert data["schemaVersion"] >= 36
    assert data["refresh"] == "1m"
    assert len(data["panels"]) >= 5
    variables = {item["name"]: item for item in data["templating"]["list"]}
    assert variables["DS_PROMETHEUS"]["type"] == "datasource"
    assert variables["DS_PROMETHEUS"]["query"] == "prometheus"


def test_every_panel_reads_a_live_metric() -> None:
    data = _dashboard()
    seen: set[str] = set()
    for panel in data["panels"]:
        targets = panel.get("targets") or []
        assert targets, f"panel {panel.get('title')} has no target"
        for target in targets:
            expr = target["expr"]
            metrics = set(re.findall(r"\bauditless_[a-z_]+", expr))
            assert metrics, expr
            assert metrics <= KNOWN_METRICS, expr
            assert target["datasource"]["uid"] == "${DS_PROMETHEUS}"
            seen |= metrics
    assert seen == KNOWN_METRICS


def test_dashboard_panels_cover_counts_scores_durations_and_queue() -> None:
    titles = {panel["title"] for panel in _dashboard()["panels"]}
    assert {
        "Stored reports",
        "Reports by status",
        "Hardening index",
        "Scan duration",
        "Scan queue depth",
    } <= titles


def test_docs_document_guarded_scrape_and_every_metric() -> None:
    text = DOC.read_text(encoding="utf-8")
    for metric in KNOWN_METRICS:
        assert metric in text
    assert "AUDITLESS_TOKEN" in text
    assert "Authorization" in text or "authorization" in text
    assert "examples/grafana/auditless-dashboard.json" in text
    assert "docs/WEBHOOK_VERIFICATION.md" in text


def test_docs_map_audit_and_report_fields_to_ecs() -> None:
    text = DOC.read_text(encoding="utf-8")
    for field in (
        "@timestamp",
        "event.action",
        "user.name",
        "host.name",
        "rule.id",
        "event.outcome",
        "auditless.hardening.index",
        "auditless.audit.hash",
    ):
        assert field in text


def test_docs_map_cim_fields_for_splunk() -> None:
    text = DOC.read_text(encoding="utf-8")
    for field in ("_time", "rule_id", "sourcetype", "dest"):
        assert field in text
    assert "Splunk" in text
    assert "Elastic" in text


def test_readme_points_at_observability_guide() -> None:
    readme = README.read_text(encoding="utf-8")
    assert "docs/OBSERVABILITY.md" in readme
    assert "examples/grafana/auditless-dashboard.json" in readme

"""Offline tests for ``auditless report verify`` (ROADMAP item 160)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from auditless import cli
from auditless.checks import CheckResult, SystemInfo
from auditless.report import build_report_json
from auditless.report_verify import (
    CHECK_STATUSES,
    REPORT_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    verify_report,
)
from auditless.scanner import PortStatus


def _report() -> dict[str, Any]:
    """Build a valid report from the real renderer (single source of truth)."""
    system = SystemInfo("web-01", "Ubuntu 24.04", "6.8.0", "2 days", "admin")
    checks = [
        CheckResult(
            category="Authentication",
            item="SSH root login",
            status="pass",
            details="PermitRootLogin=no",
            recommendation="No action required",
            test_id="SSH-7408",
        )
    ]
    ports = [PortStatus(port=22, open=True, reason="Connected", service="ssh")]
    return build_report_json(system, checks, ports)


def test_schema_constants_are_locked() -> None:
    """The supported schema set must contain the current version."""
    assert REPORT_SCHEMA_VERSION == "1.0"
    assert REPORT_SCHEMA_VERSION in SUPPORTED_SCHEMA_VERSIONS
    assert CHECK_STATUSES == {"pass", "warn", "fail", "unknown"}


def test_generated_report_is_versioned_and_valid() -> None:
    """JSON output carries the schema version and passes verification."""
    report = _report()
    assert report["scan_info"]["schema_version"] == REPORT_SCHEMA_VERSION
    assert verify_report(report) == []


def test_missing_top_level_sections_are_reported() -> None:
    """Each required section is named once in the error list."""
    errors = verify_report({})
    assert errors == [
        "scan_info is required",
        "system is required",
        "summary is required",
        "hardening_by_category is required",
        "checks is required",
        "ports is required",
    ]


def test_non_object_sections_are_rejected() -> None:
    """Sections with the wrong JSON type fail with a clear message."""
    report: dict[str, Any] = {
        "scan_info": [],
        "system": [],
        "summary": [],
        "hardening_by_category": [],
        "checks": {},
        "ports": [],
    }
    errors = verify_report(report)
    for section in ("scan_info", "system", "summary", "ports"):
        assert f"{section} must be an object" in errors
    assert "hardening_by_category must be an object" in errors
    assert "checks must be a list" in errors


def test_scan_info_version_and_metadata_errors() -> None:
    """Schema version, timestamp, scanner and version are validated."""
    report = _report()
    report["scan_info"] = {
        "schema_version": "99.0",
        "generated_at": 1,
        "scanner": "",
        "version": None,
    }
    errors = verify_report(report)
    assert any("unsupported schema version '99.0'" in item for item in errors)
    assert "scan_info.generated_at must be a string" in errors
    assert "scan_info.scanner must not be empty" in errors
    assert "scan_info.version must be a string" in errors

    report["scan_info"] = {}
    assert "scan_info.schema_version is required" in verify_report(report)

    report["scan_info"] = {"schema_version": ""}
    assert "scan_info.schema_version is required" in verify_report(report)


def test_system_identity_errors() -> None:
    """Hostname must be non-empty and identity fields must be strings."""
    report = _report()
    report["system"] = {
        "hostname": "",
        "os": None,
        "kernel": 1,
        "uptime": [],
        "logged_in_users": {},
    }
    errors = verify_report(report)
    assert "system.hostname must not be empty" in errors
    for key in ("os", "kernel", "uptime", "logged_in_users"):
        assert f"system.{key} must be a string" in errors


def test_summary_numeric_errors() -> None:
    """Counts are non-negative integers and the index is bounded."""
    report = _report()
    report["summary"] = {
        "total_checks": -1,
        "passed": True,
        "warned": "1",
        "failed": 1.5,
        "unknown": None,
        "hardening_index": 101,
        "hardening_level": "",
    }
    errors = verify_report(report)
    assert "summary.total_checks must not be negative" in errors
    for key in ("passed", "warned", "failed", "unknown"):
        assert f"summary.{key} must be an integer" in errors
    assert "summary.hardening_index must be at most 100" in errors
    assert "summary.hardening_level must not be empty" in errors


def test_category_breakdown_errors() -> None:
    """Per-category stats keep the same required shape as the summary."""
    report = _report()
    report["hardening_by_category"] = {
        "Auth": [],
        "Broken": {
            "index": "high",
            "level": "",
            "passed": -1,
            "warned": True,
            "failed": "1",
            "unknown": None,
            "total": 1.5,
        },
    }
    errors = verify_report(report)
    assert "hardening_by_category.Auth must be an object" in errors
    path = "hardening_by_category.Broken"
    assert f"{path}.index must be an integer" in errors
    assert f"{path}.level must not be empty" in errors
    assert f"{path}.passed must not be negative" in errors
    for key in ("warned", "failed", "unknown", "total"):
        assert f"{path}.{key} must be an integer" in errors


def test_check_entry_errors() -> None:
    """Every check carries its identifiers, text fields and valid status."""
    report = _report()
    report["checks"] = [
        [],
        {
            "test_id": None,
            "category": "",
            "item": 3,
            "status": "broken",
            "details": None,
            "recommendation": [],
        },
        {
            "test_id": "",
            "category": "Auth",
            "item": "ok",
            "status": 1,
            "details": "",
            "recommendation": "",
        },
    ]
    errors = verify_report(report)
    assert "checks[0] must be an object" in errors
    path = "checks[1]"
    for key in ("test_id", "category", "item", "details", "recommendation"):
        assert any(item.startswith(f"{path}.{key} must") for item in errors)
    assert f"{path}.category must not be empty" in errors
    assert any(f"{path}.status must be one of:" in item for item in errors)
    assert "checks[2].status must be a string" in errors


def test_port_entry_errors() -> None:
    """Port totals are counts and open ports need a port and open state."""
    report = _report()
    report["ports"] = {
        "scanned": -1,
        "open": "1",
        "open_ports": [
            "ssh",
            {"port": 0, "state": "closed"},
            {"port": 70000, "state": "open"},
            {"port": True, "state": "open"},
        ],
    }
    errors = verify_report(report)
    assert "ports.scanned must not be negative" in errors
    assert "ports.open must be an integer" in errors
    assert "ports.open_ports[0] must be an object" in errors
    assert "ports.open_ports[1].port must be an integer between 1 and 65535" in errors
    assert "ports.open_ports[1].state must be 'open'" in errors
    assert "ports.open_ports[2].port must be an integer between 1 and 65535" in errors
    assert "ports.open_ports[3].port must be an integer between 1 and 65535" in errors

    report["ports"] = {"scanned": 0, "open": 0, "open_ports": "none"}
    assert "ports.open_ports must be a list" in verify_report(report)


def _write(tmp_path: Path, payload: object) -> Path:
    """Write a JSON payload to a temporary report path."""
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_cli_verify_accepts_valid_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A generated report exits 0 and reports the schema and check count."""
    path = _write(tmp_path, _report())
    assert cli.main(["report", "verify", str(path)]) == 0
    out = capsys.readouterr().out
    assert f"report OK: {path} (schema 1.0, 1 checks)" in out


def test_cli_verify_reads_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``-`` reads the report from stdin like the summary command."""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(_report())))
    assert cli.main(["report", "verify", "-"]) == 0
    assert "report OK: -" in capsys.readouterr().out


def test_cli_verify_rejects_invalid_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Schema problems exit 1 and print every problem to stderr."""
    payload = _report()
    payload["summary"]["hardening_index"] = 900
    path = _write(tmp_path, payload)
    assert cli.main(["report", "verify", str(path)]) == 1
    err = capsys.readouterr().err
    assert f"error: {path}: 1 problem(s)" in err
    assert "summary.hardening_index must be at most 100" in err


def test_cli_verify_rejects_unreadable_or_malformed_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing files and invalid JSON are usage errors (exit 2)."""
    missing = tmp_path / "missing.json"
    assert cli.main(["report", "verify", str(missing)]) == 2
    assert "cannot read report" in capsys.readouterr().err

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert cli.main(["report", "verify", str(broken)]) == 2
    assert "invalid JSON" in capsys.readouterr().err

    array = tmp_path / "array.json"
    array.write_text("[]", encoding="utf-8")
    assert cli.main(["report", "verify", str(array)]) == 2
    assert "must be a JSON object" in capsys.readouterr().err


def test_cli_report_help_and_misuse(capsys: pytest.CaptureFixture[str]) -> None:
    """Bare ``report``/``-h`` prints usage; unknown verbs exit 2."""
    assert cli.main(["report"]) == 0
    assert "auditless report verify" in capsys.readouterr().out
    assert cli.main(["report", "--help"]) == 0
    assert "auditless report verify" in capsys.readouterr().out
    assert cli.main(["report", "bogus"]) == 2
    assert "usage: auditless report verify" in capsys.readouterr().err


def test_cli_verify_requires_a_path(capsys: pytest.CaptureFixture[str]) -> None:
    """Missing REPORT.json is an argparse usage error (exit 2)."""
    assert cli.main(["report", "verify"]) == 2
    assert "usage: auditless report verify" in capsys.readouterr().err

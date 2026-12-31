"""Edge-case tests for ``auditless.report_verify`` (issue #325).

Complements ``tests/test_report_verify.py`` (baseline schema rules) with
deterministic offline coverage of tampered, truncated, empty and missing
inputs.  ``report_verify.py`` is schema validation only: archived reports
carry no digest or signature fields, so the edge classes map onto the
verifier's actual contract:

* tampered  -- structurally valid JSON whose values were altered;
* truncated -- cut-off JSON text or partially dropped report sections;
* empty     -- empty files, empty JSON objects and empty strings;
* missing   -- absent files, absent sections and absent fields.

Unknown top-level keys (the closest analogue of digest/signature inputs)
are also exercised: they must never affect validity.  All file I/O goes
through ``tmp_path``; nothing touches the network or persistent data
directories.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from auditless import cli
from auditless.checks import CheckResult, SystemInfo
from auditless.report import build_report_json
from auditless.report_verify import verify_report
from auditless.scanner import PortStatus

REQUIRED_SECTIONS = (
    "scan_info",
    "system",
    "summary",
    "hardening_by_category",
    "checks",
    "ports",
)


def _valid_report() -> dict[str, Any]:
    """Build a deterministic valid report from the real renderer."""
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


def _tampered_report() -> dict[str, Any]:
    """A valid report with several schema-visible alterations applied."""
    report = _valid_report()
    report["scan_info"]["schema_version"] = "2.0"
    report["system"]["hostname"] = ""
    report["summary"]["passed"] = -1
    report["summary"]["hardening_index"] = 101
    report["checks"][0]["status"] = "ok"
    return report


def _write(tmp_path: Path, payload: object, name: str = "report.json") -> Path:
    """Write a JSON payload as UTF-8 text and return its path."""
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Tampered inputs
# ---------------------------------------------------------------------------


def test_tampered_values_produce_clear_errors() -> None:
    """Altered version, empty hostname, bad count/index and status surface."""
    errors = verify_report(_tampered_report())
    assert errors == [
        "unsupported schema version '2.0' (supported: 1.0)",
        "system.hostname must not be empty",
        "summary.passed must not be negative",
        "summary.hardening_index must be at most 100",
        "checks[0].status must be one of: fail, pass, unknown, warn",
    ]
    assert all(isinstance(item, str) for item in errors)


def test_tampered_verification_is_deterministic() -> None:
    """Repeated verification of the same tampered report is identical."""
    report = _tampered_report()
    first = verify_report(report)
    second = verify_report(report)
    assert first
    assert first == second


def test_verify_does_not_mutate_the_report() -> None:
    """Verification is read-only: the parsed report is returned unchanged."""
    report = _tampered_report()
    snapshot = json.loads(json.dumps(report))
    verify_report(report)
    assert report == snapshot


def test_cli_tampered_report_exits_one_with_every_problem(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI prints the problem count and every problem line."""
    report = _tampered_report()
    expected = verify_report(report)
    path = _write(tmp_path, report)
    assert cli.main(["report", "verify", str(path)]) == 1
    err = capsys.readouterr().err
    assert f"error: {path}: {len(expected)} problem(s)" in err
    for item in expected:
        assert f"  - {item}" in err


# ---------------------------------------------------------------------------
# Truncated inputs
# ---------------------------------------------------------------------------


def test_truncated_json_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A report file cut off mid-document fails with an invalid-JSON error."""
    text = json.dumps(_valid_report())
    path = tmp_path / "cut.json"
    path.write_text(text[: len(text) // 2], encoding="utf-8")
    assert cli.main(["report", "verify", str(path)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_truncated_multibyte_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Cutting a UTF-8 sequence mid-character also exits 2 with a clear error."""
    report = _valid_report()
    report["checks"][0]["details"] = "café"
    raw = json.dumps(report, ensure_ascii=False).encode("utf-8")
    # Keep only the lead byte of the two-byte "é" sequence.
    cut = raw[: raw.index("é".encode("utf-8")) + 1]
    path = tmp_path / "cut-utf8.json"
    path.write_bytes(cut)
    assert cli.main(["report", "verify", str(path)]) == 2
    assert capsys.readouterr().err.startswith("error:")


def test_partial_report_missing_tail_sections_is_flagged() -> None:
    """Dropping the trailing sections names exactly those sections."""
    report = _valid_report()
    for section in ("hardening_by_category", "checks", "ports"):
        del report[section]
    assert verify_report(report) == [
        "hardening_by_category is required",
        "checks is required",
        "ports is required",
    ]


# ---------------------------------------------------------------------------
# Empty inputs
# ---------------------------------------------------------------------------


def test_empty_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Zero-byte and whitespace-only files are invalid JSON (exit 2)."""
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    assert cli.main(["report", "verify", str(empty)]) == 2
    assert "invalid JSON" in capsys.readouterr().err

    blank = tmp_path / "blank.json"
    blank.write_text("   \n", encoding="utf-8")
    assert cli.main(["report", "verify", str(blank)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_empty_json_object_lists_every_required_section(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``{}`` verifies with six required-section errors via the CLI."""
    assert verify_report({}) == [f"{name} is required" for name in REQUIRED_SECTIONS]
    path = _write(tmp_path, {}, "blank-object.json")
    assert cli.main(["report", "verify", str(path)]) == 1
    err = capsys.readouterr().err
    assert f"error: {path}: 6 problem(s)" in err
    for name in REQUIRED_SECTIONS:
        assert f"  - {name} is required" in err


def test_empty_required_strings_are_flagged() -> None:
    """Empty strings in non-empty fields are rejected with clear messages."""
    report = _valid_report()
    report["scan_info"]["generated_at"] = ""
    report["scan_info"]["scanner"] = ""
    report["scan_info"]["version"] = ""
    report["system"]["hostname"] = ""
    report["summary"]["hardening_level"] = ""
    report["checks"][0]["category"] = ""
    report["checks"][0]["item"] = ""
    assert verify_report(report) == [
        "scan_info.generated_at must not be empty",
        "scan_info.scanner must not be empty",
        "scan_info.version must not be empty",
        "system.hostname must not be empty",
        "summary.hardening_level must not be empty",
        "checks[0].category must not be empty",
        "checks[0].item must not be empty",
    ]


def test_empty_optional_check_strings_are_accepted() -> None:
    """Empty test_id/details/recommendation stay schema-valid."""
    report = _valid_report()
    report["checks"][0]["test_id"] = ""
    report["checks"][0]["details"] = ""
    report["checks"][0]["recommendation"] = ""
    assert verify_report(report) == []


def test_empty_collections_are_valid_boundaries() -> None:
    """Empty category map, empty check list and no open ports are valid."""
    report = _valid_report()
    report["hardening_by_category"] = {}
    report["checks"] = []
    report["ports"]["open_ports"] = []
    assert verify_report(report) == []


# ---------------------------------------------------------------------------
# Missing inputs
# ---------------------------------------------------------------------------


def test_missing_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Absent report paths and absent parent directories exit 2."""
    absent = tmp_path / "absent.json"
    assert cli.main(["report", "verify", str(absent)]) == 2
    assert "cannot read report" in capsys.readouterr().err

    nested = tmp_path / "no-dir" / "report.json"
    assert cli.main(["report", "verify", str(nested)]) == 2
    assert "cannot read report" in capsys.readouterr().err


@pytest.mark.parametrize("section", REQUIRED_SECTIONS)
def test_missing_top_level_section_is_named_once(section: str) -> None:
    """Removing any one required section yields exactly its error."""
    report = _valid_report()
    del report[section]
    assert verify_report(report) == [f"{section} is required"]


def test_missing_scan_info_fields_are_reported() -> None:
    """Absent metadata keys read as wrong-typed values with clear errors."""
    report = _valid_report()
    for key in ("generated_at", "scanner", "version"):
        del report["scan_info"][key]
    assert verify_report(report) == [
        "scan_info.generated_at must be a string",
        "scan_info.scanner must be a string",
        "scan_info.version must be a string",
    ]


def test_missing_system_and_summary_fields_are_reported() -> None:
    """Absent identity and count fields fail with per-field messages."""
    report = _valid_report()
    del report["system"]["hostname"]
    del report["summary"]["total_checks"]
    del report["summary"]["hardening_index"]
    del report["summary"]["hardening_level"]
    assert verify_report(report) == [
        "system.hostname must be a string",
        "summary.total_checks must be an integer",
        "summary.hardening_index must be an integer",
        "summary.hardening_level must be a string",
    ]


def test_missing_check_fields_are_reported() -> None:
    """A check entry without its text fields lists each missing key."""
    report = _valid_report()
    for key in ("test_id", "category", "item", "details", "recommendation"):
        del report["checks"][0][key]
    assert verify_report(report) == [
        "checks[0].test_id must be a string",
        "checks[0].category must be a string",
        "checks[0].item must be a string",
        "checks[0].details must be a string",
        "checks[0].recommendation must be a string",
    ]


def test_extra_digest_and_signature_fields_are_ignored() -> None:
    """Unknown top-level keys (digests/signatures) never affect validity."""
    report = _valid_report()
    report["digest"] = "sha256:0123456789abcdef"
    report["signature"] = "-----BEGIN-----"
    assert verify_report(report) == []

    report["digest"] = {"nested": [1, 2, 3]}
    report["signature"] = 7
    assert verify_report(report) == []


# ---------------------------------------------------------------------------
# Malformed values must produce messages, never exceptions
# ---------------------------------------------------------------------------


def test_wrong_typed_sections_are_message_based() -> None:
    """Wrong types at every level produce messages instead of exceptions."""
    report: dict[str, Any] = {
        "scan_info": None,
        "system": "web-01",
        "summary": 7,
        "hardening_by_category": "none",
        "checks": "not-a-list",
        "ports": [],
    }
    assert verify_report(report) == [
        "scan_info must be an object",
        "system must be an object",
        "summary must be an object",
        "hardening_by_category must be an object",
        "checks must be a list",
        "ports must be an object",
    ]


def test_deeply_malformed_values_stay_message_based() -> None:
    """Nested wrong types are reported field by field without raising."""
    report = _valid_report()
    report["scan_info"]["schema_version"] = 1.0
    report["summary"]["passed"] = True
    report["summary"]["failed"] = 1.5
    report["checks"][0]["status"] = 3
    report["ports"]["open"] = "1"
    report["ports"]["open_ports"] = [
        "ssh",
        {"port": "22", "state": "open"},
        {"port": 0, "state": "closed"},
        {"port": True, "state": "open"},
    ]
    errors = verify_report(report)
    assert "scan_info.schema_version is required" in errors
    assert "summary.passed must be an integer" in errors
    assert "summary.failed must be an integer" in errors
    assert "checks[0].status must be a string" in errors
    assert "ports.open must be an integer" in errors
    assert "ports.open_ports[0] must be an object" in errors
    assert "ports.open_ports[1].port must be an integer between 1 and 65535" in errors
    assert "ports.open_ports[2].port must be an integer between 1 and 65535" in errors
    assert "ports.open_ports[2].state must be 'open'" in errors
    assert "ports.open_ports[3].port must be an integer between 1 and 65535" in errors
    assert all(isinstance(item, str) for item in errors)


def test_unicode_report_content_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Non-ASCII text in string fields is valid and round-trips via UTF-8."""
    report = _valid_report()
    report["system"]["hostname"] = "srv-éè-01"
    report["checks"][0]["details"] = "PermitRootLogin=non ✓"
    assert verify_report(report) == []

    path = tmp_path / "unicode.json"
    path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    assert cli.main(["report", "verify", str(path)]) == 0
    assert "report OK:" in capsys.readouterr().out

"""Offline tests for compliance PDF attestation packs (ROADMAP item 78)."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

import auditless
from auditless import cli
from auditless.checks import CheckResult, SystemInfo
from auditless.compliance import UNMAPPED_REASONS
from auditless.compliance_attestation import (
    ATTESTATION_SCHEMA_VERSION,
    METHOD,
    build_attestation,
    render_attestation_pdf,
)
from auditless.report import build_report_json
from auditless.scanner import PortStatus


def _report(
    *,
    hostname: str = "web-01.example.com",
    os_name: str = "Ubuntu 22.04 LTS",
    checks: list[CheckResult] | None = None,
) -> dict[str, Any]:
    """Build a fixed-timestamp report payload for deterministic assertions."""
    results = checks or [
        CheckResult(
            "Authentication",
            "SSH root login",
            "fail",
            "PermitRootLogin yes for alice from 192.0.2.10",
            "Set PermitRootLogin no",
            test_id="SSH-7408",
        ),
        CheckResult(
            "Boot",
            "Bootloader password",
            "pass",
            "grub password set",
            "No action",
            test_id="BOOT-5122",
        ),
        CheckResult(
            "Storage",
            "Disk capacity",
            "pass",
            "disk usage 12%",
            "No action",
            test_id="STOR-6310",
        ),
    ]
    payload = build_report_json(
        SystemInfo(hostname, os_name, "6.8.0", "2 days", "alice"),
        results,
        [PortStatus(22, True, service="ssh")],
    )
    payload["scan_info"]["generated_at"] = "2026-12-15T00:00:00+00:00"
    return payload


def _canonical_sha(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_attestation_records_scope_method_versions_and_hashes() -> None:
    """The payload is auditor-ready and deterministic for the same inputs."""
    report = _report()
    payload = build_attestation(report, "cis-ubuntu22@v2.0.0")
    assert payload == build_attestation(report, "cis-ubuntu22@v2.0.0")
    assert payload["schema_version"] == ATTESTATION_SCHEMA_VERSION == "1.0"
    assert payload["title"] == "Auditless Compliance Attestation"

    scope = payload["scope"]
    assert scope["hostname"] == "web-01.example.com"
    assert scope["os"] == "Ubuntu 22.04 LTS"
    assert scope["kernel"] == "6.8.0"
    assert scope["report_generated_at"] == "2026-12-15T00:00:00+00:00"
    assert scope["report_schema_version"] == "1.0"
    assert scope["report_scanner"] == "Auditless"
    assert scope["report_scanner_version"] == auditless.__version__
    assert scope["auditless_version"] == auditless.__version__
    framework = scope["framework"]
    assert framework["id"] == "cis-ubuntu22"
    assert framework["ref"] == "cis-ubuntu22@v2.0.0"
    assert framework["version"] == "v2.0.0"
    assert framework["benchmark"] == "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0"
    assert framework["detection"]["mode"] == "explicit"
    assert framework["detection"]["matched"] is True
    assert scope["coverage"] == {
        "mapped_checks": 2,
        "total_checks": 3,
        "percent": 67,
    }

    assert payload["method"] == METHOD
    assert "not a certification" in payload["method"]["limitations"]

    result = payload["result"]
    assert result["overall_score"] == 50
    assert result["controls_scored"] == 2
    assert result["controls_total"] == 2
    assert result["sections"]["5"]["score"] == 0
    assert result["sections"]["1"]["score"] == 100

    controls = {control["control"]: control for control in payload["controls"]}
    assert controls["5.2"]["status"] == "fail"
    assert controls["5.2"]["tests"] == [
        {
            "test_id": "SSH-7408",
            "item": "SSH root login",
            "status": "fail",
        }
    ]
    assert controls["1.4.1"]["status"] == "pass"
    assert payload["extended"] == [
        {
            "test_id": "STOR-6310",
            "item": "Disk capacity",
            "status": "pass",
            "reason": UNMAPPED_REASONS["STOR-6310"],
        }
    ]

    hashes = payload["hashes"]
    assert hashes["report_sha256"] == _canonical_sha(report)
    assert (
        hashes["mapping_sha256"]
        == build_attestation(_report(), "cis-ubuntu22@v2.0.0")["hashes"][
            "mapping_sha256"
        ]
    )
    assert hashes["evidence_sha256"] == _canonical_sha(
        {"controls": payload["controls"], "extended": payload["extended"]}
    )
    assert "redacted_report_sha256" not in hashes
    for value in hashes.values():
        assert len(value) == 64
        assert value == value.lower()


def test_attestation_auto_detects_and_handles_empty_reports() -> None:
    """Auto mode surfaces detection provenance; sparse reports stay valid."""
    auto = build_attestation(_report())
    assert auto["scope"]["framework"]["id"] == "cis-ubuntu22"
    assert auto["scope"]["framework"]["detection"]["mode"] == "auto"
    assert auto["scope"]["framework"]["detection"]["matched"] is True

    unknown_os = build_attestation(_report(os_name="Mystery Linux 1"))
    assert unknown_os["scope"]["framework"]["id"] == "cis-ubuntu22"
    assert unknown_os["scope"]["framework"]["detection"]["fallback"] is True

    empty = build_attestation({})
    assert empty["scope"]["hostname"] == "unknown host"
    assert empty["scope"]["coverage"] == {
        "mapped_checks": 0,
        "total_checks": 0,
        "percent": 0,
    }
    assert empty["result"] == {
        "overall_score": 0,
        "controls_scored": 0,
        "controls_total": 0,
        "sections": {},
    }
    assert empty["controls"] == []
    assert empty["extended"] == []
    assert "report_sha256" in empty["hashes"]


def test_attestation_redaction_preserves_source_hash() -> None:
    """Redaction hides identities while keeping the source-report digest."""
    report = _report(hostname="prod-db-01.example.com")
    original = build_attestation(report, "cis-ubuntu22")
    redacted = build_attestation(
        report, "cis-ubuntu22", redact=["hosts", "ips", "users"]
    )
    assert redacted["scope"]["hostname"] == "[REDACTED-HOST]"
    assert redacted["redaction"] == ["hosts", "ips", "users"]
    hashes = redacted["hashes"]
    assert hashes["report_sha256"] == original["hashes"]["report_sha256"]
    assert hashes["redacted_report_sha256"] != hashes["report_sha256"]
    assert hashes["mapping_sha256"] == original["hashes"]["mapping_sha256"]

    document = render_attestation_pdf(
        report, "cis-ubuntu22", redact=["hosts", "ips", "users"]
    )
    assert b"prod-db-01.example.com" not in document
    assert b"[REDACTED-HOST]" in document
    assert b"Redaction: hosts, ips, users" in document


def test_attestation_rejects_bad_inputs() -> None:
    """Malformed reports, unknown frameworks and bad redaction fail clearly."""
    with pytest.raises(ValueError, match="report must be a JSON object"):
        build_attestation([])  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="checks must be a list"):
        build_attestation({"checks": "nope"})
    with pytest.raises(ValueError, match="checks entries must be JSON objects"):
        build_attestation({"checks": ["nope"]})
    with pytest.raises(ValueError, match="unknown framework"):
        build_attestation(_report(), "not-a-framework")
    with pytest.raises(ValueError, match="unknown redaction kind"):
        build_attestation(_report(), redact=["bogus"])


def test_render_attestation_pdf_is_valid_and_deterministic() -> None:
    """The PDF carries scope, method, hashes and controls with stable bytes."""
    report = _report()
    first = render_attestation_pdf(report, "cis-ubuntu22")
    second = render_attestation_pdf(_report(), "cis-ubuntu22")
    assert first == second
    assert first.startswith(b"%PDF-1.4")
    assert first.rstrip().endswith(b"%%EOF")
    assert b"Auditless Compliance Attestation" in first
    assert b"Page 1 of 1" in first
    assert b"Scope" in first
    assert b"Method" in first
    assert b"Hashes \\(SHA-256\\)" in first
    rendered_text = re.findall(rb"\(([^()]*)\) Tj ET", first)
    assert any(line == b"Hostname: web-01.example.com" for line in rendered_text)
    assert b"Overall compliance score: 50/100" in first
    assert b"SSH-7408\\(fail\\)" in first
    assert b"STOR-6310" in first
    assert b"http://" not in first
    assert b"/URI" not in first


def test_render_attestation_pdf_covers_empty_and_fallback_reports() -> None:
    """Sparse and unknown-distro attestations render their explanatory text."""
    empty = render_attestation_pdf({})
    assert b"No mapped controls in this report." in empty
    assert b"No extended checks." in empty

    fallback = render_attestation_pdf(_report(os_name="Mystery Linux 1"))
    assert b"fallback=true" in fallback
    assert b"no known distro marker" in fallback


def test_render_attestation_pdf_paginates_long_extended_lists() -> None:
    """Large check inventories flow onto additional pages."""
    checks = [
        CheckResult(
            "Custom",
            f"Finding {index}",
            "pass",
            "detail",
            "recommendation",
            test_id=f"X-{index:03d}",
        )
        for index in range(80)
    ]
    document = render_attestation_pdf(_report(checks=checks), "cis-ubuntu22")
    pages = document.count(b"/Type /Page ")
    assert pages > 1
    assert f"/Count {pages}".encode() in document


def test_attestation_cli_writes_pdf_and_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The CLI writes both formats to --output with a confirmation line."""
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    pdf_path = tmp_path / "attestation.pdf"
    assert (
        cli.main(
            [
                "compliance",
                "attestation",
                str(report_path),
                "--framework",
                "cis-ubuntu22",
                "--output",
                str(pdf_path),
            ]
        )
        == 0
    )
    assert "Compliance attestation written to" in capsys.readouterr().out
    assert pdf_path.read_bytes().startswith(b"%PDF-1.4")

    json_path = tmp_path / "attestation.json"
    assert (
        cli.main(
            [
                "compliance",
                "attestation",
                str(report_path),
                "--framework",
                "cis-ubuntu22",
                "--format",
                "json",
                "--output",
                str(json_path),
            ]
        )
        == 0
    )
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["scope"]["framework"]["id"] == "cis-ubuntu22"
    assert payload["result"]["overall_score"] == 50


def test_attestation_cli_stdout_pdf_and_json(
    tmp_path: Path,
    capsysbinary: pytest.CaptureFixture[bytes],
) -> None:
    """PDF goes to binary stdout and JSON stays parseable on stdout."""
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    assert (
        cli.main(
            ["compliance", "attestation", str(report_path), "--framework", "hipaa"]
        )
        == 0
    )
    assert capsysbinary.readouterr().out.startswith(b"%PDF-1.4")

    assert (
        cli.main(
            [
                "compliance",
                "attestation",
                str(report_path),
                "--framework",
                "hipaa",
                "--format",
                "json",
            ]
        )
        == 0
    )
    output = capsysbinary.readouterr().out.decode("utf-8")
    payload = json.loads(output)
    assert payload["scope"]["framework"]["id"] == "hipaa"


def test_attestation_cli_help_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Help documents both subcommands; bad inputs exit 2 with stderr."""
    assert cli.main(["compliance"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless compliance lint" in out
    assert "usage: auditless compliance attestation" in out
    assert cli.main(["compliance", "attestation", "--help"]) == 0
    assert "auditless compliance attestation" in capsys.readouterr().out

    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    assert (
        cli.main(
            [
                "compliance",
                "attestation",
                str(report_path),
                "--framework",
                "bogus",
            ]
        )
        == 2
    )
    assert "error: unknown framework" in capsys.readouterr().err

    assert (
        cli.main(
            [
                "compliance",
                "attestation",
                str(report_path),
                "--redact",
                "bogus",
            ]
        )
        == 2
    )
    assert "error: unknown redaction kind" in capsys.readouterr().err

    malformed = tmp_path / "bad.json"
    malformed.write_text("{not json", encoding="utf-8")
    assert cli.main(["compliance", "attestation", str(malformed)]) == 2
    assert "error: invalid JSON" in capsys.readouterr().err

    assert cli.main(["compliance", "attestation", str(tmp_path / "missing.json")]) == 2
    assert "error: cannot read report" in capsys.readouterr().err

    assert cli.main(["compliance", "attestation"]) == 2
    assert capsys.readouterr().err

"""Offline tests for the dependency-free PDF report renderer."""

from __future__ import annotations

from typing import Any

import pytest

from auditless.checks import CheckResult, DetailedSecurityInfo, SystemInfo
from auditless.pdf_report import PAGE_HEIGHT, PAGE_WIDTH, render_pdf_report
from auditless.report import build_report_json
from auditless.scanner import PortStatus


def _payload(
    *,
    hostname: str = "web-01.example.com",
    checks: list[CheckResult] | None = None,
    detailed: DetailedSecurityInfo | None = None,
) -> dict[str, Any]:
    """Build a real report payload for the PDF renderer."""
    result = checks or [
        CheckResult(
            "Authentication",
            "SSH root login",
            "fail",
            "PermitRootLogin yes",
            "Disable it",
            test_id="SSH-7408",
        )
    ]
    return build_report_json(
        SystemInfo(hostname, "Ubuntu 22.04", "6.8.0", "2 days", "alice"),
        result,
        [PortStatus(22, True, service="ssh", version="9.6", banner="SSH-2.0")],
        detailed,
    )


def test_pdf_is_valid_and_self_contained() -> None:
    """The document has PDF headers, catalog objects and the required trailer."""
    document = render_pdf_report(_payload())

    assert document.startswith(b"%PDF-1.4")
    assert document.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in document
    assert b"/Type /Pages" in document
    assert b"/BaseFont /Helvetica" in document
    assert b"startxref" in document
    assert b"http://" not in document
    assert b"https://" not in document
    assert b"/URI" not in document


def test_pdf_contains_report_content_and_escaped_text() -> None:
    """Summary, checks and ports appear; PDF string metacharacters are escaped."""
    check = CheckResult(
        "Category (unsafe)",
        "Item \\ with parentheses",
        "warn",
        "details (value) \\ path",
        "use (safe) \\ steps",
        test_id="T-1",
    )
    payload = _payload(checks=[check])
    document = render_pdf_report(payload)
    hostname = str(payload["system"]["hostname"]).encode("utf-8")

    assert b"Auditless Security Report" in document
    assert hostname in document
    assert b"Hardening index:" in document
    assert b"Authentication" not in document  # the only check was replaced
    assert b"Category \\(unsafe\\)" in document
    assert b"Item \\\\ with parentheses" in document
    assert b"Port 22: ssh 9.6" in document
    assert b"SSH-2.0" in document


def test_pdf_wraps_long_reports_across_pages() -> None:
    """A large check list adds pages instead of overflowing the first one."""
    checks = [
        CheckResult(
            "Category",
            f"Finding {index} " + "x" * 200,
            "fail",
            "y" * 250,
            "z" * 120,
            test_id=f"T-{index}",
        )
        for index in range(80)
    ]
    document = render_pdf_report(_payload(checks=checks))

    pages = document.count(b"/Type /Page ")
    assert pages > 1
    assert f"/Count {pages}".encode() in document
    assert f"/MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}]".encode() in document


def test_pdf_renders_detailed_findings_and_sparse_payloads() -> None:
    """Structured details are serialised and an empty report stays valid."""
    detailed = DetailedSecurityInfo(
        suid_binaries="/usr/bin/passwd\n/usr/bin/sudo",
        root_logins="",
        successful_ssh_logins="",
        failed_ssh_logins="",
        top_processes="",
        disk_usage_dirs="",
        available_updates="",
        firewall_rules="",
        sshd_config_check="",
        failed_systemd_units="",
        sudoers_info="",
        critical_file_permissions="",
    )
    document = render_pdf_report(_payload(detailed=detailed))
    assert b"Suid Binaries" in document
    assert b"/usr/bin/passwd" in document

    empty = render_pdf_report({})
    assert empty.startswith(b"%PDF-1.4")
    assert b"unknown host" in empty
    assert b"No checks recorded." in empty
    assert b"No open ports recorded." in empty


def test_pdf_rejects_non_object_payloads() -> None:
    """The renderer only accepts parsed report objects."""
    with pytest.raises(ValueError, match="report must be a JSON object"):
        render_pdf_report([])  # type: ignore[arg-type]

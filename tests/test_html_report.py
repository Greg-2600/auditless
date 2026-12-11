"""Offline tests for the standalone HTML report renderer.

No browser, network or filesystem access: the renderer is a pure string
transformation over the documented JSON report payload.
"""

from __future__ import annotations

import re
from typing import Any

from auditless.checks import CheckResult, DetailedSecurityInfo, SystemInfo
from auditless.html_report import render_html_report
from auditless.report import build_report_json
from auditless.scanner import PortStatus


def _payload(
    hostname: str = "web-01.example.com",
    check: CheckResult | None = None,
    detailed: DetailedSecurityInfo | None = None,
) -> dict[str, Any]:
    check = check or CheckResult(
        "Authentication", "SSH root login", "fail", "PermitRootLogin yes", "Disable it"
    )
    return build_report_json(
        SystemInfo(hostname, "Ubuntu 22.04", "6.8.0", "2 days", "alice"),
        [check],
        [PortStatus(22, True, service="ssh", version="9.6", banner="SSH-2.0")],
        detailed,
    )


def test_report_is_a_complete_offline_document() -> None:
    """All styling is inline and the document references no external assets."""
    document = render_html_report(_payload())

    assert document.startswith("<!doctype html>")
    assert '<meta charset="utf-8">' in document
    assert "<style>" in document
    assert "@media print" in document
    assert "http://" not in document
    assert "https://" not in document
    assert "<script" not in document
    assert "<link" not in document
    assert " src=" not in document


def test_summary_categories_checks_and_ports_render() -> None:
    """The core report data reaches the rendered document."""
    document = render_html_report(_payload())

    heading = re.search(r"<h1>(.*?)</h1>", document)
    assert heading is not None
    assert heading.group(1) == "web-01.example.com"
    assert "Ubuntu 22.04" in document
    assert "Hardening index" in document
    assert "Authentication" in document
    assert "SSH root login" in document
    assert "FAIL" in document
    assert "PermitRootLogin yes" in document
    assert "Disable it" in document
    assert "ssh 9.6" not in document  # ports are split into columns
    assert ">22<" in document
    assert ">ssh<" in document
    assert "SSH-2.0" in document


def test_host_controlled_text_is_html_escaped() -> None:
    """Hostnames, check text and recommendations cannot inject markup."""
    check = CheckResult(
        "Category <b>",
        "Item <img src=x>",
        "warn",
        "details & <script>alert(1)</script>",
        "use <unsafe>",
        test_id="T-<1>",
    )
    document = render_html_report(
        _payload(hostname="<script>host</script>", check=check)
    )

    assert "<script>host</script>" not in document
    assert "&lt;script&gt;host&lt;/script&gt;" in document
    assert "<img src=x>" not in document
    assert "&lt;img src=x&gt;" in document
    assert "details &amp; &lt;script&gt;" in document
    assert "&lt;unsafe&gt;" in document
    assert "T-&lt;1&gt;" in document


def test_detailed_findings_are_rendered_as_escaped_pre_blocks() -> None:
    """Optional detailed findings are included without executable markup."""
    detailed = DetailedSecurityInfo(
        suid_binaries="/usr/bin/passwd\n</pre><script>x</script>",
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
    document = render_html_report(_payload(detailed=detailed))

    assert "Suid Binaries" in document
    assert "<pre>" in document
    assert "</pre><script>" not in document
    assert "&lt;/pre&gt;&lt;script&gt;" in document


def test_malformed_entries_are_skipped_and_structured_details_are_json() -> None:
    """Unexpected entry types are ignored; structured details render as JSON."""
    payload = _payload()
    payload["checks"] = ["not-a-check", {"test_id": "T-1", "status": "pass"}]
    payload["ports"] = {"open_ports": ["not-a-port", {"port": 443}]}
    payload["detailed_findings"] = {"custom": {"nested": ["value"]}}
    document = render_html_report(payload)

    assert "T-1" in document
    assert "not-a-check" not in document
    assert ">443<" in document
    assert "not-a-port" not in document
    assert "&quot;nested&quot;" in document


def test_empty_payload_renders_valid_placeholders() -> None:
    """A sparse payload still produces a printable document."""
    document = render_html_report({})

    assert "unknown host" in document
    assert "No checks recorded." in document
    assert "No category data." in document
    assert "No open ports recorded." in document
    assert document.rstrip().endswith("</html>")

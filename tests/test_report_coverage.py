"""Focused coverage for report rendering branches.

The report module is pure string formatting: these tests pin the optional
detailed-finding sections, hardening level bands, and port service labels
without touching the network or the filesystem.
"""

from __future__ import annotations

import json

import pytest

from auditless.checks import CheckResult, DetailedSecurityInfo, SystemInfo
from auditless.report import (
    _port_service_suffix,
    calculate_hardening_index,
    get_hardening_level,
    render_report,
    render_report_json,
    render_report_text,
)
from auditless.scanner import PortStatus


def _system() -> SystemInfo:
    return SystemInfo("h", "TestOS 1.0", "1.0", "1 day", "u")


def _detailed(**overrides: str | None) -> DetailedSecurityInfo:
    values: dict[str, str | None] = {
        "suid_binaries": "suid",
        "root_logins": "root",
        "successful_ssh_logins": "ok",
        "failed_ssh_logins": "failed",
        "top_processes": "proc",
        "disk_usage_dirs": "disk",
        "available_updates": "updates",
        "firewall_rules": "fw",
        "sshd_config_check": "sshd",
        "failed_systemd_units": "units",
        "sudoers_info": "sudoers",
        "critical_file_permissions": "perms",
    }
    values.update(overrides)
    return DetailedSecurityInfo(**values)  # type: ignore[arg-type]


def _numbered(prefix: str, count: int) -> str:
    return "\n".join(f"{prefix} {i}" for i in range(count))


@pytest.mark.parametrize(
    ("index", "level"),
    [
        (100, "EXCELLENT"),
        (90, "EXCELLENT"),
        (89, "GOOD"),
        (75, "GOOD"),
        (74, "FAIR"),
        (60, "FAIR"),
        (59, "POOR"),
        (40, "POOR"),
        (39, "CRITICAL"),
        (0, "CRITICAL"),
    ],
)
def test_hardening_level_bands(index: int, level: str) -> None:
    assert get_hardening_level(index)[0] == level


def test_port_service_suffix_combinations() -> None:
    assert _port_service_suffix(PortStatus(22, True)) == ""
    assert _port_service_suffix(PortStatus(22, True, service="ssh")) == " (ssh)"
    assert (
        _port_service_suffix(PortStatus(22, True, service="ssh", version="9.6"))
        == " (ssh 9.6)"
    )
    assert _port_service_suffix(PortStatus(22, True, version="9.6")) == (
        " (unknown 9.6)"
    )


def test_hardening_index_counts_unrecognized_status() -> None:
    checks = [
        CheckResult("C", "ok", "pass", "d", "r"),
        CheckResult("C", "other", "error", "d", "r"),
    ]
    result = calculate_hardening_index(checks)
    assert result["total_checks"] == 2
    assert result["passed"] == 1
    assert result["categories"]["C"]["total"] == 2
    assert result["categories"]["C"]["pass"] == 1


def test_text_report_renders_optional_detailed_sections() -> None:
    detailed = _detailed(
        rootkit_scan=_numbered("rk", 31),
        unused_packages=_numbered("pkg", 31),
        suid_binaries=_numbered("suid", 16),
    )
    report = render_report_text(_system(), [], [], detailed)

    assert "RKHUNTER ROOTKIT SCAN" in report
    assert "... (showing first 30 of 31 lines)" in report
    assert "PACKAGE HYGIENE" in report
    assert "... and 1 more" in report
    assert "rk 29" in report
    assert "rk 30" not in report
    assert "pkg 29" in report
    assert "pkg 30" not in report


def test_text_report_omits_absent_detailed_sections() -> None:
    detailed = _detailed(suid_binaries=_numbered("suid", 3))
    report = render_report_text(_system(), [], [], detailed)

    assert "RKHUNTER ROOTKIT SCAN" not in report
    assert "PACKAGE HYGIENE" not in report
    assert "... and" not in report


def test_text_report_short_optional_sections_are_not_truncated() -> None:
    detailed = _detailed(rootkit_scan="rk", unused_packages="pkg")
    report = render_report_text(_system(), [], [], detailed)

    assert "RKHUNTER ROOTKIT SCAN" in report
    assert "PACKAGE HYGIENE" in report
    assert "showing first 30" not in report


def test_markdown_report_renders_optional_detailed_sections() -> None:
    detailed = _detailed(
        rootkit_scan="no rootkits",
        unused_packages="no unused packages",
    )
    report = render_report(_system(), [], [], detailed)

    assert "### Rkhunter Rootkit Scan" in report
    assert "no rootkits" in report
    assert "### Package Hygiene & Unused Packages" in report
    assert "no unused packages" in report


def test_json_report_includes_optional_detailed_sections() -> None:
    detailed = _detailed(
        rootkit_scan="no rootkits",
        unused_packages="no unused packages",
    )
    data = json.loads(render_report_json(_system(), [], [], detailed))

    assert data["detailed_findings"]["rootkit_scan"] == "no rootkits"
    assert data["detailed_findings"]["unused_packages"] == "no unused packages"


def test_json_report_omits_empty_optional_detailed_sections() -> None:
    detailed = _detailed(rootkit_scan="", unused_packages="")
    data = json.loads(render_report_json(_system(), [], [], detailed))

    assert "rootkit_scan" not in data["detailed_findings"]
    assert "unused_packages" not in data["detailed_findings"]

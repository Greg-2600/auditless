"""Offline tests for roadmap item 113: report redaction mode."""

from __future__ import annotations

import json

import pytest

from auditless.checks import CheckResult, DetailedSecurityInfo, SystemInfo
from auditless.ci_outputs import render_junit, render_sarif
from auditless.cli import build_parser, main
from auditless.html_report import render_html_report
from auditless.redaction import (
    HOST_PLACEHOLDER,
    IP_PLACEHOLDER,
    USER_PLACEHOLDER,
    parse_redact_kinds,
    redact_report,
)
from auditless.report import (
    build_report_json,
    render_report,
    render_report_json,
    render_report_text,
)
from auditless.scanner import PortStatus


def test_parse_redact_kinds() -> None:
    assert parse_redact_kinds(None) == set()
    assert parse_redact_kinds("") == set()
    assert parse_redact_kinds("hosts") == {"hosts"}
    assert parse_redact_kinds("ips") == {"ips"}
    assert parse_redact_kinds("hosts, ips, users") == {"hosts", "ips", "users"}
    assert parse_redact_kinds("USERS,IPS") == {"users", "ips"}


def test_parse_redact_kinds_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unknown redaction kind"):
        parse_redact_kinds("ips,hostnames")


def test_redact_ips_only_keeps_non_ip_lookalikes() -> None:
    text = (
        "host 192.168.1.100 v4.0.1 2001:db8::1 12:34:56 "
        "aa:bb:cc:dd:ee:ff 2026-11-30T01:23:45+00:00 999.999.999.999"
    )
    out = redact_report(text, ["ips"])
    assert out.count(IP_PLACEHOLDER) == 2
    for unchanged in (
        "v4.0.1",
        "12:34:56",
        "aa:bb:cc:dd:ee:ff",
        "2026-11-30T01:23:45+00:00",
        "999.999.999.999",
    ):
        assert unchanged in out


def test_redact_ips_mapped_ipv4_is_one_placeholder() -> None:
    """IPv6-mapped IPv4 literals leave no partial ``::ffff:`` prefix behind."""
    text = (
        "short ::ffff:192.0.2.128 "
        "expanded 0:0:0:0:0:ffff:198.51.100.7 "
        "link-local fe80::192.0.2.9"
    )
    out = redact_report(text, ["ips"])
    assert out == (
        "short [REDACTED-IP] expanded [REDACTED-IP] link-local [REDACTED-IP]"
    )
    for literal in (
        "::ffff:",
        "192.0.2.128",
        "198.51.100.7",
        "fe80::192.0.2.9",
    ):
        assert literal not in out


def test_redact_ips_keeps_cidr_suffixes_and_mac_addresses() -> None:
    """CIDR prefix lengths and MACs are documentation, not identifiers."""
    text = (
        "v4 192.0.2.0/24 v6 2001:db8::1/64 "
        "mapped ::ffff:198.51.100.0/120 mac de:ad:be:ef:00:01"
    )
    out = redact_report(text, ["ips"])
    assert out.count(IP_PLACEHOLDER) == 3
    for literal in ("192.0.2.0", "2001:db8::1", "198.51.100.0"):
        assert literal not in out
    for unchanged in ("/24", "/64", "/120", "de:ad:be:ef:00:01"):
        assert unchanged in out


def test_redact_users_handles_login_forms_and_all_formats() -> None:
    text = "\n".join(
        [
            "Logged-in users: greg, admin # users=2",
            "Failed password for invalid user mallory from 203.0.113.7 port 22",
            "Accepted publickey for alice from 198.51.100.4 port 22",
            "session opened for user charlie by root",
            '"logged_in_users": "dana, erin",',
            "Action: re-run with a higher --deadline",
        ]
    )
    out = redact_report(text, ["users"])
    assert out.count(USER_PLACEHOLDER) == 5
    for name in ("greg", "admin", "mallory", "alice", "charlie", "dana", "erin"):
        assert name not in out
    assert "203.0.113.7" in out
    assert "for 22" not in out
    assert "--deadline" in out


def test_redact_report_unknown_kind_and_noop() -> None:
    text = "host 10.0.0.1 user bob"
    assert redact_report(text, []) == text
    with pytest.raises(ValueError, match="unknown redaction kind"):
        redact_report(text, ["passwords"])


def test_redaction_edge_cases_empty_and_none_kinds() -> None:
    """Test edge cases: empty text, None or empty redact kind lists, unknown kinds, boundary shapes, already redacted."""
    # 1. Empty text input
    assert redact_report("", ["ips", "users", "hosts"]) == ""

    # 2. None or empty redact kind lists / empty iterables
    assert redact_report("host 192.168.1.1 user bob", []) == "host 192.168.1.1 user bob"
    assert (
        redact_report("host 192.168.1.1 user bob", set()) == "host 192.168.1.1 user bob"
    )

    # 3. Unknown kinds via redact_report or parse_redact_kinds
    with pytest.raises(ValueError, match="unknown redaction kind"):
        redact_report("some text", ["bogus"])
    with pytest.raises(ValueError, match="unknown redaction kind"):
        parse_redact_kinds("ips, unknown_kind, hosts")

    # 4. Boundary IP and hostname shapes
    # Boundary IPs (e.g. 0.0.0.0, 255.255.255.255, ::1, loopback/multicast/edge octets)
    boundary_ip_text = "start 0.0.0.0 end 255.255.255.255 loop ::1 local fe80::1 end"
    redacted_ips = redact_report(boundary_ip_text, ["ips"])
    assert redacted_ips.count(IP_PLACEHOLDER) == 4
    for ip_lit in ("0.0.0.0", "255.255.255.255", "::1", "fe80::1"):
        assert ip_lit not in redacted_ips

    # Boundary hostname shapes (e.g. single-label, numeric-prefixed valid hosts, dot-terminated, uppercase/mixed)
    boundary_host_text = (
        "LINUX HOST HEALTH REPORT: My-Prod_Host.Domain.Co.Uk\n"
        "Hostname: 123host.local\n"
        "Embedded My-Prod_Host.Domain.Co.Uk and 123host.local reference."
    )
    redacted_hosts = redact_report(boundary_host_text, ["hosts"])
    assert HOST_PLACEHOLDER in redacted_hosts
    assert "My-Prod_Host.Domain.Co.Uk" not in redacted_hosts
    assert "123host.local" not in redacted_hosts

    # 5. Text that is already redacted (idempotency / no duplication or corruption)
    already_redacted = (
        f"Server {HOST_PLACEHOLDER} at {IP_PLACEHOLDER} for user {USER_PLACEHOLDER}"
    )
    out_redacted = redact_report(already_redacted, ["hosts", "ips", "users"])
    assert out_redacted == already_redacted


def test_redact_hosts_detects_report_fields_and_embedded_mentions() -> None:
    system = SystemInfo("prod-web-01.example.com", "TestOS 1.0", "1.0", "1 day", "greg")
    checks = [
        CheckResult(
            "C",
            "Item",
            "warn",
            "Config drift on prod-web-01.example.com from 10.0.0.2",
            "Review sshd",
            test_id="T-1",
        )
    ]
    rendered_text = render_report_text(system, checks, [], _detailed())
    out = redact_report(rendered_text, ["hosts"])
    assert "prod-web-01.example.com" not in out.lower()
    assert HOST_PLACEHOLDER in out
    # Hostname-only redaction leaves IPs and usernames untouched.
    assert "10.0.0.2" in out
    assert "greg" in out

    document = json.loads(
        redact_report(render_report_json(system, checks, [], _detailed()), ["hosts"])
    )
    assert document["system"]["hostname"] == HOST_PLACEHOLDER
    assert "prod-web-01.example.com" not in document["checks"][0]["details"]
    assert HOST_PLACEHOLDER in document["checks"][0]["details"]


def test_redact_hosts_covers_markdown_html_sarif_and_junit() -> None:
    system = SystemInfo("prod-web-01.example.com", "TestOS 1.0", "1.0", "1 day", "greg")
    checks = [
        CheckResult(
            "C",
            "Item",
            "fail",
            "Drift on prod-web-01.example.com",
            "Review sshd",
            test_id="T-1",
        )
    ]
    payload = build_report_json(system, checks, [], _detailed())
    rendered = [
        render_report(system, checks, [], _detailed()),
        render_html_report(payload),
        render_sarif(payload),
        render_junit(payload),
    ]
    for output in rendered:
        redacted = redact_report(
            output, ["hosts"], hostnames=["PROD-WEB-01.EXAMPLE.COM"]
        )
        assert "prod-web-01.example.com" not in redacted.lower()
        assert HOST_PLACEHOLDER in redacted


def test_redact_hosts_respects_token_boundaries_and_explicit_names() -> None:
    text = (
        "connect to db-01.internal:22 or DB-01.INTERNAL "
        "not mydb-01.internal or db-01.internalx"
    )
    out = redact_report(text, ["hosts"], hostnames=["db-01.internal", "DB-01.INTERNAL"])
    assert out.count(HOST_PLACEHOLDER) == 2
    assert "mydb-01.internal" in out
    assert "db-01.internalx" in out


def test_redact_hosts_skips_placeholder_values_when_extracting() -> None:
    text = "Hostname: unknown host\nprose about unknown host"
    assert redact_report(text, ["hosts"]) == (
        f"Hostname: {HOST_PLACEHOLDER}\nprose about unknown host"
    )


def _system() -> SystemInfo:
    return SystemInfo("192.168.1.100", "TestOS 1.0", "1.0", "1 day", "greg, admin")


def _detailed() -> DetailedSecurityInfo:
    return DetailedSecurityInfo(
        suid_binaries="suid",
        root_logins="root",
        successful_ssh_logins=(
            "Accepted publickey for alice from 198.51.100.4 port 22"
        ),
        failed_ssh_logins=(
            "Failed password for invalid user mallory from 203.0.113.7 port 22"
        ),
        top_processes="proc",
        disk_usage_dirs="disk",
        available_updates="updates",
        firewall_rules="fw",
        sshd_config_check="sshd",
        failed_systemd_units="units",
        sudoers_info="sudoers",
        critical_file_permissions="perms",
    )


def _checks() -> list[CheckResult]:
    return [
        CheckResult(
            "C",
            "Item",
            "warn",
            "Failed for user bob from 10.0.0.2",
            "Review sshd",
            test_id="T-1",
        )
    ]


def test_redaction_on_rendered_text_and_json() -> None:
    text = redact_report(
        render_report_text(_system(), _checks(), [], _detailed()), ["ips", "users"]
    )
    for sensitive in (
        "192.168.1.100",
        "10.0.0.2",
        "203.0.113.7",
        "198.51.100.4",
        "greg",
        "admin",
        "bob",
        "mallory",
        "alice",
    ):
        assert sensitive not in text
    assert IP_PLACEHOLDER in text and USER_PLACEHOLDER in text

    document = json.loads(
        redact_report(
            render_report_json(_system(), _checks(), [], _detailed()),
            ["ips", "users"],
        )
    )
    assert document["system"]["logged_in_users"] == USER_PLACEHOLDER
    assert document["system"]["hostname"] == IP_PLACEHOLDER
    assert "bob" not in document["checks"][0]["details"]


def test_parser_exposes_redact_flag() -> None:
    args = build_parser().parse_args(["h", "u", "pw", "--redact", "ips, users"])
    assert args.redact == {"ips", "users"}
    assert build_parser().parse_args(["h", "u", "pw"]).redact == set()
    with pytest.raises(SystemExit):
        build_parser().parse_args(["h", "u", "pw", "--redact", "nope"])


def _stub_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Replace the whole SSH scan pipeline with offline single-check stubs."""
    from auditless import cli

    class FakeSession:
        def __init__(self, **kwargs: object) -> None:
            pass

        def __enter__(self) -> FakeSession:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    monkeypatch.setattr(cli, "SSHSession", FakeSession)
    monkeypatch.setattr(cli, "gather_system_info", lambda ssh: _system())
    for name in ("run_all_checks", "run_all_checks_parallel"):
        monkeypatch.setattr(cli, name, lambda *a, **k: _checks())
    for name in (
        "run_all_database_checks",
        "run_all_audit_checks",
        "run_all_filesystem_checks",
        "run_all_package_management_checks",
        "run_all_container_checks",
        "run_all_webserver_checks",
        "run_all_tls_checks",
        "run_all_dns_checks",
    ):
        monkeypatch.setattr(cli, name, lambda *a, **k: [])
    detailed = _detailed()
    for name in (
        "gather_suid_binaries",
        "gather_root_logins",
        "gather_top_processes",
        "gather_disk_usage_dirs",
        "gather_available_updates",
        "gather_firewall_rules",
        "gather_sshd_config_check",
        "gather_failed_systemd_units",
        "gather_sudoers_info",
        "gather_critical_file_permissions",
        "gather_rkhunter_scan",
        "gather_unused_packages",
    ):
        monkeypatch.setattr(cli, name, lambda *a, **k: "x")
    monkeypatch.setattr(
        cli,
        "gather_successful_ssh_logins",
        lambda *a, **k: detailed.successful_ssh_logins,
    )
    monkeypatch.setattr(
        cli,
        "gather_failed_ssh_logins",
        lambda *a, **k: detailed.failed_ssh_logins,
    )
    monkeypatch.setattr(cli, "scan_ports", lambda host, ports: [PortStatus(22, True)])


def test_main_applies_redact_flag(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    _stub_scan(monkeypatch)
    assert main(["h", "u", "pw", "--redact", "ips,users"]) == 0
    out = capsys.readouterr().out
    assert IP_PLACEHOLDER in out and USER_PLACEHOLDER in out
    assert "192.168.1.100" not in out and "greg" not in out


def test_main_applies_hosts_redact_flag(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _stub_scan(monkeypatch)
    assert main(["h", "u", "pw", "--redact", "hosts"]) == 0
    out = capsys.readouterr().out
    assert HOST_PLACEHOLDER in out
    assert "192.168.1.100" not in out
    assert "10.0.0.2" in out and "greg" in out


def test_main_default_output_is_unchanged(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _stub_scan(monkeypatch)
    assert main(["h", "u", "pw"]) == 0
    out = capsys.readouterr().out
    assert "192.168.1.100" in out and "greg" in out
    assert IP_PLACEHOLDER not in out

"""Offline tests for ``auditless --watch`` terminal dashboard (roadmap 118)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from auditless import cli
from auditless.checks import CheckResult, SystemInfo
from auditless.scanner import PortStatus


def _report(
    index: int,
    *,
    hostname: str = "web-01",
    fail: bool = False,
    warn: bool = False,
) -> dict[str, Any]:
    checks = [
        {
            "test_id": "SSH-7408",
            "category": "Authentication",
            "item": "SSH root login",
            "status": "fail" if fail else "pass",
            "details": "PermitRootLogin yes" if fail else "root login disabled",
            "recommendation": "Set PermitRootLogin no",
        },
        {
            "test_id": "KERN-5820",
            "category": "Boot/Kernel",
            "item": "Kernel parameters",
            "status": "warn" if warn else "pass",
            "details": "one sysctl gap" if warn else "all hardened",
            "recommendation": "Apply sysctl baseline",
        },
    ]
    passed = sum(1 for check in checks if check["status"] == "pass")
    failed = sum(1 for check in checks if check["status"] == "fail")
    warned = sum(1 for check in checks if check["status"] == "warn")
    return {
        "scan_info": {
            "schema_version": "1.0",
            "generated_at": "2026-12-15T12:00:00+00:00",
            "scanner": "Auditless",
            "version": "4.0.1",
        },
        "system": {
            "hostname": hostname,
            "os": "Ubuntu 22.04 LTS",
            "kernel": "6.8.0",
            "uptime": "1 day",
            "logged_in_users": "u",
        },
        "summary": {
            "total_checks": len(checks),
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "unknown": 0,
            "hardening_index": index,
            "hardening_level": "FAIR",
        },
        "hardening_by_category": {
            "Authentication": {
                "index": 0 if fail else 100,
                "level": "POOR" if fail else "EXCELLENT",
                "passed": 0 if fail else 1,
                "warned": 0,
                "failed": 1 if fail else 0,
                "unknown": 0,
                "total": 1,
            },
            "Boot/Kernel": {
                "index": 50 if warn else 100,
                "level": "FAIR" if warn else "EXCELLENT",
                "passed": 0 if warn else 1,
                "warned": 1 if warn else 0,
                "failed": 0,
                "unknown": 0,
                "total": 1,
            },
        },
        "checks": checks,
        "ports": {"scanned": 1, "open": 0, "open_ports": []},
    }


def test_watch_parser_accepts_positive_interval() -> None:
    args = cli.build_parser().parse_args(["h", "u", "pw", "--watch", "30"])
    assert args.watch == 30.0
    assert cli.build_parser().parse_args(["h", "u", "pw"]).watch is None


@pytest.mark.parametrize("raw", ["0", "-1", "nan", "inf", "soon"])
def test_watch_parser_rejects_bad_interval(raw: str) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.build_parser().parse_args(["h", "u", "pw", "--watch", raw])
    assert exc_info.value.code == 2


def test_strip_watch_args_removes_overrides_and_keeps_scan_flags() -> None:
    stripped = cli._strip_watch_args(
        [
            "host",
            "user",
            "pw",
            "--watch",
            "10",
            "--format=html",
            "--output",
            "out.txt",
            "--port",
            "2222",
            "--redact=ips",
        ]
    )
    assert stripped == ["host", "user", "pw", "--port", "2222", "--redact=ips"]
    assert cli._strip_watch_args(["--watch=5", "--format", "pdf"]) == []


def test_render_watch_dashboard_includes_posture_delta_and_cycle() -> None:
    current = _report(72, fail=True)
    previous = _report(80)
    frame = cli._render_watch_dashboard(current, previous, cycle=2, interval=15)
    assert "AUDITLESS WATCH — cycle 2 — every 15s" in frame
    assert "EXECUTIVE SUMMARY: web-01" in frame
    assert "Hardening index: 72/100" in frame
    assert "Delta:           -8 vs previous" in frame
    assert "SSH-7408" in frame
    assert "[next refresh in 15s]" in frame
    assert not frame.startswith("\033[")


def test_render_watch_dashboard_clear_and_hostname_fallback() -> None:
    frame = cli._render_watch_dashboard(
        _report(85), _report(80, hostname="other-host"), cycle=1, interval=5, clear=True
    )
    assert frame.startswith("\033[2J\033[H")
    assert "Delta:           n/a" in frame
    assert "no previous report" in frame


def test_watch_loop_renders_cycles_and_stops_on_ctrl_c(
    capsys: pytest.CaptureFixture[str],
) -> None:
    reports = iter([_report(80), _report(72, fail=True)])
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise KeyboardInterrupt

    result = cli._watch_loop(lambda: next(reports), 12.5, sleep=fake_sleep)
    out = capsys.readouterr().out
    assert result == 0
    assert sleeps == [12.5, 12.5]
    assert "cycle 1" in out
    assert "cycle 2" in out
    assert "Delta:           n/a" in out
    assert "Delta:           -8 vs previous" in out
    assert "watch stopped" in out


def test_watch_loop_reports_failed_cycle_and_retries(
    capsys: pytest.CaptureFixture[str],
) -> None:
    attempts = {"n": 0}

    def scan_once() -> dict[str, Any]:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("ssh down")
        return _report(90)

    def fake_sleep(seconds: float) -> None:
        if attempts["n"] >= 2:
            raise KeyboardInterrupt

    result = cli._watch_loop(scan_once, 30, clear=True, sleep=fake_sleep)
    out = capsys.readouterr().out
    assert result == 0
    assert attempts["n"] == 2
    assert "cycle 1 failed: ssh down" in out
    assert "\033[2J\033[H" in out
    assert "cycle 2" in out


class _FakeSession:
    """Context-manager SSH double counting opened sessions."""

    kwargs: dict[str, Any] = {}
    opens = 0

    def __init__(self, **kwargs: Any) -> None:
        _FakeSession.kwargs = kwargs
        _FakeSession.opens += 1

    def __enter__(self) -> "_FakeSession":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


def _stub_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    info = SystemInfo("h", "TestOS 1.0", "1.0", "1 day", "u")
    check = CheckResult("C", "Item", "pass", "d", "r", test_id="T-1")
    _FakeSession.opens = 0
    monkeypatch.setattr(cli, "SSHSession", _FakeSession)
    monkeypatch.setattr(cli, "gather_system_info", lambda ssh: info)
    monkeypatch.setattr(cli, "run_all_checks", lambda ssh, pw: [check])
    monkeypatch.setattr(cli, "run_all_checks_parallel", lambda ssh, pw, **kw: [check])
    for name in (
        "run_all_database_checks",
        "run_all_audit_checks",
        "run_all_filesystem_checks",
        "run_all_package_management_checks",
        "run_all_container_checks",
        "run_all_webserver_checks",
        "run_all_tls_checks",
        "run_all_dns_checks",
        "gather_suid_binaries",
        "gather_root_logins",
        "gather_successful_ssh_logins",
        "gather_failed_ssh_logins",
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
        monkeypatch.setattr(cli, name, lambda *a, **k: [])
    monkeypatch.setattr(
        cli,
        "scan_ports",
        lambda host, ports: [
            PortStatus(port=port, open=True, reason="stub") for port in ports
        ],
    )


def test_watch_mode_scans_repeatedly_and_writes_latest_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _stub_scan(monkeypatch)
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    latest = tmp_path / "latest.json"
    code = cli.main(
        [
            "h",
            "u",
            "pw",
            "--format",
            "text",
            "--watch",
            "20",
            "--output",
            str(latest),
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert _FakeSession.opens == 2
    assert sleeps == [20.0, 20.0]
    assert out.count("AUDITLESS WATCH") == 2
    assert "cycle 1" in out and "cycle 2" in out
    payload = json.loads(latest.read_text(encoding="utf-8"))
    assert payload["system"]["hostname"] == "h"
    assert payload["summary"]["hardening_index"] == 100


def test_watch_mode_prompts_for_password_only_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_scan(monkeypatch)
    prompts: list[str] = []

    def fake_getpass(prompt: str) -> str:
        prompts.append(prompt)
        return "prompted"

    def fake_sleep(seconds: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.getpass, "getpass", fake_getpass)
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    code = cli.main(["h", "u", "-", "--ask-password", "--watch", "5"])
    capsys.readouterr()
    assert code == 0
    assert len(prompts) == 1
    assert _FakeSession.opens == 1
    assert _FakeSession.kwargs["password"] == "prompted"


def _stop_after_one_sleep(seconds: float) -> None:
    raise KeyboardInterrupt


def test_watch_mode_surfaces_child_scan_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing_child(argv: list[str], **kwargs: Any) -> int:
        print("SSH failed: offline", file=sys.stderr)
        raise SystemExit(2)

    monkeypatch.setattr(cli, "main", failing_child)
    monkeypatch.setattr(cli.time, "sleep", _stop_after_one_sleep)
    args = argparse.Namespace(watch=2.0, output=None)
    code = cli._watch_mode(["h", "u", "pw", "--watch", "2"], args, "pw")
    out = capsys.readouterr().out
    assert code == 0
    assert "cycle 1 failed: SSH failed: offline" in out


def test_watch_mode_rejects_missing_or_non_object_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "main", lambda argv, **kwargs: 0)
    monkeypatch.setattr(cli.time, "sleep", _stop_after_one_sleep)
    args = argparse.Namespace(watch=2.0, output=None)
    assert cli._watch_mode(["h", "u", "pw", "--watch", "2"], args, "pw") == 0
    assert "scan failed (exit 0)" in capsys.readouterr().out

    def write_list(argv: list[str], **kwargs: Any) -> int:
        out_path = Path(argv[argv.index("--output") + 1])
        out_path.write_text("[]", encoding="utf-8")
        return 0

    monkeypatch.setattr(cli, "main", write_list)
    assert cli._watch_mode(["h", "u", "pw", "--watch", "2"], args, "pw") == 0
    assert "not a JSON object" in capsys.readouterr().out


def test_watch_and_serve_are_mutually_exclusive() -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--serve", "--watch", "5"])
    assert exc_info.value.code == 2

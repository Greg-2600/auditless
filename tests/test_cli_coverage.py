"""Offline coverage tests for CLI edge paths (no network or SSH)."""

import argparse
import builtins
import importlib
import runpy
from pathlib import Path
from typing import Any

import pytest

from auditless import cli
from auditless.checks import CheckResult, SystemInfo
from auditless.scanner import PortStatus


class _FakeSession:
    """Context-manager SSH double recording constructor arguments."""

    kwargs: dict[str, Any] = {}

    def __init__(self, **kwargs: Any) -> None:
        _FakeSession.kwargs = kwargs

    def __enter__(self) -> "_FakeSession":
        return self

    def __exit__(self, *args: object) -> bool:
        return False


def _stub_scan(monkeypatch: pytest.MonkeyPatch) -> type[_FakeSession]:
    """Stub every scan dependency so main() runs entirely in-process."""
    info = SystemInfo("h", "TestOS 1.0", "1.0", "1 day", "u")
    check = CheckResult("C", "Item", "pass", "d", "r", test_id="T-1")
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
    ):
        monkeypatch.setattr(cli, name, lambda *a, **k: [])
    for name in (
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
        monkeypatch.setattr(cli, name, lambda *a, **k: "x")
    monkeypatch.setattr(
        cli,
        "scan_ports",
        lambda host, ports: [
            PortStatus(port=port, open=True, reason="stub") for port in ports
        ],
    )
    return _FakeSession


def test_parse_ports_skips_empty_segments() -> None:
    """Blank comma segments are ignored rather than parsed as ports."""
    assert cli.parse_ports("80,, 443,") == [80, 443]


def test_main_takes_password_from_prompt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Both ``-`` and --ask-password read the password from getpass."""
    session = _stub_scan(monkeypatch)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "prompted")
    output = str(tmp_path / "report.md")
    assert cli.main(["h", "u", "-", "--output", output]) == 0
    assert session.kwargs["password"] == "prompted"
    assert cli.main(["h", "u", "pw", "--ask-password", "--output", output]) == 0
    assert session.kwargs["password"] == "prompted"


def test_main_warns_on_unloadable_profile(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A missing or invalid profile warns but the scan still completes."""
    _stub_scan(monkeypatch)

    def missing(path: str) -> None:
        raise FileNotFoundError(path)

    monkeypatch.setattr(cli, "load_profile", missing)
    output = str(tmp_path / "report.md")
    assert (
        cli.main(["h", "u", "pw", "--profile", "missing.yaml", "--output", output]) == 0
    )
    assert "Warning: Failed to load profile missing.yaml" in capsys.readouterr().out


def test_main_warns_on_malformed_profile_yaml(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Malformed YAML warns and the scan continues without a traceback."""
    _stub_scan(monkeypatch)
    profile = tmp_path / "broken.yaml"
    profile.write_text("name: [unclosed\n", encoding="utf-8")
    output = tmp_path / "report.md"
    assert (
        cli.main(["h", "u", "pw", "--profile", str(profile), "--output", str(output)])
        == 0
    )
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert f"Warning: Failed to load profile {profile}" in captured.out
    assert "Traceback" not in combined
    assert output.is_file()


def test_main_warns_on_invalid_profile_fields(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """A string skip_tests warns and does not abort the scan."""
    _stub_scan(monkeypatch)
    profile = tmp_path / "bad.yaml"
    profile.write_text("skip_tests: STOR-6310\n", encoding="utf-8")
    output = tmp_path / "report.md"
    assert (
        cli.main(["h", "u", "pw", "--profile", str(profile), "--output", str(output)])
        == 0
    )
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "Warning: Failed to load profile" in captured.out
    assert "skip_tests" in captured.out
    assert "Traceback" not in combined
    assert output.is_file()


def test_is_yaml_error_matches_pyyaml() -> None:
    """The CLI classifier accepts PyYAML errors and rejects other types."""
    import yaml

    assert cli._is_yaml_error(ValueError("nope")) is False
    with pytest.raises(yaml.YAMLError) as exc_info:
        yaml.safe_load("name: [unclosed\n")
    assert cli._is_yaml_error(exc_info.value) is True


def test_main_reraises_unexpected_profile_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Only YAML, missing-file and ValueError failures are swallowed."""
    _stub_scan(monkeypatch)

    def boom(path: str) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "load_profile", boom)
    with pytest.raises(RuntimeError, match="boom"):
        cli.main(
            ["h", "u", "pw", "--profile", "x.yaml", "--output", str(tmp_path / "r.md")]
        )


def test_main_builds_bastion_gateway(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Jump-host flags are forwarded as a single gateway mapping."""
    session = _stub_scan(monkeypatch)
    output = str(tmp_path / "report.md")
    assert (
        cli.main(
            [
                "h",
                "u",
                "",
                "--key-file",
                "/k",
                "--jump-host",
                "bastion",
                "--jump-port",
                "2222",
                "--jump-user",
                "ju",
                "--jump-password",
                "jp",
                "--jump-key-file",
                "/jk",
                "--output",
                output,
            ]
        )
        == 0
    )
    assert session.kwargs["gateway"] == {
        "hostname": "bastion",
        "port": 2222,
        "username": "ju",
        "password": "jp",
        "key_path": "/jk",
    }


def test_main_returns_two_when_parser_error_is_nonfatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The explicit error return is used if a parser stub does not exit."""
    _stub_scan(monkeypatch)

    def failed_session(*args: Any, **kwargs: Any) -> None:
        raise OSError("down")

    monkeypatch.setattr(argparse.ArgumentParser, "error", lambda self, msg: None)
    monkeypatch.setattr(cli, "_open_session", failed_session)
    assert cli.main(["h", "u", "pw"]) == 2


def test_fix_cli_rejects_unknown_subcommand(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Direct fix dispatch rejects anything other than list/export/help."""
    assert cli._fix_cli(["bogus"]) == 2
    assert "usage: auditless fix <list|export>" in capsys.readouterr().err


def test_profile_cli_without_config_support(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Profile linting reports a clear error when YAML support is absent."""
    monkeypatch.setattr(cli, "HAS_CONFIG", False)
    assert cli._profile_cli(["lint", "profile.yaml"]) == 2
    assert "profile support requires PyYAML" in capsys.readouterr().err


def test_profile_cli_prints_lint_warnings(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Warnings from profile linting are shown on stdout."""
    from auditless import config

    monkeypatch.setattr(
        config, "lint_profile_file", lambda path: ([], ["unknown test T-9"])
    )
    assert cli._profile_cli(["lint", str(tmp_path / "profile.yaml")]) == 0
    assert "warning: unknown test T-9" in capsys.readouterr().out


def test_missing_config_import_disables_profile_support(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Import failure sets HAS_CONFIG=False and is reverted afterwards."""
    real_import = builtins.__import__

    def blocked_import(
        name: str,
        globals: Any = None,
        locals: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if level == 1 and name == "config" and "load_profile" in fromlist:
            raise ImportError("simulated missing PyYAML")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", blocked_import)
    try:
        importlib.reload(cli)
        assert cli.HAS_CONFIG is False
        assert cli._profile_cli(["lint", "profile.yaml"]) == 2
    finally:
        monkeypatch.setattr(builtins, "__import__", real_import)
        importlib.reload(cli)
    assert cli.HAS_CONFIG is True
    assert "profile support requires PyYAML" in capsys.readouterr().err


def test_main_writes_sarif_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`--format sarif` writes a SARIF document with actionable results."""
    import json

    _stub_scan(monkeypatch)
    check = CheckResult("C", "Item", "fail", "details", "fix it", test_id="T-1")
    monkeypatch.setattr(cli, "run_all_checks_parallel", lambda ssh, pw, **kw: [check])
    output = tmp_path / "report.sarif"
    assert cli.main(["h", "u", "pw", "--format", "sarif", "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "T-1"


def test_main_writes_junit_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`--format junit` writes a testsuite with one failing testcase."""
    import xml.etree.ElementTree as ET

    _stub_scan(monkeypatch)
    check = CheckResult("C", "Item", "fail", "details", "fix it", test_id="T-1")
    monkeypatch.setattr(cli, "run_all_checks_parallel", lambda ssh, pw, **kw: [check])
    output = tmp_path / "report.xml"
    assert cli.main(["h", "u", "pw", "--format", "junit", "--output", str(output)]) == 0
    suite = ET.fromstring(output.read_text(encoding="utf-8")).find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "1"
    assert suite.attrib["failures"] == "1"


def test_main_writes_standalone_html_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`--format html` writes a self-contained, offline HTML report."""
    _stub_scan(monkeypatch)
    output = tmp_path / "report.html"
    assert cli.main(["h", "u", "pw", "--format", "html", "--output", str(output)]) == 0
    document = output.read_text(encoding="utf-8")
    assert document.startswith("<!doctype html>")
    assert "@media print" in document
    assert "https://" not in document
    assert "Hardening index" in document


def test_main_writes_pdf_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`--format pdf` writes a valid PDF and honours hostname redaction."""
    _stub_scan(monkeypatch)
    output = tmp_path / "report.pdf"
    assert cli.main(["h", "u", "pw", "--format", "pdf", "--output", str(output)]) == 0
    document = output.read_bytes()
    assert document.startswith(b"%PDF-1.4")
    assert b"Hardening index:" in document
    assert b"Port 22:" in document

    redacted = tmp_path / "report-redacted.pdf"
    assert (
        cli.main(
            [
                "h",
                "u",
                "pw",
                "--format",
                "pdf",
                "--redact",
                "hosts",
                "--output",
                str(redacted),
            ]
        )
        == 0
    )
    payload = redacted.read_bytes()
    assert b"[REDACTED-HOST]" in payload
    assert b"Auditless Security Report" in payload


def test_module_entrypoint_propagates_cli_exit_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running ``python -m auditless`` exits with cli.main()'s status."""
    monkeypatch.setattr(cli, "main", lambda: 7)
    with pytest.raises(SystemExit) as excinfo:
        runpy.run_module("auditless", run_name="__main__")
    assert excinfo.value.code == 7


def _stub_statuses(monkeypatch: pytest.MonkeyPatch, *statuses: str) -> None:
    """Run the stubbed scan against checks with the given statuses."""
    _stub_scan(monkeypatch)
    checks = [
        CheckResult(
            "C", f"Item {index}", status, "details", "fix", test_id=f"T-{index}"
        )
        for index, status in enumerate(statuses)
    ]
    monkeypatch.setattr(cli, "run_all_checks_parallel", lambda ssh, pw, **kw: checks)


def test_policy_statuses_requires_an_explicit_flag() -> None:
    """No --fail-on-* flag keeps the legacy exit-0 policy (empty set)."""
    assert (
        cli._policy_statuses(
            fail_on_fail=False, fail_on_warn=False, fail_on_unknown=False
        )
        == set()
    )


def test_policy_statuses_always_include_fail() -> None:
    """Any exit-policy flag gates FAIL, and each adds its own status."""
    assert cli._policy_statuses(
        fail_on_fail=True, fail_on_warn=False, fail_on_unknown=False
    ) == {"fail"}
    assert cli._policy_statuses(
        fail_on_fail=False, fail_on_warn=True, fail_on_unknown=False
    ) == {"fail", "warn"}
    assert cli._policy_statuses(
        fail_on_fail=False, fail_on_warn=False, fail_on_unknown=True
    ) == {"fail", "unknown"}
    assert cli._policy_statuses(
        fail_on_fail=True, fail_on_warn=True, fail_on_unknown=True
    ) == {"fail", "warn", "unknown"}


def test_main_fail_on_fail_exits_one_for_fail_findings(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """--fail-on-fail turns a FAIL finding into exit status 1."""
    _stub_statuses(monkeypatch, "pass", "fail")
    output = str(tmp_path / "report.md")
    assert cli.main(["h", "u", "pw", "--fail-on-fail", "--output", output]) == 1
    err = capsys.readouterr().err
    assert "scan policy: 1 finding(s) (fail=1)" in err


def test_main_default_keeps_exit_zero_for_fail_findings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Without an exit-policy flag a completed scan still exits 0."""
    _stub_statuses(monkeypatch, "fail")
    output = str(tmp_path / "report.md")
    assert cli.main(["h", "u", "pw", "--output", output]) == 0


def test_main_fail_on_warn_gates_warn_and_fail(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """--fail-on-warn fails on WARN and FAIL but passes a clean scan."""
    output = str(tmp_path / "report.md")
    _stub_statuses(monkeypatch, "warn")
    assert cli.main(["h", "u", "pw", "--fail-on-warn", "--output", output]) == 1
    _stub_statuses(monkeypatch, "fail")
    assert cli.main(["h", "u", "pw", "--fail-on-warn", "--output", output]) == 1
    _stub_statuses(monkeypatch, "pass", "unknown")
    assert cli.main(["h", "u", "pw", "--fail-on-warn", "--output", output]) == 0


def test_main_fail_on_unknown_gates_unknown_and_fail(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """--fail-on-unknown fails on UNKNOWN and FAIL but not WARN."""
    output = str(tmp_path / "report.md")
    _stub_statuses(monkeypatch, "unknown")
    assert cli.main(["h", "u", "pw", "--fail-on-unknown", "--output", output]) == 1
    _stub_statuses(monkeypatch, "fail")
    assert cli.main(["h", "u", "pw", "--fail-on-unknown", "--output", output]) == 1
    _stub_statuses(monkeypatch, "warn", "pass")
    assert cli.main(["h", "u", "pw", "--fail-on-unknown", "--output", output]) == 0


def test_main_combined_exit_policy_fails_on_any_non_pass(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """--fail-on-warn plus --fail-on-unknown gates every non-pass status."""
    output = str(tmp_path / "report.md")
    for status in ("pass", "warn", "fail", "unknown"):
        _stub_statuses(monkeypatch, status)
        expected = 0 if status == "pass" else 1
        assert (
            cli.main(
                [
                    "h",
                    "u",
                    "pw",
                    "--fail-on-warn",
                    "--fail-on-unknown",
                    "--output",
                    output,
                ]
            )
            == expected
        )

"""Tests for offline remediation exports and catalog (items 97, 98, 166)."""

import json
import pathlib
import re

import pytest
import yaml

from auditless.cli import main
from auditless.remediations import (
    DANGEROUS_PATTERNS,
    EXPORT_FORMATS,
    REMEDIATIONS,
    Remediation,
    dangerous_commands,
    fix_catalog,
    fix_catalog_as_dicts,
    render_ansible_export,
    render_chef_export,
    render_fix_catalog_text,
    render_fix_export,
    render_puppet_export,
    render_shell_export,
)


def test_render_export_contains_every_fix_and_script_line() -> None:
    """The default export documents and includes every catalog fix."""
    text = render_shell_export()
    assert text.startswith("#!/bin/sh")
    for entry in REMEDIATIONS:
        assert f"# --- {entry.id}:" in text
        assert f"# risk: {entry.risk}" in text
        for line in entry.script:
            assert line in text


def test_render_export_selects_subset() -> None:
    """Passing entries exports only those fixes."""
    entry = REMEDIATIONS[0]
    text = render_shell_export([entry])
    assert f"# --- {entry.id}:" in text
    for other in REMEDIATIONS[1:]:
        assert f"# --- {other.id}:" not in text


def test_cli_exports_all_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless fix export` prints a script with every catalog id."""
    assert main(["fix", "export"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("#!/bin/sh")
    for entry in REMEDIATIONS:
        assert entry.id in out


def test_cli_exports_selected_fix(capsys: pytest.CaptureFixture[str]) -> None:
    """`--id` narrows the export to one fix."""
    assert main(["fix", "export", "--id", "usb-storage"]) == 0
    out = capsys.readouterr().out
    assert "usb-storage" in out
    assert "ssh-password-auth" not in out


def test_cli_accepts_comma_separated_ids(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--id` accepts a comma-separated list."""
    assert main(["fix", "export", "--id", "usb-storage,ssh-root-login"]) == 0
    out = capsys.readouterr().out
    assert "usb-storage" in out
    assert "ssh-root-login" in out
    assert "ssh-password-auth" not in out


def test_cli_writes_output_file(
    capsys: pytest.CaptureFixture[str], tmp_path: pathlib.Path
) -> None:
    """`--output` writes the script and reports the fix count."""
    dest = tmp_path / "fixes.sh"
    assert main(["fix", "export", "--output", str(dest)]) == 0
    assert "Wrote" in capsys.readouterr().out
    text = dest.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh")
    assert "usb-storage" in text


def test_cli_rejects_unknown_id(capsys: pytest.CaptureFixture[str]) -> None:
    """Unknown catalog ids fail with the known ids listed."""
    assert main(["fix", "export", "--id", "nope"]) == 2
    err = capsys.readouterr().err
    assert "unknown remediation id: nope" in err
    assert "usb-storage" in err


def test_cli_rejects_unknown_format(capsys: pytest.CaptureFixture[str]) -> None:
    """Only the sh format is accepted."""
    assert main(["fix", "export", "--format", "powershell"]) == 2
    assert "invalid choice" in capsys.readouterr().err


def test_cli_help(capsys: pytest.CaptureFixture[str]) -> None:
    """Bare `auditless fix` prints usable help and exits 0."""
    assert main(["fix"]) == 0
    out = capsys.readouterr().out
    assert "auditless fix list" in out
    assert "auditless fix export" in out
    assert "--id" in out


def test_fix_catalog_is_sorted_and_metadata_only() -> None:
    """Catalog entries are sorted by id and never expose executable scripts."""
    entries = fix_catalog()
    assert entries == sorted(entries, key=lambda entry: entry.id)
    payload = fix_catalog_as_dicts()
    assert payload == fix_catalog_as_dicts()
    by_id = {item["id"]: item for item in payload}
    assert set(by_id) == {entry.id for entry in REMEDIATIONS}
    ssh = by_id["ssh-password-auth"]
    assert ssh["title"] == "Disable SSH password authentication"
    assert ssh["risk"] == "service"
    assert ssh["services"] == ["sshd", "ssh"]
    assert ssh["test_ids"] == ["SSH-7408"]
    assert ssh["preconditions"] == (
        "Key-based auth already works for at least one account."
    )
    assert ssh["idempotence"]
    assert ssh["description"]
    assert ssh["requires_confirmation"] is False
    assert ssh["risk_badges"] == ["service"]
    assert ssh["approval_policy"] == {
        "approval": "operator",
        "badges": ["service"],
        "escalations": [],
        "dangerous_patterns": [],
        "requires_confirmation": False,
        "config_export": True,
    }
    assert ssh["preview_files"] == ["/etc/ssh/sshd_config"]
    for item in payload:
        assert "script" not in item
        assert "preflight" not in item
        assert item["preview_files"]


def test_render_fix_catalog_text_lists_every_fix_and_column() -> None:
    """The terminal view has one row per fix with the promised columns."""
    text = render_fix_catalog_text()
    lines = text.splitlines()
    assert lines[0].startswith("ID")
    for header in ("RISK", "SERVICES", "TEST IDS", "PRECONDITIONS"):
        assert header in lines[0]
    assert len(lines) == len(REMEDIATIONS) + 2
    assert "ssh-password-auth" in text
    assert "SSH-7408" in text
    assert "service" in text


def test_cli_fix_list_json(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless fix list --format json` emits the live catalog and exits 0."""
    assert main(["fix", "list", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert len(payload) == len(REMEDIATIONS)
    assert [item["id"] for item in payload] == sorted(
        entry.id for entry in REMEDIATIONS
    )
    required = {
        "id",
        "risk",
        "services",
        "test_ids",
        "preconditions",
    }
    assert all(required <= set(item) for item in payload)


def test_cli_fix_list_text(capsys: pytest.CaptureFixture[str]) -> None:
    """The default output is the aligned text table."""
    assert main(["fix", "list"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("ID")
    assert "usb-storage" in out


def test_cli_fix_list_rejects_unknown_format(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Invalid formats exit 2 without scanning or exporting."""
    assert main(["fix", "list", "--format", "yaml"]) == 2
    assert "invalid choice" in capsys.readouterr().err


def _dangerous_entry() -> Remediation:
    return Remediation(
        id="danger-wipe",
        title="Dangerous test fix",
        risk="service",
        description="Exercises the guardrail only.",
        preconditions="None.",
        test_ids=["TEST-0001"],
        match_item="Dangerous",
        script=["sudo rm -rf /var/tmp/auditless-test"],
    )


def _high_risk_entry(risk: str = "reboot") -> Remediation:
    return Remediation(
        id="high-risk-test",
        title="High-risk badge test",
        risk=risk,
        description="Exercises the expanded risk-badge policy.",
        preconditions="None.",
        test_ids=["TEST-0001"],
        match_item="High risk",
        script=["sudo -S true"],
    )


def test_shell_export_prompts_for_high_risk_badge() -> None:
    """A reboot/data-loss/irreversible badge prompts even with safe lines."""
    for risk in ("reboot", "data-loss-risk", "irreversible"):
        text = render_shell_export([_high_risk_entry(risk)])
        assert f"# risk badges: {risk}" in text
        assert "# approval: typed-confirmation" in text
        assert f"# DANGER: risk badge {risk}; typed confirmation required" in text
        assert "read -r _auditless_confirm" in text
        assert text.index("read -r") < text.index("sudo -S true")


def test_shell_export_combines_dangerous_lines_and_badge_escalation() -> None:
    """Both dangerous patterns and risky badges are called out plus confirmed."""
    entry = Remediation(
        id="danger-reboot",
        title="Dangerous reboot fix",
        risk="service",
        risk_badges=["reboot"],
        description="Combines script hazards with a secondary badge.",
        preconditions="None.",
        script=["sudo rm -rf /var/tmp/auditless-test"],
    )
    text = render_shell_export([entry])
    assert "# DANGER: recursive delete; typed confirmation required" in text
    assert "# DANGER: risk badge reboot; typed confirmation required" in text
    assert text.count("read -r _auditless_confirm") == 1


@pytest.mark.parametrize(
    "renderer",
    [render_ansible_export, render_puppet_export, render_chef_export],
)
def test_config_exports_refuse_high_risk_badges(renderer) -> None:
    """Non-interactive exports refuse escalated badges without dangerous lines."""
    with pytest.raises(ValueError, match="requires interactive confirmation"):
        renderer([_high_risk_entry("data-loss-risk")])


def test_dangerous_commands_match_blocklist() -> None:
    """Destructive operations are labelled, benign ones are not."""
    assert dangerous_commands(["sudo rm -rf /tmp/x"]) == ["recursive delete"]
    assert dangerous_commands(["sudo mkfs.ext4 /dev/sdb1"]) == ["filesystem format"]
    assert dangerous_commands(["swapoff -a"]) == []
    assert all(label and pattern.pattern for label, pattern in DANGEROUS_PATTERNS)


def test_catalog_has_no_hidden_dangerous_scripts() -> None:
    """Every shipped fix is benign, so no approval flow changes for users."""
    assert all(not entry.requires_confirmation for entry in REMEDIATIONS)


def test_export_gates_dangerous_fix_with_typed_confirmation() -> None:
    """Dangerous fixes prompt for the exact id before executing any line."""
    entry = _dangerous_entry()
    text = render_shell_export([entry])
    assert "# DANGER: recursive delete; typed confirmation required" in text
    assert "read -r _auditless_confirm" in text
    assert "dangerous fix not confirmed" in text
    assert text.index("read -r") < text.index(entry.script[0])


def test_render_fix_export_dispatches_formats() -> None:
    """The dispatcher covers every supported format and rejects others."""
    selected = [REMEDIATIONS[0]]
    assert render_fix_export(selected) == render_shell_export(selected)
    for fmt in EXPORT_FORMATS:
        assert render_fix_export(None, fmt) == render_fix_export(None, fmt)
    with pytest.raises(ValueError, match="unsupported export format"):
        render_fix_export(fmt="powershell")


def test_ansible_export_is_valid_playbook_without_interactive_sudo() -> None:
    """Ansible export parses as YAML and keeps preflight guards."""
    text = render_ansible_export()
    assert text.startswith("---\n# Auditless remediation export for Ansible")
    playbook = yaml.safe_load(text)
    play = playbook[0]
    assert play["hosts"] == "all"
    assert play["become"] is True
    assert len(play["tasks"]) == len(REMEDIATIONS)
    assert {task["name"].split(":", 1)[0] for task in play["tasks"]} == {
        entry.id for entry in REMEDIATIONS
    }
    assert "sudo -S " not in text
    assert "# --- usb-storage:" in text
    assert "# preconditions:" in text
    usb = next(
        task for task in play["tasks"] if task["name"].startswith("usb-storage:")
    )
    cmd = usb["ansible.builtin.shell"]["cmd"]
    assert cmd.startswith("set -e\n")
    assert "auditless: preflight failed; aborted" in cmd
    assert "echo 'install usb-storage /bin/true'" in cmd


def test_puppet_export_defines_class_with_guarded_execs() -> None:
    """Puppet export wraps each fix in a preflight-guarded exec resource."""
    text = render_puppet_export()
    assert "class auditless_fixes {" in text
    assert "include auditless_fixes" in text
    assert "sudo -S " not in text
    assert "auditless: preflight failed; aborted" in text
    assert "provider  => 'shell'" in text
    for entry in REMEDIATIONS:
        assert f"exec {{ 'auditless-{entry.id}':" in text
        assert f"# --- {entry.id}:" in text


def test_puppet_export_escapes_quotes_and_backslashes() -> None:
    """Puppet single-quoted strings escape both backslashes and quotes."""
    entry = Remediation(
        id="quote-fix",
        title="Quote's \\ fix",
        risk="safe",
        description="d",
        preconditions="p",
        script=["echo 'a\\b'"],
    )
    text = render_puppet_export([entry])
    assert "# --- quote-fix: Quote's \\ fix ---" in text
    assert "\\'set -e" in text
    assert "a\\\\b" in text


def test_chef_export_defines_guarded_execute_resources() -> None:
    """Chef export emits parseable command strings for every fix."""
    text = render_chef_export()
    assert "sudo -S " not in text
    for entry in REMEDIATIONS:
        assert f"execute 'auditless-{entry.id}' do" in text
        assert f"# --- {entry.id}:" in text
    pattern = re.compile(r"""command \['/bin/sh', '-c', ("(?:\\.|[^"\\])*")\]""")
    matches = pattern.findall(text)
    assert len(matches) == len(REMEDIATIONS)
    programs = [json.loads(match) for match in matches]
    assert all(program.startswith("set -e\n") for program in programs)
    assert all("auditless: preflight failed; aborted" in p for p in programs)
    assert any("install usb-storage /bin/true" in p for p in programs)


def test_config_export_preserves_non_sudo_lines() -> None:
    """Lines without the interactive prefix are kept verbatim."""
    entry = Remediation(
        id="plain",
        title="Plain fix",
        risk="safe",
        description="d",
        preconditions="p",
        script=["echo hi", "sudo -S cp a b"],
    )
    text = render_chef_export([entry])
    match = re.search(r"""command \['/bin/sh', '-c', ("(?:\\.|[^"\\])*")\]""", text)
    assert match is not None
    program = json.loads(match.group(1))
    assert "echo hi\ncp a b\n" in program
    assert "sudo -S" not in program


@pytest.mark.parametrize(
    "renderer",
    [render_ansible_export, render_puppet_export, render_chef_export],
)
def test_config_exports_refuse_dangerous_fixes(renderer) -> None:
    """Config management cannot prompt, so dangerous fixes require sh."""
    with pytest.raises(ValueError, match="requires interactive confirmation"):
        renderer([_dangerous_entry()])


@pytest.mark.parametrize(
    ("fmt", "marker"),
    [
        ("ansible", "hosts: all"),
        ("puppet", "class auditless_fixes {"),
        ("chef", "execute 'auditless-usb-storage' do"),
    ],
)
def test_cli_exports_config_management_formats(
    capsys: pytest.CaptureFixture[str], fmt: str, marker: str
) -> None:
    """The CLI exports selected fixes for each config management format."""
    assert main(["fix", "export", "--format", fmt, "--id", "usb-storage"]) == 0
    out = capsys.readouterr().out
    assert marker in out
    assert "sudo -S " not in out
    assert "ssh-password-auth" not in out


def test_cli_refuses_dangerous_fix_for_config_export(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A dangerous fix fails cleanly instead of emitting unguarded config."""
    monkeypatch.setattr("auditless.remediations.REMEDIATIONS", [_dangerous_entry()])
    assert main(["fix", "export", "--format", "ansible"]) == 2
    err = capsys.readouterr().err
    assert "requires interactive confirmation" in err
    assert "use --format sh" in err

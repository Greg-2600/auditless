"""Tests for offline remediation shell export (roadmap item 98)."""

import pathlib

import pytest

from auditless.cli import main
from auditless.remediations import (
    DANGEROUS_PATTERNS,
    REMEDIATIONS,
    Remediation,
    dangerous_commands,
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
    assert "auditless fix export" in out
    assert "--id" in out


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

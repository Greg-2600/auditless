"""Tests for the least-privilege sudo scoping guide and example."""

import re
from pathlib import Path

from auditless.remediations import REMEDIATIONS

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "SUDO_SCOPING.md"
EXAMPLE = ROOT / "examples" / "sudoers" / "auditless"


def _example_text() -> str:
    return EXAMPLE.read_text(encoding="utf-8")


def test_example_grants_only_catalog_wrappers() -> None:
    text = _example_text()
    alias = text.split("Cmnd_Alias AUDITLESS_FIXES", 1)[1].split("\n\n", 1)[0]
    granted = re.findall(r"/usr/local/sbin/auditless-fix-[a-z0-9-]+", alias)
    expected = [f"/usr/local/sbin/auditless-fix-{entry.id}" for entry in REMEDIATIONS]
    assert granted == expected
    assert text.rstrip().endswith("auditless ALL=(root) NOPASSWD: AUDITLESS_FIXES")


def test_example_has_no_broad_or_shell_grants() -> None:
    lowered = _example_text().lower()
    for forbidden in (
        "nopasswd: all",
        "all=(all",
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/usr/bin/env",
        "sudoedit",
        "systemctl *",
        "apt-get *",
    ):
        assert forbidden not in lowered


def test_guide_documents_safe_install_and_verification() -> None:
    text = DOC.read_text(encoding="utf-8")
    for expected in (
        "examples/sudoers/auditless",
        "sudo visudo -cf /etc/sudoers.d/auditless",
        "sudo -l -U",
        "mode `0440`",
        "root:root",
        "NOPASSWD: ALL",
        "sudo -S sh -c",
    ):
        assert expected in text


def test_guide_and_example_are_linked_from_docs_index() -> None:
    index = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
    assert "[SUDO_SCOPING.md](SUDO_SCOPING.md)" in index
    assert "examples/sudoers/auditless" in index

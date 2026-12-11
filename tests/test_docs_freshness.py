"""Docs freshness locks (ROADMAP item 151).

Static shields drifted once, and the project-structure page drifted as new
modules landed. These offline checks keep the README version badges, workflow
badge links, module inventory, and fleet USB note honest.
"""

import re
from pathlib import Path

import auditless

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
PROJECT_STRUCTURE = ROOT / "docs" / "PROJECT_STRUCTURE.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_readme_version_badges_match_package() -> None:
    """Every static version shield matches the packaged version."""
    text = _read(README)
    versions = set(
        re.findall(r"img\.shields\.io/badge/version-([0-9][^-)\s]*)-blue", text)
    )
    assert versions, "README has no version badge"
    assert versions == {auditless.__version__}


def test_readme_workflow_badges_reference_existing_workflows() -> None:
    """README badges never point at a workflow file that does not exist."""
    text = _read(README)
    workflows = set(re.findall(r"actions/workflows/([^/\s]+)/badge\.svg", text))
    assert workflows, "README has no workflow badges"
    missing = sorted(
        name
        for name in workflows
        if not (ROOT / ".github" / "workflows" / name).is_file()
    )
    assert missing == []


def test_project_structure_lists_every_module() -> None:
    """The structure page names every Python module in the package."""
    text = _read(PROJECT_STRUCTURE)
    modules = sorted(path.name for path in (ROOT / "auditless").glob("*.py"))
    missing = [name for name in modules if name not in text]
    assert missing == []


def test_project_structure_has_no_stale_counts() -> None:
    """Volatile counts were replaced by durable descriptions."""
    text = _read(PROJECT_STRUCTURE)
    for stale in ("469 unit", "29 routes", "50+ checks", "3000+ lines"):
        assert stale not in text


def test_features_doc_marks_historical_scope() -> None:
    """The v2.0.0 feature page points readers at current docs."""
    text = _read(ROOT / "docs" / "FEATURES_ADDED.md")
    assert "historical" in text.lower()
    assert "../README.md" in text
    assert "../ROADMAP.md" in text


def test_docs_have_no_self_referential_formerly_label() -> None:
    """The 4.0 rename left no 'formerly Auditless' contradiction."""
    for relative in ("README.md", "docs/README.md"):
        assert "formerly Auditless" not in _read(ROOT / relative), relative


def test_fleet_note_documents_usb_default_allow() -> None:
    """Stock-kernel USB behaviour is called out for fleet operators."""
    text = _read(README)
    assert "authorized_default=-1" in text
    assert "USBGuard" in text
    assert "default-allow" in text

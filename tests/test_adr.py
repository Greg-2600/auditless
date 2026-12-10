"""Conformance tests for the Architecture Decision Records."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADR_DIR = ROOT / "docs" / "adr"
ROADMAP = ROOT / "ROADMAP.md"

REQUIRED_SECTIONS = ("## Context", "## Decision", "## Consequences")

# filename -> concepts the record must actually describe
REQUIRED_CONTENT = {
    "0001-naming.md": ("auditless", "migration_v4"),
    "0002-scheduler.md": ("cron.py", "next_run"),
    "0003-store-backend.md": ("sqlite", "keys/"),
    "0004-auth-model.md": ("bearer", "compare_digest"),
}


def _records() -> dict[str, str]:
    return {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(ADR_DIR.glob("[0-9][0-9][0-9][0-9]-*.md"))
    }


def test_adr_directory_has_the_expected_records() -> None:
    """Every planned decision exists and keeps its four-digit prefix."""
    assert set(_records()) == set(REQUIRED_CONTENT)


def test_each_record_has_status_date_and_required_sections() -> None:
    for name, text in _records().items():
        first_line = text.splitlines()[0]
        assert re.fullmatch(r"# 0\d{3} — .+", first_line), name
        assert re.search(
            r"^- Status: (Accepted|Proposed|Superseded)$", text, re.M
        ), name
        assert re.search(r"^- Date: \d{4}-\d{2}-\d{2}$", text, re.M), name
        for heading in REQUIRED_SECTIONS:
            assert heading in text, f"{name} missing {heading}"


def test_each_record_documents_the_actual_implementation() -> None:
    """Records stay tied to the modules they describe."""
    for name, concepts in REQUIRED_CONTENT.items():
        text = _records()[name].lower()
        for concept in concepts:
            assert concept in text, f"{name} does not mention {concept}"


def test_index_links_every_record_and_nothing_else() -> None:
    index = (ADR_DIR / "README.md").read_text(encoding="utf-8")
    links = set(re.findall(r"\]\(([0-9]{4}-[^)]+\.md)\)", index))
    assert links == set(REQUIRED_CONTENT)
    for target in links:
        assert (ADR_DIR / target).is_file(), target


def test_roadmap_marks_adr_item_done() -> None:
    roadmap = ROADMAP.read_text(encoding="utf-8")
    line = next(
        (item for item in roadmap.splitlines() if item.startswith("- [x] 150 —")),
        "",
    )
    assert "Architecture Decision Records" in line
    assert "docs/adr/" in line

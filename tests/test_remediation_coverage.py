"""Offline tests for the remediation coverage matrix (roadmap item 99)."""

import importlib.util
import pathlib
import types

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "remediation_coverage.py"
DOC = ROOT / "docs" / "REMEDIATION_COVERAGE.md"


def _mod() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("remediation_coverage", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generated_doc_matches_catalog() -> None:
    """The checked-in matrix is exactly what the catalog renders today."""
    assert DOC.read_text(encoding="utf-8") == _mod().render_coverage()


def test_matrix_covers_every_fix() -> None:
    """Each fix exposes its check mapping, risk, and verify text."""
    from auditless.remediations import REMEDIATIONS

    text = DOC.read_text(encoding="utf-8")
    for entry in REMEDIATIONS:
        assert f"`{entry.id}`" in text
        assert f"| {entry.risk} |" in text
        assert entry.match_item in text
        for test_id in entry.test_ids:
            assert f"`{test_id}`" in text


def test_check_mode_passes_on_current_doc(capsys) -> None:
    """`--check` is the CI-friendly staleness guard."""
    assert _mod().main(["--check"]) == 0
    assert "current" in capsys.readouterr().out


def test_render_escapes_table_separators() -> None:
    """Catalog text with a pipe cannot break the Markdown table."""
    from auditless.remediations import REMEDIATIONS

    entry = REMEDIATIONS[0]
    replacement = type(entry)(
        id=entry.id,
        title="A | B",
        risk=entry.risk,
        description=entry.description,
        preconditions=entry.preconditions,
        idempotence=entry.idempotence,
        test_ids=entry.test_ids,
        match_item=entry.match_item,
        script=entry.script,
    )
    rendered = _mod().render_coverage([replacement])
    assert "A \\| B" in rendered

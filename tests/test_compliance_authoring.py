"""Offline tests for custom compliance framework linting (roadmap 72)."""

from __future__ import annotations

from pathlib import Path

import pytest

from auditless import cli
from auditless.compliance_authoring import (
    lint_framework,
    lint_framework_file,
)
from auditless.test_ids import CHECK_TEST_IDS

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "compliance" / "custom-baseline.yaml"


def _complete_framework() -> dict:
    """Valid framework that classifies every live registry ID."""
    all_ids = sorted(set(CHECK_TEST_IDS.values()))
    return {
        "id": "custom-complete",
        "title": "Custom Complete Baseline",
        "version": "v1.0.0",
        "description": "Maps every registered check.",
        "sections": {"1": "Access control"},
        "controls": {
            "1.1": {
                "title": "All checks",
                "checks": {test_id: "direct" for test_id in all_ids},
            }
        },
        "unmapped": {},
    }


def test_complete_framework_lints_clean() -> None:
    assert lint_framework(_complete_framework()) == ([], [])


def test_partial_framework_warns_about_unclassified_checks() -> None:
    data = {
        "id": "custom-partial",
        "title": "Custom Partial Baseline",
        "version": "2026.1",
        "sections": {"1": "Access control"},
        "controls": {
            "1.1": {
                "title": "SSH hardened",
                "checks": {"SSH-7408": "direct", "AUTH-9262": "partial"},
            }
        },
        "unmapped": {"STOR-6310": "covered by a storage runbook"},
    }
    errors, warnings = lint_framework(data)
    assert errors == []
    assert len(warnings) == 1
    assert "neither mapped nor listed in unmapped" in warnings[0]
    assert "SSH-7408" not in warnings[0]
    assert "STOR-6310" not in warnings[0]
    assert "KERN-5820" in warnings[0]


def test_example_file_lints_without_errors() -> None:
    errors, warnings = lint_framework_file(EXAMPLE)
    assert errors == []
    assert any("neither mapped" in warning for warning in warnings)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ("not a mapping", "must be a mapping"),
        ({}, "missing required key"),
        (
            {"id": "x", "title": "t", "version": "v1", "sections": {}, "controls": {}},
            "sections",
        ),
        (
            {
                "id": "x",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {},
                "extra": True,
            },
            "unknown top-level key 'extra'",
        ),
        (
            {
                "id": "Bad ID",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {},
            },
            "lowercase slug",
        ),
        (
            {
                "id": "cis-ubuntu22",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {},
            },
            "reserved by a built-in framework",
        ),
        (
            {
                "id": "custom",
                "title": " ",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {},
            },
            "'title' must be a non-empty string",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "has space",
                "sections": {"1": "A"},
                "controls": {},
            },
            "'version' must be a single identifier",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "description": 3,
                "sections": {"1": "A"},
                "controls": {},
            },
            "'description' must be a string",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {1: "A"},
                "controls": {},
            },
            "section keys must be quoted",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": ""},
                "controls": {},
            },
            "section '1' must map to a non-empty title",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {1.1: {}},
            },
            "control keys must be quoted",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": "nope"},
            },
            "control '1.1' must be a mapping",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {
                    "1.1": {"title": "x", "checks": {"SSH-7408": "direct"}, "extra": 1}
                },
            },
            "unknown key 'extra'",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"checks": {}}},
            },
            "needs a non-empty 'title'",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"2.1": {"title": "x", "checks": {"SSH-7408": "direct"}}},
            },
            "does not fall under any key in 'sections'",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": []}},
            },
            "needs a non-empty 'checks' mapping",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-740": "direct"}}},
            },
            "unknown test ID 'SSH-740'",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-7408": "strong"}}},
            },
            "must be one of: direct, partial",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-7408": "direct"}}},
                "unmapped": [],
            },
            "'unmapped' must be a mapping",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-7408": "direct"}}},
                "unmapped": {"SSH-740": "typo"},
            },
            "unknown test ID 'SSH-740' in 'unmapped'",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-7408": "direct"}}},
                "unmapped": {"STOR-6310": " "},
            },
            "reason for 'STOR-6310' must be non-empty",
        ),
        (
            {
                "id": "custom",
                "title": "t",
                "version": "v1",
                "sections": {"1": "A"},
                "controls": {"1.1": {"title": "x", "checks": {"SSH-7408": "direct"}}},
                "unmapped": {"SSH-7408": "conflict"},
            },
            "cannot be both mapped and unmapped",
        ),
    ],
)
def test_lint_reports_schema_problem(data: object, expected: str) -> None:
    errors, _warnings = lint_framework(data)
    assert any(expected in error for error in errors), errors


def test_lint_suggests_close_test_id() -> None:
    data = {
        "id": "custom",
        "title": "Custom",
        "version": "v1",
        "sections": {"1": "Access"},
        "controls": {"1.1": {"title": "SSH", "checks": {"SSH-741": "direct"}}},
    }
    errors, _ = lint_framework(data)
    suggestion = next(error for error in errors if "'SSH-741'" in error)
    assert "SSH-7408" in suggestion
    assert "did you mean" in suggestion

    far = {
        "id": "custom",
        "title": "Custom",
        "version": "v1",
        "sections": {"1": "Access"},
        "controls": {"1.1": {"title": "SSH", "checks": {"ZZZZ-0000": "direct"}}},
    }
    errors, _ = lint_framework(far)
    unknown = next(error for error in errors if "'ZZZZ-0000'" in error)
    assert "did you mean" not in unknown


def test_lint_rejects_empty_id_and_version() -> None:
    errors, _ = lint_framework(
        {
            "id": "",
            "title": "Custom",
            "version": "",
            "sections": {"1": "Access"},
            "controls": {"1.1": {"title": "SSH", "checks": {"SSH-7408": "direct"}}},
        }
    )
    assert any("'id' must be a non-empty string" in error for error in errors)
    assert any("'version' must be a non-empty string" in error for error in errors)


def test_lint_rejects_non_string_check_and_unmapped_keys() -> None:
    data = {
        "id": "custom",
        "title": "Custom",
        "version": "v1",
        "sections": {"1": "Access"},
        "controls": {"1.1": {"title": "SSH", "checks": {"": "direct"}}},
        "unmapped": {"": "why"},
    }
    errors, _ = lint_framework(data)
    assert any("non-string check key" in error for error in errors)
    assert any("'unmapped' keys must be non-empty strings" in e for e in errors)


def test_lint_section_exact_key_is_allowed() -> None:
    data = {
        "id": "custom",
        "title": "Custom",
        "version": "v1",
        "sections": {"1": "Access"},
        "controls": {"1": {"title": "Exact", "checks": {"SSH-7408": "direct"}}},
    }
    errors, _ = lint_framework(data)
    assert not any("does not fall under" in error for error in errors)
    assert errors == []


def test_lint_file_errors(tmp_path: Path) -> None:
    errors, _ = lint_framework_file(tmp_path / "missing.yaml")
    assert any("not found" in error for error in errors)

    directory = tmp_path / "folder"
    directory.mkdir()
    errors, _ = lint_framework_file(directory)
    assert any("not found" in error for error in errors)

    broken = tmp_path / "broken.yaml"
    broken.write_text("id: [unclosed\n", encoding="utf-8")
    errors, _ = lint_framework_file(broken)
    assert any("invalid YAML" in error for error in errors)

    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    errors, _ = lint_framework_file(binary)
    assert any("cannot read" in error for error in errors)


def test_lint_file_requires_yaml(monkeypatch: pytest.MonkeyPatch) -> None:
    from auditless import compliance_authoring

    monkeypatch.setattr(compliance_authoring, "YAML_AVAILABLE", False)
    errors, _ = compliance_authoring.lint_framework_file(EXAMPLE)
    assert any("PyYAML" in error for error in errors)


def test_compliance_lint_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["compliance"]) == 0
    assert "usage: auditless compliance lint" in capsys.readouterr().out
    assert cli.main(["compliance", "--help"]) == 0
    assert cli.main(["compliance", "lint", "--help"]) == 0
    capsys.readouterr()

    assert cli.main(["compliance", "lint", str(EXAMPLE)]) == 0
    captured = capsys.readouterr()
    assert "compliance framework OK" in captured.out
    assert "warning:" in captured.out

    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "id: custom\ntitle: Custom\nversion: v1\n"
        'sections:\n  "1": Access\n'
        'controls:\n  "1.1":\n    title: SSH\n'
        "    checks:\n      SSH-7408: wrong\n",
        encoding="utf-8",
    )
    assert cli.main(["compliance", "lint", str(bad)]) == 1
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert "direct, partial" in captured.err

    assert cli.main(["compliance", "bogus"]) == 2
    assert "usage: auditless compliance lint" in capsys.readouterr().err
    assert cli.main(["compliance", "lint"]) == 2
    assert capsys.readouterr().err


def test_compliance_lint_cli_without_yaml(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from auditless import compliance_authoring

    monkeypatch.setattr(compliance_authoring, "YAML_AVAILABLE", False)
    assert cli.main(["compliance", "lint", str(EXAMPLE)]) == 2
    assert "requires PyYAML" in capsys.readouterr().err

"""Conformance tests for the incident-response runbook (roadmap item 136)."""

from pathlib import Path

from auditless.config import lint_profile_file, load_profile

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "IR_RUNBOOK.md"
PROFILE = ROOT / "examples" / "profiles" / "incident-response.yaml"


def test_incident_profile_lints_clean_and_enables_deep_checks() -> None:
    """The shipped triage profile is valid and runs the broadest scan."""
    errors, warnings = lint_profile_file(PROFILE)
    assert errors == []
    assert warnings == []

    profile = load_profile(PROFILE)
    assert profile.name == "incident-response"
    assert profile.enable_rootkit_scan is True
    assert profile.enable_package_hygiene is True
    assert profile.only_tests == set()
    assert profile.skip_tests == set()
    assert profile.skip_categories == set()
    assert profile.command_timeout >= 120


def test_runbook_documents_the_evidence_workflow() -> None:
    """The runbook keeps the profile, commands and integrity steps together."""
    text = RUNBOOK.read_text(encoding="utf-8")

    for heading in (
        "Preserve volatile evidence first",
        "Run the compromised-host scan",
        "Record provenance and integrity",
        "Triage the findings",
        "Contain and hand off",
    ):
        assert heading in text

    assert "examples/profiles/incident-response.yaml" in text
    assert "--no-cache" in text
    assert "--format json" in text
    assert "sha256sum" in text
    assert "--redact" in text
    assert "do not apply remediation" in text.lower()

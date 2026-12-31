"""Edge-case tests for auditless/check_catalog.py (issue #326).

Focuses on the boundaries of the public helpers: unknown test IDs, shared
duplicate IDs, empty or unmatched filters, and case handling. Everything
is offline and deterministic; synthetic entries stand in for live checks
where a boundary case cannot be reached through the real registry.
"""

from __future__ import annotations

from auditless.check_catalog import (
    CheckCatalogEntry,
    RemediationLink,
    catalog_as_dicts,
    filter_catalog,
    find_checks,
    render_detail,
    render_text,
)


def _entry(
    test_id: str,
    function: str = "check_sample",
    category: str = "Sample",
    severity: str = "warn",
    remediations: tuple[RemediationLink, ...] = (),
) -> CheckCatalogEntry:
    """Minimal synthetic catalog entry for boundary tests."""
    return CheckCatalogEntry(
        test_id=test_id,
        function=function,
        title=function,
        description=function,
        category=category,
        severity=severity,
        remediations=remediations,
    )


def test_find_checks_returns_nothing_for_unknown_ids() -> None:
    """Unknown, blank and near-miss IDs resolve to an empty list, not an error."""
    assert find_checks("NOPE-0000") == []
    assert find_checks("nope-0000") == []
    assert find_checks("") == []
    assert find_checks("   ") == []
    assert find_checks("SSH-74080") == []
    assert find_checks("SSH") == []
    assert render_detail(find_checks("NOPE-0000")) == ""


def test_find_checks_near_miss_ids_do_not_match_synthetic_catalog() -> None:
    """Substring, prefix and internal-space variants stay unmatched."""
    entries = [_entry("SSH-7408"), _entry("AUTH-9408", function="check_login")]
    assert find_checks("ssh-7408", entries) == [entries[0]]
    assert find_checks(" SSH-7408\n", entries) == [entries[0]]
    for candidate in ("SSH-7409", "SSH-74", "SSH 7408", "SSH-74 08", "ssh_7408"):
        assert find_checks(candidate, entries) == []


def test_find_checks_keeps_duplicate_ids_in_input_order() -> None:
    """A shared ID returns every match and never re-sorts the selection."""
    entries = [
        _entry("DUP-1", function="check_b"),
        _entry("DUP-1", function="check_a"),
    ]
    matches = find_checks("dup-1", entries)
    assert [entry.function for entry in matches] == ["check_b", "check_a"]
    detail = render_detail(matches)
    assert detail.count("TEST ID      DUP-1") == 2
    blocks = detail.split("\n\n")
    assert len(blocks) == 2
    assert all(block.strip() for block in blocks)


def test_duplicate_live_test_ids_return_all_historical_checks() -> None:
    """AUTH-9408 is shared by two historical checks and both are returned."""
    shared = find_checks("auth-9408")
    assert {entry.function for entry in shared} == {
        "check_failed_login_spike",
        "check_stale_user_accounts",
    }
    assert all(entry.test_id == "AUTH-9408" for entry in shared)
    functions = [entry.function for entry in shared]
    assert functions == sorted(functions)


def test_filter_catalog_empty_and_unmatched_selections_stay_empty() -> None:
    """No entry ever matches an empty selection or an impossible filter."""
    assert filter_catalog([], category="Storage", severity="fail") == []
    entries = [_entry("X-1"), _entry("X-2", category="Other", severity="fail")]
    assert filter_catalog(entries, category="does-not-exist") == []
    assert filter_catalog(entries, severity="critical") == []
    assert filter_catalog(entries, category="Sample", severity="fail") == []
    assert filter_catalog(entries, category="Sample-x") == []
    assert filter_catalog(entries, category="X-1") == []


def test_filter_catalog_blank_filters_are_treated_as_unset() -> None:
    """Empty or whitespace-only filters never narrow the selection."""
    entries = [_entry("X-1"), _entry("X-2", category="Other", severity="fail")]
    assert filter_catalog(entries) == entries
    assert filter_catalog(entries, category="") == entries
    assert filter_catalog(entries, category=" \t\n ") == entries
    assert filter_catalog(entries, severity="") == entries
    assert filter_catalog(entries, severity="   ") == entries
    assert filter_catalog(entries, category=" ", severity=" ") == entries


def test_filter_catalog_matches_category_case_insensitively() -> None:
    """Category filters accept any casing around the stored value."""
    entries = [_entry("X-1", category="MiXeD")]
    for candidate in ("mixed", "MIXED", "MiXeD", " mixed "):
        assert filter_catalog(entries, category=candidate) == entries
    assert filter_catalog(entries, category="mixe") == []


def test_filter_catalog_matches_severity_case_insensitively() -> None:
    """Severity filters lower-case both sides, even odd stored values."""
    entries = [_entry("X-1", severity="FAIL"), _entry("X-2", severity="Info")]
    assert [entry.test_id for entry in filter_catalog(entries, severity="fail")] == [
        "X-1"
    ]
    assert [entry.test_id for entry in filter_catalog(entries, severity=" iNfO ")] == [
        "X-2"
    ]
    assert filter_catalog(entries, severity="warn") == []


def test_filter_catalog_live_catalog_case_variants_agree() -> None:
    """Live categories and severities filter identically under any casing."""
    lower = filter_catalog(category="storage")
    upper = filter_catalog(category="STORAGE")
    assert lower and upper == lower
    warn_lower = filter_catalog(severity="warn")
    warn_upper = filter_catalog(severity="WARN")
    assert warn_lower and warn_upper == warn_lower
    assert filter_catalog(category="storage", severity="info") == []
    assert filter_catalog(category="ssh", severity="fail") == []


def test_render_helpers_handle_empty_selections_cleanly() -> None:
    """Empty selections render headers or empty strings without crashing."""
    lines = render_text([]).splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("TEST ID")
    assert set(lines[1]) <= set("- ")
    assert "-" in lines[1]
    assert render_detail([]) == ""
    assert catalog_as_dicts([]) == []


def test_render_helpers_preserve_duplicate_ids() -> None:
    """Duplicate IDs appear once per entry in the dict and text views."""
    entries = [
        _entry("DUP-1", function="check_b"),
        _entry("DUP-1", function="check_a"),
    ]
    payload = catalog_as_dicts(entries)
    assert [item["test_id"] for item in payload] == ["DUP-1", "DUP-1"]
    text_lines = render_text(entries).splitlines()
    assert len(text_lines) == len(entries) + 2
    assert sum(1 for line in text_lines if "DUP-1" in line) == 2

"""Tests for the machine-readable check catalog (ROADMAP item 162)."""

from __future__ import annotations

import json

import pytest

from auditless import cli
from auditless.check_catalog import (
    REMEDIATION_DOCS_URL,
    SEVERITIES,
    CheckCatalogEntry,
    catalog_as_dicts,
    check_catalog,
    find_checks,
    render_detail,
    render_text,
)
from auditless.remediations import REMEDIATIONS
from auditless.test_ids import CHECK_TEST_IDS


def _by_function() -> dict[str, CheckCatalogEntry]:
    """Catalog indexed by check function name."""
    return {entry.function: entry for entry in check_catalog()}


def test_catalog_covers_every_registered_check_once() -> None:
    """No registry entry is missing, duplicated or invented."""
    entries = check_catalog()
    assert len(entries) == len(CHECK_TEST_IDS)
    assert {entry.function for entry in entries} == set(CHECK_TEST_IDS)
    assert entries == sorted(entries, key=lambda entry: (entry.test_id, entry.function))


def test_catalog_fields_are_complete_and_typed() -> None:
    """Inventory consumers get non-empty metadata for every check."""
    for entry in check_catalog():
        assert entry.test_id == CHECK_TEST_IDS[entry.function]
        assert entry.test_id
        assert entry.title
        assert entry.description
        assert entry.category
        assert entry.severity in SEVERITIES
        for link in entry.remediations:
            assert link.id
            assert link.title
            assert link.risk in {"safe", "service"}


def test_categories_and_severities_are_derived_from_live_checks() -> None:
    """Representative checks report their real category and max verdict."""
    catalog = _by_function()
    assert catalog["check_disk_usage"].category == "Storage"
    assert catalog["check_ssh_config"].category == "SSH"
    assert catalog["check_process_accounting"].category == "Accounting"
    assert catalog["check_auditd_service"].severity == "fail"
    assert catalog["check_time_sync"].severity == "warn"


def test_remediation_links_match_the_live_catalog() -> None:
    """Each check points at exactly the fixes that target its test ID."""
    catalog = _by_function()
    ssh_links = catalog["check_ssh_config"].remediations
    assert [link.id for link in ssh_links] == [
        "ssh-password-auth",
        "ssh-root-login",
    ]
    assert catalog["check_disk_usage"].remediations == ()
    for test_id in CHECK_TEST_IDS.values():
        expected = sorted(
            entry.id for entry in REMEDIATIONS if test_id in entry.test_ids
        )
        for entry in check_catalog():
            if entry.test_id != test_id:
                continue
            assert [link.id for link in entry.remediations] == expected


def test_catalog_dicts_are_json_ready_and_deterministic() -> None:
    """The serialisable view carries stable keys and remediation docs."""
    payload = catalog_as_dicts()
    assert payload == catalog_as_dicts()
    by_check = {item["check"]: item for item in payload}
    ssh = by_check["check_ssh_config"]
    assert ssh["test_id"] == "SSH-7408"
    assert ssh["title"] == "SSH config"
    assert ssh["description"] == "SSH config"
    assert ssh["severity"] == "warn"
    assert ssh["remediations"] == [
        {
            "id": "ssh-password-auth",
            "title": "Disable SSH password authentication",
            "risk": "service",
            "docs_url": REMEDIATION_DOCS_URL,
        },
        {
            "id": "ssh-root-login",
            "title": "Disable SSH root login",
            "risk": "service",
            "docs_url": REMEDIATION_DOCS_URL,
        },
    ]


def test_render_text_lists_every_check_and_columns() -> None:
    """The terminal view has one row per check and stable headers."""
    text = render_text()
    lines = text.splitlines()
    assert lines[0].startswith("TEST ID")
    assert "SEVERITY" in lines[0]
    assert "CATEGORY" in lines[0]
    assert "REMEDIATIONS" in lines[0]
    assert len(lines) == len(CHECK_TEST_IDS) + 2
    assert "SSH-7408" in text
    assert "ssh-password-auth" in text


def test_checks_list_json_cli(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless checks list --format json` emits the catalog and exits 0."""
    assert cli.main(["checks", "list", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert isinstance(payload, list)
    assert len(payload) == len(CHECK_TEST_IDS)
    assert payload[0]["test_id"] == "ACCT-5000"
    assert {"test_id", "check", "title", "category", "severity", "remediations"} <= set(
        payload[0]
    )


def test_checks_list_text_cli(capsys: pytest.CaptureFixture[str]) -> None:
    """The default text output is the aligned table."""
    assert cli.main(["checks", "list"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("TEST ID")
    assert "AUTH-9328" in out


def test_find_checks_is_case_insensitive_and_keeps_duplicates() -> None:
    """Lookup accepts any case and never hides a shared historical ID."""
    ssh = find_checks(" ssh-7408 ")
    assert [entry.function for entry in ssh] == ["check_ssh_config"]
    shared = find_checks("AUTH-9408")
    assert {entry.function for entry in shared} == {
        "check_failed_login_spike",
        "check_stale_user_accounts",
    }
    assert find_checks("NOPE-0000") == []


def test_render_detail_includes_description_and_remediation_links() -> None:
    """The detail view carries every field promised by roadmap item 165."""
    detail = render_detail(find_checks("SSH-7408"))
    assert detail.startswith("TEST ID      SSH-7408")
    assert "CHECK        check_ssh_config" in detail
    assert "CATEGORY     SSH" in detail
    assert "SEVERITY     warn" in detail
    assert "DESCRIPTION\n  SSH config" in detail
    assert (
        "- ssh-password-auth (service): Disable SSH password authentication" in detail
    )
    assert f"docs: {REMEDIATION_DOCS_URL}" in detail
    assert "REMEDIATIONS\n  none" in render_detail(find_checks("STOR-6310"))


def test_checks_show_cli(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless checks show TEST-ID` prints one check and exits 0."""
    assert cli.main(["checks", "show", "ssh-7408"]) == 0
    out = capsys.readouterr().out
    assert "TEST ID      SSH-7408" in out
    assert "check_ssh_config" in out
    assert "ssh-password-auth" in out


def test_checks_show_cli_lists_shared_test_id_blocks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A shared test ID renders every matching check instead of one."""
    assert cli.main(["checks", "show", "AUTH-9408"]) == 0
    out = capsys.readouterr().out
    assert "check_failed_login_spike" in out
    assert "check_stale_user_accounts" in out


def test_checks_show_unknown_id_exits_nonzero_with_hint(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unknown IDs fail clearly and point at the known-ID listing."""
    assert cli.main(["checks", "show", "NOPE-0000"]) == 2
    err = capsys.readouterr().err
    assert "unknown test id: NOPE-0000" in err
    assert "auditless checks list" in err


def test_checks_show_requires_an_id(capsys: pytest.CaptureFixture[str]) -> None:
    """A missing TEST-ID is CLI misuse, not a scan."""
    assert cli.main(["checks", "show"]) == 2
    assert "usage: auditless checks show" in capsys.readouterr().err


def test_checks_list_help_is_offline(capsys: pytest.CaptureFixture[str]) -> None:
    """Bare `checks` and `--help` explain the commands without a scan."""
    assert cli.main(["checks"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless checks <list|show>" in out
    assert "checks show TEST-ID" in out
    assert cli.main(["checks", "--help"]) == 0
    assert "checks list [--format text|json]" in capsys.readouterr().out


def test_checks_list_rejects_unknown_subcommand_and_format(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Misuse exits 2 with usage instead of scanning or crashing."""
    assert cli.main(["checks", "verify"]) == 2
    assert "usage: auditless checks <list|show>" in capsys.readouterr().err
    assert cli.main(["checks", "list", "--format", "yaml"]) == 2

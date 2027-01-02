"""Deterministic offline edge-case tests for auditless/remediations.py."""

from __future__ import annotations

import yaml

from auditless.remediations import (
    EXPORT_FORMATS,
    REMEDIATIONS,
    Remediation,
    dangerous_commands,
    fix_catalog,
    fix_catalog_as_dicts,
    propose_for_report,
    remediation_history,
    remediation_metrics,
    render_ansible_export,
    render_chef_export,
    render_fix_catalog_text,
    render_fix_export,
    render_puppet_export,
    render_shell_export,
    rollback_commands,
)


class _FakeStore:
    """In-memory subset of Store used by metrics/history lookups."""

    def __init__(
        self,
        audit: list[dict] | None = None,
        reports: dict[str, dict] | None = None,
    ) -> None:
        self._audit = list(audit or [])
        self._reports = dict(reports or {})

    def list_audit(self, limit: int = 1000) -> list[dict]:
        """Return the injected audit rows without touching SQLite."""
        return self._audit[:limit]

    def get_report(self, report_id: str) -> dict | None:
        """Return an injected report row when present."""
        return self._reports.get(report_id)


def _entry(
    entry_id: str,
    *,
    test_id: str = "USB-1000",
    match_item: str = "USB storage",
) -> Remediation:
    return Remediation(
        id=entry_id,
        title=f"Fix {entry_id}",
        risk="safe",
        description="Offline edge-test fixture.",
        preconditions="None.",
        test_ids=[test_id],
        match_item=match_item,
        script=["sudo -S true"],
    )


def _check(test_id: str, item: str, status: str = "warn") -> dict:
    return {"test_id": test_id, "item": item, "status": status}


def test_propose_selects_real_fixes_for_each_known_check_id() -> None:
    """Each known catalog test ID maps to the expected remediation entry."""
    report = {
        "checks": [
            _check("SSH-7408", "PasswordAuthentication is enabled", "fail"),
            _check("SSH-7408", "PermitRootLogin is enabled", "warn"),
            _check("SHLL-6202", "Shell security settings are weak", "fail"),
            _check("KERN-5820", "Kernel hardening parameters missing", "warn"),
            _check("USB-1000", "USB storage module is loaded", "fail"),
            _check("USB-1000", "USB storage is disabled", "pass"),
        ]
    }
    proposals = propose_for_report(report)
    assert [proposal["remediation_id"] for proposal in proposals] == [
        "ssh-password-auth",
        "ssh-root-login",
        "shell-timeout",
        "kernel-sysctl",
        "usb-storage",
    ]
    assert [proposal["test_id"] for proposal in proposals] == [
        "SSH-7408",
        "SSH-7408",
        "SHLL-6202",
        "KERN-5820",
        "USB-1000",
    ]
    assert all(proposal["status"] in ("warn", "fail") for proposal in proposals)


def test_propose_ignores_unknown_blank_and_missing_check_fields() -> None:
    """Unknown IDs and missing/blank check fields cannot propose a fix."""
    report = {
        "checks": [
            {},
            {"test_id": "UNKNOWN-0000", "item": "USB storage", "status": "fail"},
            {"test_id": "USB-1000", "item": "", "status": "fail"},
            {"test_id": "USB-1000", "status": "fail"},
            {"item": "USB storage", "status": "warn"},
            {"test_id": "USB-1000", "item": "USB storage", "status": "pass"},
        ]
    }
    assert propose_for_report(report) == []
    assert propose_for_report({}) == []
    assert propose_for_report({"checks": []}) == []


def test_shared_check_id_selects_fix_from_distro_specific_item_text() -> None:
    """Distro-varied finding text selects the matching fix for a shared ID."""
    report = {
        "checks": [
            _check("SSH-7408", "Debian OpenSSH: PasswordAuthentication yes", "fail"),
            _check("SSH-7408", "RHEL OpenSSH: PermitRootLogin yes", "warn"),
        ]
    }
    assert [proposal["remediation_id"] for proposal in propose_for_report(report)] == [
        "ssh-password-auth",
        "ssh-root-login",
    ]

    root_only = {
        "checks": [_check("SSH-7408", "RHEL OpenSSH: PermitRootLogin yes", "fail")]
    }
    assert [
        proposal["remediation_id"] for proposal in propose_for_report(root_only)
    ] == ["ssh-root-login"]

    case_insensitive = {
        "checks": [_check("SSH-7408", "ubuntu: passwordauthentication yes", "warn")]
    }
    assert [
        proposal["remediation_id"] for proposal in propose_for_report(case_insensitive)
    ] == ["ssh-password-auth"]

    unmatched = {"checks": [_check("SSH-7408", "Unrelated finding text", "warn")]}
    assert propose_for_report(unmatched) == []


def test_empty_inputs_produce_deterministic_empty_outputs() -> None:
    """Empty catalogs, reports and guards render without special cases."""
    assert dangerous_commands([]) == []
    assert rollback_commands({}) == []
    assert fix_catalog([]) == []
    assert fix_catalog_as_dicts([]) == []
    assert propose_for_report({"checks": []}) == []

    shell = render_shell_export([])
    assert shell.startswith("#!/bin/sh")
    assert "# --- " not in shell
    assert render_shell_export([]) == shell

    playbook = yaml.safe_load(render_ansible_export([]))
    assert playbook[0]["tasks"] == []

    puppet = render_puppet_export([])
    assert "class auditless_fixes {" in puppet
    assert "exec {" not in puppet

    chef = render_chef_export([])
    assert "execute '" not in chef

    for fmt in EXPORT_FORMATS:
        assert render_fix_export([], fmt) == render_fix_export([], fmt)
    assert render_fix_export([], "sh") == shell
    assert render_fix_export([], "ansible") == render_ansible_export([])
    assert render_fix_export([], "puppet") == puppet
    assert render_fix_export([], "chef") == chef


def test_metrics_empty_store_reports_zeroed_sorted_catalog() -> None:
    """An empty audit trail still lists every catalog fix in stable order."""
    metrics = remediation_metrics(_FakeStore())
    assert metrics["audit_records"] == 0
    rows = metrics["by_remediation"]
    assert [row["remediation_id"] for row in rows] == sorted(
        entry.id for entry in REMEDIATIONS
    )
    for row in rows:
        assert row["proposed"] == 0
        assert row["approved"] == 0
        assert row["applied"] == 0
        assert row["preflight_failed"] == 0
        assert row["verification_succeeded"] == 0
        assert row["verification_failed"] == 0
        assert row["verification_pending"] == 0
        assert row["success_rate"] is None
        assert row["mttr_seconds"] is None
    assert metrics["totals"] == {
        "proposed": 0,
        "approved": 0,
        "applied": 0,
        "preflight_failed": 0,
        "verification_succeeded": 0,
        "verification_failed": 0,
        "verification_pending": 0,
        "success_rate": None,
        "mttr_seconds": None,
    }
    assert remediation_metrics(_FakeStore()) == metrics


def test_metrics_orders_unknown_ids_and_ignores_malformed_rows() -> None:
    """Unknown remediation IDs sort deterministically and blank rows are ignored."""
    audit = [
        {
            "id": 5,
            "action": "remediation.propose",
            "target_id": "p-z",
            "detail": "zzz-unknown",
            "ts": 1.0,
        },
        {
            "id": 4,
            "action": "remediation.propose",
            "target_id": "p-a",
            "detail": "aaa-unknown",
            "ts": 1.0,
        },
        {
            "id": 3,
            "action": "remediation.propose",
            "target_id": "p-blank",
            "detail": "",
            "ts": 1.0,
        },
        {
            "id": 2,
            "action": "unrelated.action",
            "target_id": "x",
            "detail": "usb-storage",
            "ts": 1.0,
        },
        {
            "id": 1,
            "action": "remediation.propose",
            "target_id": "p-usb",
            "detail": "usb-storage",
            "ts": 1.0,
        },
    ]
    metrics = remediation_metrics(_FakeStore(audit))
    rows = {row["remediation_id"]: row for row in metrics["by_remediation"]}
    ids = [row["remediation_id"] for row in metrics["by_remediation"]]
    assert ids == sorted(ids)
    assert rows["aaa-unknown"]["title"] == "aaa-unknown"
    assert rows["aaa-unknown"]["test_ids"] == []
    assert rows["zzz-unknown"]["title"] == "zzz-unknown"
    assert rows["zzz-unknown"]["proposed"] == 1
    assert rows["usb-storage"]["title"] == "Disable USB storage via modprobe"
    assert rows["usb-storage"]["test_ids"] == ["USB-1000"]
    assert rows["usb-storage"]["proposed"] == 1
    assert metrics["audit_records"] == len(audit)
    assert metrics["totals"]["proposed"] == 3


def test_history_empty_unknown_and_stable_tie_ordering() -> None:
    """History handles empty stores, unknown fixes and equal timestamps."""
    assert remediation_history(_FakeStore(), "host-1") == []

    audit = [
        {
            "id": 7,
            "action": "remediation.propose",
            "target_id": "p-c",
            "detail": "missing-fix",
            "actor": "alice",
            "ts": 50.0,
        },
        {
            "id": 6,
            "action": "remediation.host",
            "target_id": "p-c",
            "detail": "host-1",
            "actor": "alice",
            "ts": 50.0,
        },
        {
            "id": 5,
            "action": "remediation.propose",
            "target_id": "p-b",
            "detail": "usb-storage",
            "actor": "bob",
            "ts": 50.0,
        },
        {
            "id": 4,
            "action": "remediation.host",
            "target_id": "p-b",
            "detail": "host-1",
            "actor": "bob",
            "ts": 50.0,
        },
        {
            "id": 3,
            "action": "remediation.propose",
            "target_id": "p-a",
            "detail": "",
            "actor": "carol",
            "ts": 50.0,
        },
        {
            "id": 2,
            "action": "remediation.host",
            "target_id": "p-a",
            "detail": "host-1",
            "actor": "carol",
            "ts": 50.0,
        },
        {
            "id": 1,
            "action": "remediation.propose",
            "target_id": "",
            "detail": "usb-storage",
            "actor": "dave",
            "ts": 99.0,
        },
    ]
    history = remediation_history(_FakeStore(audit), "host-1")
    assert [row["proposal_id"] for row in history] == ["p-a", "p-b", "p-c"]
    by_id = {row["proposal_id"]: row for row in history}
    unknown = by_id["p-c"]
    assert unknown["remediation_id"] == "missing-fix"
    assert unknown["title"] == "missing-fix"
    assert unknown["risk"] == ""
    assert unknown["test_ids"] == []
    assert unknown["report_id"] == ""
    assert unknown["before_index"] is None
    assert unknown["after_index"] is None
    assert unknown["delta"] is None
    assert unknown["status"] == "proposed"
    blank = by_id["p-a"]
    assert blank["remediation_id"] == ""
    assert blank["title"] == ""
    assert blank["risk"] == ""
    assert blank["test_ids"] == []
    usb = by_id["p-b"]
    assert usb["title"] == "Disable USB storage via modprobe"
    assert usb["risk"] == "safe"
    assert usb["test_ids"] == ["USB-1000"]
    assert remediation_history(_FakeStore(list(reversed(audit))), "host-1") == history
    assert remediation_history(_FakeStore(audit), "other-host") == []
    assert remediation_history(_FakeStore(audit), "host-1", limit=0) == history[:1]


def test_catalog_ordering_is_deterministic_regardless_of_input_order() -> None:
    """Catalog views sort by id without mutating the caller's entries."""
    entries = [_entry("zeta"), _entry("alpha"), _entry("middle")]
    original = list(entries)
    assert [entry.id for entry in fix_catalog(entries)] == [
        "alpha",
        "middle",
        "zeta",
    ]
    assert entries == original
    assert [item["id"] for item in fix_catalog_as_dicts(entries)] == [
        "alpha",
        "middle",
        "zeta",
    ]
    forward = render_fix_catalog_text(entries)
    assert forward == render_fix_catalog_text(list(reversed(entries)))
    assert [line.split()[0] for line in forward.splitlines()[2:]] == [
        "alpha",
        "middle",
        "zeta",
    ]
    assert render_fix_catalog_text() == render_fix_catalog_text()
    assert [
        line.split()[0] for line in render_fix_catalog_text().splitlines()[2:]
    ] == sorted(entry.id for entry in REMEDIATIONS)


def test_guard_and_rollback_ordering_is_deterministic() -> None:
    """Guard labels and rollback paths are sorted and deduplicated."""
    assert dangerous_commands(
        [
            "sudo rm -rf /tmp/a",
            "sudo mkfs.ext4 /dev/sdb1",
            "sudo rm -r /tmp/b",
        ]
    ) == ["filesystem format", "recursive delete"]

    commands = rollback_commands({"z.conf": None, "a.conf": "data"})
    assert commands == rollback_commands({"a.conf": "data", "z.conf": None})
    assert "a.conf" in commands[0]
    assert "z.conf" in commands[1]

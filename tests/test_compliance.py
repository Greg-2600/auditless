"""Tests for test-ID registry completeness and CIS compliance scoring."""

import pytest

from auditless.client import ApiError
from auditless.compliance import (
    BENCHMARK,
    FRAMEWORKS,
    TEST_CIS,
    UNMAPPED_REASONS,
    compliance_evidence,
    compliance_summary,
    compliance_trend,
    framework_by_ref,
    framework_catalog,
    waiver_status,
)
from auditless.test_ids import CHECK_TEST_IDS


def test_every_registry_id_has_compliance_stance():
    """No check silently falls through: mapped or explicitly unmapped."""
    uncovered = [
        tid
        for tid in set(CHECK_TEST_IDS.values())
        if tid not in TEST_CIS and tid not in UNMAPPED_REASONS
    ]
    assert not uncovered, f"IDs without a compliance stance: {uncovered}"


def test_mapping_references_known_controls():
    """Every mapped control has a title (no dangling references)."""
    from auditless.compliance import CONTROL_TITLES

    dangling = {
        control
        for mappings in TEST_CIS.values()
        for control, _ in mappings
        if control not in CONTROL_TITLES
    }
    assert not dangling, f"controls without titles: {dangling}"


def _report(*statuses):
    return {
        "summary": {"hardening_index": 80},
        "checks": [
            {
                "test_id": tid,
                "item": f"item-{tid}",
                "category": "C",
                "status": status,
                "details": "",
                "recommendation": "",
            }
            for tid, status in statuses
        ],
    }


def test_compliance_scoring_math():
    summary = compliance_summary(
        _report(("BOOT-5122", "pass"), ("USB-1000", "fail"), ("STOR-6310", "pass"))
    )
    assert summary["benchmark"] == BENCHMARK
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["1.4.1"]["status"] == "pass"
    assert by_control["1.4.1"]["score"] == 100
    assert by_control["1.1.23"]["status"] == "fail"
    assert by_control["1.1.23"]["score"] == 0
    # Worst contributing check wins; coverage counts the unmapped check.
    assert summary["coverage"] == {"mapped_checks": 2, "total_checks": 3, "percent": 67}
    assert [e["test_id"] for e in summary["extended"]] == ["STOR-6310"]
    assert summary["overall_score"] == 50


def test_compliance_warn_halves_control():
    summary = compliance_summary(_report(("SSH-7408", "warn")))
    assert summary["controls"][0]["score"] == 50
    assert summary["overall_score"] == 50


def test_compliance_controls_link_failed_checks_to_matching_fixes():
    """Failed/warn checks link to the exact fixes propose/approve can run."""
    report = {
        "summary": {"hardening_index": 50},
        "checks": [
            {
                "test_id": "SSH-7408",
                "item": "PasswordAuthentication",
                "status": "fail",
                "recommendation": "",
            },
            {
                "test_id": "SSH-7408",
                "item": "PermitRootLogin",
                "status": "warn",
                "recommendation": "",
            },
            {
                "test_id": "USB-1000",
                "item": "USB storage",
                "status": "pass",
                "recommendation": "",
            },
            {
                "test_id": "KERN-5820",
                "item": "Kernel hardening",
                "status": "fail",
                "recommendation": "",
            },
        ],
    }
    summary = compliance_summary(report, "cis-ubuntu22")
    by_control = {control["control"]: control for control in summary["controls"]}
    ssh_fixes = by_control["5.2"]["remediations"]
    assert [fix["id"] for fix in ssh_fixes] == [
        "ssh-password-auth",
        "ssh-root-login",
    ]
    assert ssh_fixes[0] == {
        "id": "ssh-password-auth",
        "title": "Disable SSH password authentication",
        "risk": "service",
        "risk_badges": ["service"],
        "test_id": "SSH-7408",
        "item": "PasswordAuthentication",
        "status": "fail",
        "approval": "operator",
        "requires_confirmation": False,
    }
    assert [fix["id"] for fix in by_control["3.2"]["remediations"]] == ["kernel-sysctl"]
    # Passing checks and fixed controls never advertise a fix.
    assert by_control["1.1.23"]["status"] == "pass"
    assert by_control["1.1.23"]["remediations"] == []
    evidence = compliance_evidence(report, "cis-ubuntu22")
    ev_ssh = next(
        control for control in evidence["controls"] if control["control"] == "5.2"
    )
    assert ev_ssh["remediations"] == ssh_fixes


def test_compliance_evidence_traces_control_verdicts():
    """Every control carries the detail that proved each contributing check."""
    report = {
        "checks": [
            {
                "test_id": "BOOT-5122",
                "item": "Bootloader password",
                "status": "pass",
                "details": "grub password set on 10.1.2.3",
            },
            {
                "test_id": "SSH-7408",
                "item": "SSH password authentication",
                "status": "fail",
                "details": "invalid user alice from 192.0.2.10 port 22",
            },
            {
                "test_id": "STOR-6310",
                "item": "Disk capacity",
                "status": "pass",
                "details": "disk usage 12%",
            },
        ]
    }
    evidence = compliance_evidence(report, "cis-ubuntu22")
    assert evidence["framework"] == "cis-ubuntu22"
    assert evidence["overall_score"] == 50
    assert [e["test_id"] for e in evidence["extended"]] == ["STOR-6310"]
    by_control = {c["control"]: c for c in evidence["controls"]}
    assert by_control["1.4.1"]["evidence"] == [
        {
            "test_id": "BOOT-5122",
            "item": "Bootloader password",
            "status": "pass",
            "detail": "grub password set on 10.1.2.3",
        }
    ]
    assert by_control["5.2"]["status"] == "fail"
    assert by_control["5.2"]["evidence"][0]["detail"].startswith("invalid user")


def test_compliance_evidence_redacts_identifiers():
    """The same ips/users policy as report redaction applies to evidence."""
    report = {
        "checks": [
            {
                "test_id": "SSH-7408",
                "item": "SSH password authentication",
                "status": "fail",
                "details": "invalid user alice from 192.0.2.10 port 22",
            }
        ]
    }
    evidence = compliance_evidence(report, redact=["ips", "users"])
    assert evidence["redaction"] == ["ips", "users"]
    detail = evidence["controls"][0]["evidence"][0]["detail"]
    assert "alice" not in detail
    assert "192.0.2.10" not in detail
    assert "[REDACTED-USER]" in detail
    assert "[REDACTED-IP]" in detail


def test_compliance_evidence_redacts_hostnames():
    report = {
        "system": {"hostname": "prod-db-01.example.com"},
        "checks": [
            {
                "test_id": "SSH-7408",
                "item": "SSH password authentication",
                "status": "fail",
                "details": "prod-db-01.example.com allows password login",
            }
        ],
    }
    evidence = compliance_evidence(report, redact=["hosts"])
    assert evidence["redaction"] == ["hosts"]
    detail = evidence["controls"][0]["evidence"][0]["detail"]
    assert "prod-db-01.example.com" not in detail
    assert "[REDACTED-HOST]" in detail


def test_compliance_evidence_rejects_unknown_redaction():
    with pytest.raises(ValueError, match="unknown redaction kind"):
        compliance_evidence({"checks": []}, "cis-ubuntu22", redact=["hostnames"])


def test_compliance_evidence_defaults_missing_details_to_empty():
    report = {
        "checks": [{"test_id": "BOOT-5122", "item": "Bootloader", "status": "pass"}]
    }
    evidence = compliance_evidence(report)
    assert evidence["controls"][0]["evidence"][0]["detail"] == ""


def test_compliance_empty_report():
    summary = compliance_summary({"summary": {}, "checks": []})
    assert summary["overall_score"] == 0
    assert summary["controls"] == []
    assert summary["coverage"]["percent"] == 0


def test_compliance_trend_orders_points_and_diffs_sections():
    """Trend points are oldest-first and deltas compare window ends."""
    entries = [
        {
            "report_id": "new",
            "created_at": 300.0,
            "report": _report(("BOOT-5122", "pass"), ("SSH-7408", "pass")),
        },
        {
            "report_id": "mid",
            "created_at": 200.0,
            "report": _report(("BOOT-5122", "pass"), ("SSH-7408", "fail")),
        },
        {
            "report_id": "old",
            "created_at": 100.0,
            "report": _report(("BOOT-5122", "fail"), ("SSH-7408", "fail")),
        },
    ]
    trend = compliance_trend(entries, "cis-ubuntu22")
    assert [point["report_id"] for point in trend["points"]] == ["old", "mid", "new"]
    assert [point["overall_score"] for point in trend["points"]] == [0, 50, 100]
    assert trend["framework"] == "cis-ubuntu22"
    assert trend["delta"]["overall"] == 100
    assert trend["delta"]["sections"] == {"1": 100, "5": 100}
    assert trend["section_titles"]["1"] == "Initial Setup"
    assert trend["section_titles"]["5"] == ("Access, Authentication and Authorization")


def test_compliance_trend_limit_and_single_point():
    """Only the newest entries are scored, and one point has no delta."""
    entries = [
        {"report_id": str(i), "created_at": float(i), "report": _report()}
        for i in range(3)
    ]
    limited = compliance_trend(entries, limit=2)
    assert [point["report_id"] for point in limited["points"]] == ["1", "0"]
    assert limited["delta"] == {
        "overall": 0,
        "sections": {},
    }
    single = compliance_trend(entries[:1], limit=1)
    assert single["delta"] == {"overall": None, "sections": {}}
    empty = compliance_trend([])
    assert empty["points"] == []
    assert empty["delta"] == {"overall": None, "sections": {}}
    with pytest.raises(ValueError):
        compliance_trend(entries, limit=0)


def test_detect_framework():
    from auditless.compliance import detect_framework

    assert detect_framework("Ubuntu 22.04.5 LTS") == "cis-ubuntu22"
    assert detect_framework("Ubuntu 24.04.1 LTS") == "cis-ubuntu24"
    assert detect_framework("Ubuntu noble") == "cis-ubuntu24"
    assert detect_framework("Debian GNU/Linux 12 (bookworm)") == "cis-debian12"
    assert detect_framework("Debian GNU/Linux 13 (trixie)") == "cis-debian13"
    assert detect_framework("Debian GNU/Linux 13.1") == "cis-debian13"
    assert detect_framework("Debian trixie/sid") == "cis-debian13"
    assert detect_framework("Red Hat Enterprise Linux 9.4") == "cis-rhel9"
    assert detect_framework("Rocky Linux 9.3") == "cis-rocky9"
    assert detect_framework("CentOS Stream 9") == "cis-rhel9"
    assert detect_framework("AlmaLinux 9.4") == "cis-almalinux9"
    assert detect_framework("AlmaLinux OS 9.4") == "cis-almalinux9"
    assert detect_framework("Oracle Linux Server 9.4") == "cis-rhel9"
    assert detect_framework("") == "cis-ubuntu22"
    assert detect_framework("Something Else 1.0") == "cis-ubuntu22"


def test_auto_detection_records_match():
    summary = compliance_summary(
        {
            "system": {"os": "Debian GNU/Linux 12 (bookworm)"},
            "summary": {},
            "checks": [],
        }
    )
    assert summary["detection"] == {
        "mode": "auto",
        "os": "Debian GNU/Linux 12 (bookworm)",
        "framework": "cis-debian12",
        "matched": True,
        "fallback": False,
        "reason": "",
    }


def test_auto_detection_marks_unknown_distro_fallback():
    summary = compliance_summary(
        {"system": {"os": "Something Else 1.0"}, "summary": {}, "checks": []}
    )
    assert summary["framework"] == "cis-ubuntu22"
    detection = summary["detection"]
    assert detection["mode"] == "auto"
    assert detection["matched"] is False
    assert detection["fallback"] is True
    assert "fell back to cis-ubuntu22" in detection["reason"]


def test_auto_detection_marks_empty_os_fallback():
    summary = compliance_summary({"summary": {}, "checks": []})
    assert summary["framework"] == "cis-ubuntu22"
    assert summary["detection"]["fallback"] is True
    assert summary["detection"]["os"] == ""


def test_explicit_framework_records_mode():
    summary = compliance_summary({"summary": {}, "checks": []}, "pci-dss4")
    assert summary["detection"] == {
        "mode": "explicit",
        "os": "",
        "framework": "pci-dss4",
        "matched": True,
        "fallback": False,
        "reason": "",
    }


def test_frameworks_all_registered():
    from auditless.compliance import FRAMEWORKS

    assert set(FRAMEWORKS) == {
        "cis-ubuntu22",
        "cis-ubuntu24",
        "cis-debian12",
        "cis-debian13",
        "cis-rhel9",
        "cis-rocky9",
        "cis-almalinux9",
        "pci-dss4",
        "soc2-cc7",
        "iso27001",
        "hipaa",
    }
    for fw in FRAMEWORKS.values():
        assert fw.title and fw.version and fw.sections and fw.titles


def test_framework_catalog_pins_versions_and_is_deterministic():
    """The catalog is sorted by id and mirrors live mapping metadata."""
    catalog = framework_catalog()
    assert [entry["id"] for entry in catalog] == sorted(FRAMEWORKS)
    assert catalog == framework_catalog()
    by_id = {entry["id"]: entry for entry in catalog}
    assert by_id["cis-ubuntu22"]["version"] == "v2.0.0"
    assert by_id["cis-ubuntu22"]["benchmark"].endswith("v2.0.0")
    assert by_id["cis-ubuntu22"]["ref"] == "cis-ubuntu22@v2.0.0"
    assert by_id["cis-ubuntu24"]["version"] == "v1.0.0"
    assert by_id["cis-ubuntu24"]["benchmark"].endswith("v1.0.0")
    assert by_id["cis-rocky9"]["version"] == "v3.0.1"
    assert by_id["cis-almalinux9"]["version"] == "v3.0.1"
    assert by_id["pci-dss4"]["version"] == "v4.0"
    assert by_id["soc2-cc7"]["version"] == "2017"
    assert by_id["soc2-cc7"]["ref"] == "soc2-cc7@2017"
    assert by_id["iso27001"]["version"] == "2022"
    assert by_id["iso27001"]["ref"] == "iso27001@2022"
    assert by_id["hipaa"]["version"] == "2013"
    assert by_id["hipaa"]["ref"] == "hipaa@2013"
    for entry in catalog:
        assert entry["controls"] >= 1
        assert entry["ref"] == f"{entry['id']}@{entry['version']}"
        assert entry["deprecated"] is False
        assert entry["superseded_by"] is None
        assert entry["mapped_checks"] == len(FRAMEWORKS[entry["id"]].mapping)
        assert entry["unmapped_checks"] == len(FRAMEWORKS[entry["id"]].unmapped)


def test_framework_version_pinning_resolves_exact_refs() -> None:
    """``id@version`` pins a mapping; a mismatched version is rejected."""
    assert framework_by_ref("cis-ubuntu22") is FRAMEWORKS["cis-ubuntu22"]
    assert framework_by_ref("cis-ubuntu22@v2.0.0") is FRAMEWORKS["cis-ubuntu22"]
    with pytest.raises(ValueError, match="unknown framework"):
        framework_by_ref("cis-ubuntu22@v3.0.0")
    with pytest.raises(ValueError, match="unknown framework"):
        framework_by_ref("cis-ubuntu22@")
    refs = [entry["ref"] for entry in framework_catalog()]
    assert len(refs) == len(set(refs))


def test_deprecated_framework_is_surfaced_without_removal(monkeypatch) -> None:
    """Historical frameworks stay scorable but carry deprecation metadata."""
    from dataclasses import replace

    old = replace(
        FRAMEWORKS["cis-ubuntu22"],
        deprecated=True,
        superseded_by="cis-ubuntu24",
    )
    monkeypatch.setitem(FRAMEWORKS, "cis-ubuntu22", old)
    report = _report(("BOOT-5122", "pass"))
    summary = compliance_summary(report, "cis-ubuntu22@v2.0.0")
    assert summary["framework"] == "cis-ubuntu22"
    assert summary["framework_ref"] == "cis-ubuntu22@v2.0.0"
    assert summary["deprecated"] is True
    assert summary["superseded_by"] == "cis-ubuntu24"
    assert summary["overall_score"] == 100

    catalog = next(e for e in framework_catalog() if e["id"] == "cis-ubuntu22")
    assert catalog["deprecated"] is True
    assert catalog["superseded_by"] == "cis-ubuntu24"


def test_debian13_framework_is_a_documented_delta_from_debian12():
    """Debian 13 reuses control IDs but names its own services and version."""
    from auditless.compliance import FRAMEWORKS

    debian12 = FRAMEWORKS["cis-debian12"]
    debian13 = FRAMEWORKS["cis-debian13"]
    assert debian13.mapping == debian12.mapping
    assert debian13.unmapped == debian12.unmapped
    assert debian13.version == "v1.0.0"
    assert "13" in debian13.title and "12" in debian12.title
    assert "timesyncd" in debian13.titles["2.2"]
    assert debian13.titles["2.2"] != debian12.titles["2.2"]
    assert "nftables" in debian13.titles["3.4"]
    assert "iptables" not in debian13.titles["3.4"]


def test_debian13_auto_detection_and_scoring():
    report = {
        "system": {"os": "Debian GNU/Linux 13 (trixie)"},
        "summary": {},
        "checks": [
            {
                "test_id": "SSH-7408",
                "item": "SSH",
                "status": "pass",
                "recommendation": "",
            },
        ],
    }
    summary = compliance_summary(report)
    assert summary["framework"] == "cis-debian13"
    assert summary["detection"]["matched"] is True
    assert summary["detection"]["fallback"] is False
    assert "Debian Linux 13" in summary["benchmark"]
    assert summary["coverage"]["mapped_checks"] == 1
    ssh = next(c for c in summary["controls"] if c["control"] == "5.2")
    assert ssh["status"] == "pass"
    explicit = compliance_summary(report, "cis-debian13")
    assert explicit["framework"] == "cis-debian13"
    assert explicit["controls"] == summary["controls"]


def test_ubuntu24_is_a_section_level_delta_from_ubuntu22():
    """Ubuntu 24.04 reuses 22.04 coverage but pins its own title/version."""
    from auditless.compliance import FRAMEWORKS, _to_sections

    ubuntu22 = FRAMEWORKS["cis-ubuntu22"]
    ubuntu24 = FRAMEWORKS["cis-ubuntu24"]
    assert ubuntu24.title == "CIS Ubuntu Linux 24.04 LTS Benchmark"
    assert ubuntu24.version == "v1.0.0"
    assert ubuntu24.mapping == _to_sections(TEST_CIS)
    assert ubuntu24.sections == ubuntu22.sections
    assert ubuntu24.unmapped == ubuntu22.unmapped
    assert set(ubuntu24.mapping) == set(TEST_CIS)
    assert {
        level for mappings in ubuntu24.mapping.values() for _control, level in mappings
    } == {"partial"}
    assert "timesyncd" in ubuntu24.titles["2"]
    assert "nftables" in ubuntu24.titles["3"]


def test_ubuntu24_auto_detection_and_scoring():
    for os_string in ("Ubuntu 24.04.1 LTS", "Ubuntu noble"):
        report = {
            "system": {"os": os_string},
            "summary": {},
            "checks": [
                {
                    "test_id": "SSH-7408",
                    "item": "SSH",
                    "status": "pass",
                    "recommendation": "",
                },
            ],
        }
        summary = compliance_summary(report)
        assert summary["framework"] == "cis-ubuntu24"
        assert summary["detection"]["matched"] is True
        assert summary["detection"]["fallback"] is False
        assert summary["coverage"]["mapped_checks"] == 1
        ssh = next(c for c in summary["controls"] if c["control"] == "5")
        assert ssh["status"] == "pass"
        explicit = compliance_summary(report, "cis-ubuntu24")
        assert explicit["framework"] == "cis-ubuntu24"
        assert explicit["controls"] == summary["controls"]


def test_rocky_and_alma_reuse_rhel_control_numbering():
    """Rocky/Alma pin their own benchmark titles but reuse the RHEL 9 map."""
    from auditless.compliance import FRAMEWORKS

    rhel = FRAMEWORKS["cis-rhel9"]
    for framework_id, title in (
        ("cis-rocky9", "CIS Rocky Linux 9 Benchmark"),
        ("cis-almalinux9", "CIS AlmaLinux OS 9 Benchmark"),
    ):
        framework = FRAMEWORKS[framework_id]
        assert framework.title == title
        assert framework.version == "v3.0.1"
        assert framework.mapping == rhel.mapping
        assert framework.sections == rhel.sections
        assert framework.titles == rhel.titles
        assert framework.unmapped == rhel.unmapped


def test_rocky_and_alma_auto_detection_and_scoring():
    for os_string, framework_id in (
        ("Rocky Linux 9.3", "cis-rocky9"),
        ("AlmaLinux OS 9.4", "cis-almalinux9"),
    ):
        report = {
            "system": {"os": os_string},
            "summary": {},
            "checks": [
                {
                    "test_id": "SSH-7408",
                    "item": "SSH",
                    "status": "pass",
                    "recommendation": "",
                },
            ],
        }
        summary = compliance_summary(report)
        assert summary["framework"] == framework_id
        assert summary["detection"]["matched"] is True
        assert summary["detection"]["fallback"] is False
        assert summary["coverage"]["mapped_checks"] == 1
        ssh = next(c for c in summary["controls"] if c["control"] == "5")
        assert ssh["status"] == "pass"
        explicit = compliance_summary(report, framework_id)
        assert explicit["framework"] == framework_id
        assert explicit["controls"] == summary["controls"]


def test_pci_scoring_and_auto_detection():
    report = {
        "system": {"os": "Debian GNU/Linux 12"},
        "summary": {"hardening_index": 70},
        "checks": [
            {
                "test_id": "FIRE-4512",
                "item": "Firewall",
                "category": "N",
                "status": "pass",
                "details": "",
                "recommendation": "",
            },
            {
                "test_id": "TIME-3104",
                "item": "Clock",
                "category": "N",
                "status": "fail",
                "details": "",
                "recommendation": "",
            },
        ],
    }
    auto = compliance_summary(report)
    assert auto["framework"] == "cis-debian12"
    pci = compliance_summary(report, "pci-dss4")
    assert pci["framework"] == "pci-dss4"
    by_control = {c["control"]: c for c in pci["controls"]}
    assert by_control["1.5"]["status"] == "pass"
    assert by_control["10.4"]["status"] == "fail"
    assert pci["coverage"]["total_checks"] == 2
    with pytest.raises(ValueError, match="unknown framework"):
        compliance_summary(report, "soc2")


def test_pci_dss4_mapping_is_conformant_and_honest():
    """Every registry ID has a PCI stance; gaps and sections are explicit."""
    from auditless.compliance import (
        PCI_COVERAGE_STATEMENT,
        PCI_CONTROL_TITLES,
        PCI_MAPPING,
        PCI_SECTION_NAMES,
        PCI_UNMAPPED,
    )

    known_ids = set(CHECK_TEST_IDS.values()) | set(TEST_CIS)
    assert set(PCI_MAPPING) <= known_ids
    assert set(CHECK_TEST_IDS.values()) <= set(PCI_MAPPING) | set(PCI_UNMAPPED)
    for mappings in PCI_MAPPING.values():
        for control, level in mappings:
            assert control in PCI_CONTROL_TITLES
            assert control.split(".")[0] in PCI_SECTION_NAMES
            assert level in ("direct", "partial")
    assert not set(PCI_MAPPING) & set(PCI_UNMAPPED)
    assert set(PCI_SECTION_NAMES) == {str(number) for number in range(1, 13)}
    mapped_sections = {
        control.split(".")[0]
        for mappings in PCI_MAPPING.values()
        for control, _level in mappings
    }
    # Focused technical requirements carry real controls; policy/at-rest
    # requirements stay explicit manual gaps instead of inflated mappings.
    assert {"1", "2", "5", "10", "11"} <= mapped_sections
    assert "3" not in mapped_sections
    assert "12" not in mapped_sections
    assert "Requirement 3" in PCI_COVERAGE_STATEMENT
    assert "requirement 12" in PCI_COVERAGE_STATEMENT
    assert set(PCI_UNMAPPED) == {
        "CPU-1620",
        "MEM-2914",
        "PROC-3612",
        "STOR-6310",
        "TOOL-5002",
        "DBS-1007",
    }


def test_pci_dss4_expansion_scores_transit_media_and_retention():
    """Expanded mappings produce verdicts under their real requirement sections."""
    report = _report(
        ("TLS-4500", "fail"),
        ("USB-1000", "pass"),
        ("PKGS-7304", "warn"),
        ("ACCT-5006", "pass"),
        ("FILE-6310", "pass"),
        ("CPU-1620", "pass"),
    )
    summary = compliance_summary(report, "pci-dss4")
    assert summary["framework"] == "pci-dss4"
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["4.2"]["status"] == "fail"
    assert by_control["9.4"]["status"] == "pass"
    assert by_control["6.3"]["status"] == "warn"
    assert by_control["10.5"]["status"] == "pass"
    assert by_control["11.5"]["status"] == "pass"
    assert summary["sections"]["4"]["section"] == (
        "Protect Cardholder Data with Strong Cryptography During Transmission"
    )
    assert summary["sections"]["9"]["section"] == (
        "Restrict Physical Access to Cardholder Data"
    )
    assert [entry["test_id"] for entry in summary["extended"]] == ["CPU-1620"]
    assert summary["coverage"] == {
        "mapped_checks": 5,
        "total_checks": 6,
        "percent": 83,
    }


def test_soc2_cc7_mapping_is_conformant_and_honest():
    """Every registry ID has a CC7 stance and every control has a title."""
    from auditless.compliance import (
        SOC2_CONTROL_TITLES,
        SOC2_MAPPING,
        SOC2_UNMAPPED,
    )

    known_ids = set(CHECK_TEST_IDS.values()) | set(TEST_CIS)
    assert set(SOC2_MAPPING) <= known_ids
    assert set(CHECK_TEST_IDS.values()) <= set(SOC2_MAPPING) | set(SOC2_UNMAPPED)
    assert "CC7.4" not in SOC2_MAPPING  # process control, no automated check
    for mappings in SOC2_MAPPING.values():
        for control, level in mappings:
            assert control in SOC2_CONTROL_TITLES
            assert level in ("direct", "partial")
    assert not set(SOC2_MAPPING) & set(SOC2_UNMAPPED)


def test_soc2_cc7_scoring_and_coverage():
    report = {
        "system": {"os": "Ubuntu 22.04"},
        "summary": {"hardening_index": 60},
        "checks": [
            {
                "test_id": "BOOT-5122",
                "item": "Bootloader",
                "status": "pass",
                "recommendation": "",
            },
            {
                "test_id": "LOGG-2154",
                "item": "Log tampering",
                "status": "fail",
                "recommendation": "",
            },
            {
                "test_id": "TOOL-5002",
                "item": "Security tools",
                "status": "pass",
                "recommendation": "",
            },
        ],
    }
    summary = compliance_summary(report, "soc2-cc7")
    assert summary["framework"] == "soc2-cc7"
    assert summary["framework_ref"] == "soc2-cc7@2017"
    assert summary["benchmark"] == ("SOC 2 Trust Services Criteria CC7 2017")
    assert summary["detection"]["mode"] == "explicit"
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["CC7.1"]["status"] == "pass"
    assert by_control["CC7.2"]["status"] == "fail"
    assert summary["overall_score"] == 50
    assert summary["coverage"] == {
        "mapped_checks": 2,
        "total_checks": 3,
        "percent": 67,
    }
    assert [entry["test_id"] for entry in summary["extended"]] == ["TOOL-5002"]


def test_section_for_prefers_longest_configured_prefix():
    """Letter-prefixed controls group by Annex section, not the bare letter."""
    from auditless.compliance import _section_for

    assert _section_for("A.8.15", {"A": "letter", "A.8": "technical"}) == "A.8"
    assert _section_for("9.1", {"1": "one"}) == "9"


def test_iso27001_annex_a_mapping_is_conformant_and_honest():
    """Every registry ID has an Annex A stance and every control has a title."""
    from auditless.compliance import (
        ISO_CONTROL_TITLES,
        ISO_MAPPING,
        ISO_UNMAPPED,
    )

    known_ids = set(CHECK_TEST_IDS.values()) | set(TEST_CIS)
    assert set(ISO_MAPPING) <= known_ids
    assert set(CHECK_TEST_IDS.values()) <= set(ISO_MAPPING) | set(ISO_UNMAPPED)
    for mappings in ISO_MAPPING.values():
        for control, level in mappings:
            assert control in ISO_CONTROL_TITLES
            assert control.startswith(("A.5.", "A.8."))
            assert level in ("direct", "partial")
    assert not set(ISO_MAPPING) & set(ISO_UNMAPPED)
    assert all("no ISO/IEC 27001:2022" in reason for reason in ISO_UNMAPPED.values())


def test_iso27001_annex_a_scoring_groups_lettered_sections():
    """Annex A identifiers group under A.5/A.8, not the bare letter A."""
    report = _report(
        ("AUTH-9230", "pass"),
        ("LOGG-2154", "fail"),
        ("STOR-6310", "pass"),
        ("TOOL-5002", "pass"),
        ("DBS-1000", "pass"),
    )
    summary = compliance_summary(report, "iso27001")
    assert summary["framework"] == "iso27001"
    assert summary["framework_ref"] == "iso27001@2022"
    assert summary["benchmark"] == "ISO/IEC 27001 Annex A 2022"
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["A.5.17"]["status"] == "pass"
    assert by_control["A.5.33"]["status"] == "fail"
    assert by_control["A.8.5"]["status"] == "pass"
    assert by_control["A.8.15"]["status"] == "fail"
    assert set(summary["sections"]) == {"A.5", "A.8"}
    assert summary["sections"]["A.5"]["section"] == "Organizational controls"
    assert summary["sections"]["A.8"]["section"] == "Technological controls"
    assert summary["sections"]["A.5"]["score"] == 50
    assert summary["sections"]["A.8"]["score"] == 80
    assert summary["overall_score"] == 71
    assert summary["coverage"] == {
        "mapped_checks": 5,
        "total_checks": 5,
        "percent": 100,
    }
    assert summary["extended"] == []


def test_hipaa_technical_safeguards_mapping_is_conformant_and_honest():
    """Every registry ID has a 164.312 stance and every control has a title."""
    from auditless.compliance import (
        HIPAA_CONTROL_TITLES,
        HIPAA_MAPPING,
        HIPAA_UNMAPPED,
    )

    known_ids = set(CHECK_TEST_IDS.values()) | set(TEST_CIS)
    assert set(HIPAA_MAPPING) <= known_ids
    assert set(CHECK_TEST_IDS.values()) <= set(HIPAA_MAPPING) | set(HIPAA_UNMAPPED)
    for mappings in HIPAA_MAPPING.values():
        for control, level in mappings:
            assert control in HIPAA_CONTROL_TITLES
            assert control.startswith("164.312(")
            assert level in ("direct", "partial")
    assert not set(HIPAA_MAPPING) & set(HIPAA_UNMAPPED)
    assert all(
        "no HIPAA technical safeguard" in reason for reason in HIPAA_UNMAPPED.values()
    )
    mapped_controls = {
        control for mappings in HIPAA_MAPPING.values() for control, _ in mappings
    }
    # Manual/administrative safeguard specs stay titled but unmapped.
    assert "164.312(a)(2)(ii)" in HIPAA_CONTROL_TITLES
    assert "164.312(a)(2)(iv)" in HIPAA_CONTROL_TITLES
    assert "164.312(c)(2)" in HIPAA_CONTROL_TITLES
    for gap in ("164.312(a)(2)(ii)", "164.312(a)(2)(iv)", "164.312(c)(2)"):
        assert gap not in mapped_controls


def test_hipaa_scoring_groups_parenthesized_sections():
    """45 CFR 164.312 subparts group under 164.312(a)..(e)."""
    report = _report(
        ("SSH-7408", "pass"),
        ("LOGG-2138", "fail"),
        ("STOR-6310", "pass"),
    )
    summary = compliance_summary(report, "hipaa")
    assert summary["framework"] == "hipaa"
    assert summary["framework_ref"] == "hipaa@2013"
    assert summary["benchmark"] == "HIPAA Security Rule Technical Safeguards 2013"
    assert summary["detection"]["mode"] == "explicit"
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["164.312(a)(1)"]["status"] == "pass"
    assert by_control["164.312(d)"]["status"] == "pass"
    assert by_control["164.312(e)(1)"]["status"] == "pass"
    assert by_control["164.312(b)"]["status"] == "fail"
    assert set(summary["sections"]) == {
        "164.312(a)",
        "164.312(b)",
        "164.312(d)",
        "164.312(e)",
    }
    assert summary["sections"]["164.312(a)"]["section"] == "Access Control"
    assert summary["sections"]["164.312(b)"]["section"] == "Audit Controls"
    assert summary["sections"]["164.312(b)"]["score"] == 0
    assert summary["sections"]["164.312(e)"]["section"] == "Transmission Security"
    assert summary["overall_score"] == 75
    assert summary["coverage"] == {
        "mapped_checks": 2,
        "total_checks": 3,
        "percent": 67,
    }
    assert [entry["test_id"] for entry in summary["extended"]] == ["STOR-6310"]


def test_section_for_handles_parenthesized_prefixes():
    """HIPAA-style specs group by their parenthesized parent."""
    from auditless.compliance import _section_for

    sections = {
        "164.312(a)": "Access Control",
        "164.312(b)": "Audit Controls",
    }
    assert _section_for("164.312(a)(1)", sections) == "164.312(a)"
    assert _section_for("164.312(a)(2)(iii)", sections) == "164.312(a)"
    assert _section_for("164.312(b)", sections) == "164.312(b)"


def _canned_compliance_report():
    return {
        "summary": {"hardening_index": 75},
        "checks": [
            {
                "test_id": "BOOT-5122",
                "item": "Bootloader",
                "category": "Boot",
                "status": "pass",
                "details": "grub password set on 10.1.2.3",
                "recommendation": "",
            },
            {
                "test_id": "SSH-7408",
                "item": "SSH",
                "category": "Auth",
                "status": "warn",
                "details": "invalid user alice from 192.0.2.10 port 22",
                "recommendation": "",
            },
            {
                "test_id": "STOR-6310",
                "item": "Disk",
                "category": "Storage",
                "status": "pass",
                "details": "",
                "recommendation": "",
            },
        ],
    }


def test_host_compliance_endpoint(client, monkeypatch):
    from auditless import dashboard

    def fake_run_scan(params):
        params["password"] = None
        return _canned_compliance_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("comp", "10.5.5.5", "u", auth="password")
    with pytest.raises(ApiError) as exc_info:
        client.host_compliance(host["id"])
    assert exc_info.value.status == 409  # no completed report yet
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_evidence(host["id"])
    assert exc_info.value.status == 409
    done = client.wait_for(client.start_scan(host_id=host["id"], password="x")["id"])
    assert done["status"] == "done"
    comp = client.host_compliance(host["id"])
    assert comp["benchmark"].startswith("CIS Ubuntu Linux")
    assert comp["report_id"] == done["id"]
    by_control = {c["control"]: c for c in comp["controls"]}
    assert by_control["1.4.1"]["status"] == "pass"
    assert by_control["5.2"]["status"] == "warn"
    assert comp["coverage"]["total_checks"] == 3
    assert [e["test_id"] for e in comp["extended"]] == ["STOR-6310"]
    versioned = client.compliance_v1_host(host["id"])
    assert versioned["api_version"] == "v1"
    assert versioned["report_id"] == comp["report_id"]
    assert versioned["controls"] == comp["controls"]
    assert versioned["coverage"] == comp["coverage"]
    pinned = client.compliance_v1_host(host["id"], framework="cis-ubuntu22@v2.0.0")
    assert pinned["framework_ref"] == "cis-ubuntu22@v2.0.0"
    assert pinned["controls"] == comp["controls"]
    evidence = client.compliance_v1_host_evidence(host["id"])
    assert evidence["api_version"] == "v1"
    assert evidence["host_id"] == host["id"]
    ev_by_control = {c["control"]: c for c in evidence["controls"]}
    assert ev_by_control["1.4.1"]["evidence"][0]["detail"] == (
        "grub password set on 10.1.2.3"
    )
    assert ev_by_control["1.4.1"]["remediations"] == []
    assert ev_by_control["5.2"]["remediations"] == by_control["5.2"]["remediations"]
    redacted = client.compliance_v1_host_evidence(host["id"], redact="ips,users")
    detail = redacted["controls"][0]["evidence"][0]["detail"]
    assert redacted["redaction"] == ["ips", "users"]
    assert "10.1.2.3" not in detail
    assert "[REDACTED-IP]" in detail
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_evidence(host["id"], redact="hostnames")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_evidence(host["id"], framework="soc2")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.host_compliance("missing")
    assert exc_info.value.status == 404
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host("missing")
    assert exc_info.value.status == 404
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_evidence("missing")
    assert exc_info.value.status == 404


def test_host_compliance_endpoint_surfaces_report_fixes(client):
    """Host compliance controls link failed checks to executable proposals."""
    from auditless import dashboard

    host = client.create_host("fixhost", "10.5.5.6", "u")
    report = {
        "summary": {"hardening_index": 50},
        "checks": [
            {
                "test_id": "SSH-7408",
                "item": "PasswordAuthentication",
                "category": "SSH",
                "status": "fail",
                "details": "password login enabled",
                "recommendation": "",
            }
        ],
    }
    dashboard.get_store().save_report(
        "fix-report-1", "fixhost", "u", "done", report, None, host["id"], 1.0, 2.0
    )
    comp = client.host_compliance(host["id"], framework="cis-ubuntu22")
    assert comp["report_id"] == "fix-report-1"
    ssh = next(control for control in comp["controls"] if control["control"] == "5.2")
    assert [
        (fix["id"], fix["requires_confirmation"]) for fix in ssh["remediations"]
    ] == [("ssh-password-auth", False)]
    evidence = client.compliance_v1_host_evidence(host["id"], framework="cis-ubuntu22")
    ev_ssh = next(
        control for control in evidence["controls"] if control["control"] == "5.2"
    )
    assert ev_ssh["remediations"] == ssh["remediations"]


def test_compliance_controls_catalog(client):
    catalog = client.compliance_controls()
    assert catalog["benchmark"].startswith("CIS Ubuntu Linux")
    assert catalog["framework"] == "cis-ubuntu22"
    assert "1.4.1" in catalog["controls"]
    assert catalog["mapping"]["BOOT-5122"] == [{"control": "1.4.1", "level": "direct"}]
    assert "STOR-6310" in catalog["unmapped"]
    pci = client.compliance_controls(framework="pci-dss4")
    assert pci["framework"] == "pci-dss4"
    assert "10.4" in pci["controls"]
    assert "4.2" in pci["controls"]
    assert "Requirement 3" in pci["coverage_statement"]
    assert "coverage_statement" not in catalog
    soc2 = client.compliance_controls(framework="soc2-cc7")
    assert soc2["framework"] == "soc2-cc7"
    assert "CC7.1" in soc2["controls"]
    iso = client.compliance_controls(framework="iso27001")
    assert iso["framework"] == "iso27001"
    assert "A.8.15" in iso["controls"]
    hipaa = client.compliance_controls(framework="hipaa")
    assert hipaa["framework"] == "hipaa"
    assert "164.312(b)" in hipaa["controls"]
    with pytest.raises(ApiError) as exc_info:
        client.compliance_controls(framework="soc2")
    assert exc_info.value.status == 400


def test_compliance_v1_catalog_and_controls(client):
    """The v1 namespace exposes the same catalog plus pinned metadata."""
    frameworks = client.compliance_v1_frameworks()
    assert [entry["id"] for entry in frameworks] == sorted(FRAMEWORKS)
    ubuntu = next(f for f in frameworks if f["id"] == "cis-ubuntu22")
    assert ubuntu == {
        "id": "cis-ubuntu22",
        "ref": "cis-ubuntu22@v2.0.0",
        "title": "CIS Ubuntu Linux 22.04 LTS Benchmark",
        "version": "v2.0.0",
        "benchmark": "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0",
        "deprecated": False,
        "superseded_by": None,
        "controls": len(
            {control for mappings in TEST_CIS.values() for control, _level in mappings}
        ),
        "mapped_checks": len(TEST_CIS),
        "unmapped_checks": len(UNMAPPED_REASONS),
    }
    legacy = client.compliance_controls()
    versioned = client.compliance_v1_controls()
    assert versioned["api_version"] == "v1"
    assert versioned["framework"] == legacy["framework"]
    assert versioned["framework_ref"] == "cis-ubuntu22@v2.0.0"
    assert versioned["mapping"] == legacy["mapping"]
    assert versioned["unmapped"] == legacy["unmapped"]
    assert versioned["controls"] == legacy["controls"]
    pinned = client.compliance_v1_controls(framework="cis-ubuntu22@v2.0.0")
    assert pinned["framework"] == "cis-ubuntu22"
    assert pinned["framework_ref"] == "cis-ubuntu22@v2.0.0"
    pci_controls = client.compliance_v1_controls(framework="pci-dss4")
    assert "Requirement 3" in pci_controls["coverage_statement"]
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_controls(framework="soc2")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_controls(framework="cis-ubuntu22@v9.9.9")
    assert exc_info.value.status == 400


def _waiver(**overrides):
    record = {
        "id": "w1",
        "host_id": "h1",
        "framework": "cis-ubuntu22",
        "control": "5.2",
        "reason": "Compensating control",
        "approver": "security-lead",
        "created_by": "operator",
        "created_at": 100.0,
        "expires_at": 500.0,
        "revoked_at": None,
        "revoked_by": "",
    }
    record.update(overrides)
    return record


def test_waiver_status_classification() -> None:
    assert waiver_status(_waiver(), now=200.0) == "active"
    assert waiver_status(_waiver(), now=500.0) == "expired"
    assert waiver_status(_waiver(revoked_at=150.0), now=200.0) == "revoked"
    assert waiver_status(_waiver(), now=50.0) == "active"


def test_compliance_waiver_excludes_control_from_scores() -> None:
    report = _report(("BOOT-5122", "pass"), ("SSH-7408", "fail"))
    baseline = compliance_summary(report, "cis-ubuntu22", now=200.0)
    assert baseline["overall_score"] == 50
    assert baseline["waivers_applied"] == []

    waived = compliance_summary(report, "cis-ubuntu22", waivers=[_waiver()], now=200.0)
    by_control = {c["control"]: c for c in waived["controls"]}
    assert by_control["5.2"]["waived"] is True
    assert by_control["5.2"]["status"] == "fail"
    assert by_control["5.2"]["score"] == 0
    assert by_control["5.2"]["waiver"] == {
        "id": "w1",
        "framework": "cis-ubuntu22",
        "reason": "Compensating control",
        "approver": "security-lead",
        "created_by": "operator",
        "created_at": 100.0,
        "expires_at": 500.0,
    }
    assert by_control["1.4.1"]["waived"] is False
    assert by_control["1.4.1"]["waiver"] is None
    assert waived["overall_score"] == 100
    assert waived["sections"]["5"]["waived"] == 1
    assert waived["sections"]["5"]["controls"] == 0
    assert waived["waivers_applied"] == [
        {
            "control": "5.2",
            "id": "w1",
            "framework": "cis-ubuntu22",
            "reason": "Compensating control",
            "approver": "security-lead",
            "created_by": "operator",
            "created_at": 100.0,
            "expires_at": 500.0,
        }
    ]


def test_compliance_waiver_scope_expiry_and_single_control_scoring() -> None:
    report = _report(("BOOT-5122", "pass"), ("SSH-7408", "fail"))
    # Other framework, absent controls and non-active states never apply.
    ignored = [
        _waiver(framework="pci-dss4"),
        _waiver(id="w2", revoked_at=150.0),
        _waiver(id="w4", control="3.4"),
    ]
    summary = compliance_summary(report, "cis-ubuntu22", waivers=ignored, now=200.0)
    assert summary["overall_score"] == 50
    assert summary["waivers_applied"] == []

    expired = compliance_summary(report, "cis-ubuntu22", waivers=[_waiver()], now=600.0)
    assert expired["overall_score"] == 50
    assert expired["waivers_applied"] == []

    # All controls waived leaves no score instead of inflating to 100.
    both = [
        _waiver(),
        _waiver(id="w3", control="1.4.1"),
    ]
    none_left = compliance_summary(report, "cis-ubuntu22", waivers=both, now=200.0)
    assert none_left["overall_score"] is None
    assert len(none_left["waivers_applied"]) == 2


def test_compliance_evidence_and_trend_apply_waivers() -> None:
    report = _report(("BOOT-5122", "pass"), ("SSH-7408", "fail"))
    evidence = compliance_evidence(
        report, "cis-ubuntu22", waivers=[_waiver()], now=200.0
    )
    by_control = {c["control"]: c for c in evidence["controls"]}
    assert evidence["overall_score"] == 100
    assert by_control["5.2"]["waived"] is True
    assert by_control["5.2"]["waiver"]["approver"] == "security-lead"
    assert evidence["waivers_applied"][0]["control"] == "5.2"

    entries = [
        {"report_id": "old", "created_at": 1.0, "report": report},
        {"report_id": "new", "created_at": 2.0, "report": report},
    ]
    trend = compliance_trend(
        entries, "cis-ubuntu22", limit=2, waivers=iter([_waiver()]), now=200.0
    )
    assert [p["overall_score"] for p in trend["points"]] == [100, 100]
    assert trend["delta"] == {"overall": 0, "sections": {"1": 0, "5": None}}


def test_compliance_unknown_evidence_excluded() -> None:
    """Unknown checks never decide a control (neither worst nor average)."""
    summary = compliance_summary(
        _report(("BOOT-5122", "pass"), ("BOOT-5122", "unknown"))
    )
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["1.4.1"]["status"] == "pass"
    assert by_control["1.4.1"]["score"] == 100


def test_compliance_all_unknown_control() -> None:
    """A control with only unknown evidence scores None, honestly labeled."""
    summary = compliance_summary(_report(("BOOT-5122", "unknown")))
    by_control = {c["control"]: c for c in summary["controls"]}
    assert by_control["1.4.1"]["status"] == "unknown"
    assert by_control["1.4.1"]["score"] is None
    assert summary["overall_score"] is None


def test_compliance_maps_checks_and_rolls_up_pass_fail_and_not_applicable():
    """Mapped findings roll up per control; N/A check results remain passes."""
    report = _report(
        ("BOOT-5122", "pass"),
        ("USB-1000", "fail"),
        ("STOR-6310", "pass"),
    )
    report["checks"][0]["details"] = "Boot password not applicable on this host"

    summary = compliance_summary(report)
    by_control = {control["control"]: control for control in summary["controls"]}

    assert by_control["1.4.1"]["tests"][0]["test_id"] == "BOOT-5122"
    assert (by_control["1.4.1"]["status"], by_control["1.4.1"]["score"]) == (
        "pass",
        100,
    )
    assert by_control["1.4.1"]["tests"][0]["status"] == "pass"
    assert (by_control["1.1.23"]["status"], by_control["1.1.23"]["score"]) == (
        "fail",
        0,
    )
    assert summary["overall_score"] == 50
    assert summary["coverage"] == {"mapped_checks": 2, "total_checks": 3, "percent": 67}


def test_compliance_unknown_and_missing_control_ids_are_extended():
    """Unknown IDs and absent IDs are preserved as unmapped evidence."""
    report = _report(("NOT-REGISTERED", "fail"), ("", "pass"))

    summary = compliance_summary(report)

    assert summary["controls"] == []
    assert summary["overall_score"] == 0
    assert summary["coverage"] == {"mapped_checks": 0, "total_checks": 2, "percent": 0}
    assert [entry["test_id"] for entry in summary["extended"]] == [
        "NOT-REGISTERED",
        "",
    ]


def test_compliance_empty_results_and_control_order_are_stable():
    """Empty input is zeroed, and controls sort independently of check order."""
    empty = compliance_summary({"summary": {}, "checks": []})
    assert empty["controls"] == []
    assert empty["sections"] == {}
    assert empty["overall_score"] == 0
    assert empty["coverage"] == {"mapped_checks": 0, "total_checks": 0, "percent": 0}

    report = _report(("USB-1000", "fail"), ("BOOT-5122", "pass"))
    forward = compliance_summary(report)
    reverse = compliance_summary(
        {"summary": {}, "checks": list(reversed(report["checks"]))}
    )

    expected = [control["control"] for control in forward["controls"]]
    assert expected == sorted(expected)
    assert [control["control"] for control in reverse["controls"]] == expected
    assert list(forward["sections"]) == sorted(forward["sections"])

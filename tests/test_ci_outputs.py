"""Offline tests for SARIF and JUnit CI exports (roadmap item 105)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any

import pytest

from auditless.ci_outputs import build_sarif, render_junit, render_sarif
from auditless.cli import build_parser


def _check(
    test_id: str,
    status: str,
    item: str = "A finding",
    details: str = "",
    recommendation: str = "Fix it",
    category: str = "Authentication",
) -> dict[str, Any]:
    return {
        "test_id": test_id,
        "category": category,
        "item": item,
        "status": status,
        "details": details,
        "recommendation": recommendation,
    }


def _report(checks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "scan_info": {"generated_at": "2026-12-07T00:00:00+00:00"},
        "system": {"hostname": "web-01", "os": "Ubuntu 22.04"},
        "summary": {
            "total_checks": 5,
            "passed": 1,
            "warned": 2,
            "failed": 1,
            "unknown": 1,
            "hardening_index": 70,
            "hardening_level": "FAIR",
        },
        "checks": (
            checks
            if checks is not None
            else [
                _check("AUTH-1", "fail", details="root login permitted"),
                _check("AUTH-2", "warn", details="password auth"),
                _check("AUTH-3", "pass"),
                _check("AUTH-4", "unknown", details="needs sudo"),
                _check("AUTH-1", "warn"),
            ]
        ),
    }


def test_sarif_document_shape_and_rules() -> None:
    """Rules are unique by test ID; passing checks stay catalog-only."""
    data = build_sarif(_report())
    assert data["$schema"].endswith("sarif-2.1.0.json")
    assert data["version"] == "2.1.0"

    run = data["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Auditless"
    assert driver["informationUri"].endswith("Greg-2600/auditless")
    assert [rule["id"] for rule in driver["rules"]] == [
        "AUTH-1",
        "AUTH-2",
        "AUTH-3",
        "AUTH-4",
    ]
    assert run["invocations"] == [{"executionSuccessful": True}]


def test_sarif_results_map_statuses_and_keep_details() -> None:
    """FAIL/WARN/UNKNOWN become error/warning/note; PASS is not an alert."""
    results = build_sarif(_report())["runs"][0]["results"]
    assert [result["ruleId"] for result in results] == [
        "AUTH-1",
        "AUTH-2",
        "AUTH-4",
        "AUTH-1",
    ]
    assert [result["level"] for result in results] == [
        "error",
        "warning",
        "note",
        "warning",
    ]
    assert results[0]["message"]["text"] == "A finding: root login permitted"
    assert results[0]["properties"] == {
        "hostname": "web-01",
        "category": "Authentication",
        "status": "fail",
        "recommendation": "Fix it",
    }
    assert results[0]["partialFingerprints"]["auditlessCheck/v1"] == (
        "web-01:AUTH-1:A finding"
    )
    location = results[0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == (
        "auditless/web-01.json"
    )
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "web-01"


def test_sarif_handles_missing_metadata_and_custom_checks() -> None:
    """Missing hostnames and test IDs still produce deterministic output."""
    report = {"checks": [{"item": "Custom", "status": "fail"}]}
    data = build_sarif(report)
    rule = data["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "AUDITLESS-1"
    assert (
        data["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == "auditless/unknown.json"
    )


def test_render_sarif_is_valid_json() -> None:
    """The text renderer round-trips through json.loads."""
    assert json.loads(render_sarif(_report())) == build_sarif(_report())


def test_sarif_requires_a_checks_array() -> None:
    """A report without a checks array is rejected with a clear error."""
    with pytest.raises(ValueError, match="checks array"):
        build_sarif({"system": {"hostname": "web-01"}})


def test_junit_counts_failures_and_skips() -> None:
    """The suite counts failures/skips and carries summary properties."""
    root = ET.fromstring(render_junit(_report()))
    assert root.tag == "testsuites"
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["name"] == "web-01"
    assert suite.attrib["tests"] == "5"
    assert suite.attrib["failures"] == "1"
    assert suite.attrib["errors"] == "0"
    assert suite.attrib["skipped"] == "1"

    properties = {
        prop.attrib["name"]: prop.attrib["value"]
        for prop in suite.findall("./properties/property")
    }
    assert properties == {"hardening_index": "70", "hardening_level": "FAIR"}

    cases = suite.findall("testcase")
    assert len(cases) == 5
    failure = cases[0].find("failure")
    assert failure is not None
    assert failure.attrib["message"] == "A finding: root login permitted"
    assert failure.text == "root login permitted\nFix it"

    warning_output = cases[1].find("system-out")
    assert warning_output is not None
    assert warning_output.text == "A finding: password auth\nFix it"

    assert cases[2].find("failure") is None
    assert cases[2].find("system-out") is None
    skipped = cases[3].find("skipped")
    assert skipped is not None
    assert skipped.attrib["message"] == "needs sudo"


def test_junit_requires_a_checks_array() -> None:
    """JUnit rendering shares the same report validation."""
    with pytest.raises(ValueError, match="checks array"):
        render_junit({"checks": "not-a-list"})


def test_parser_accepts_ci_formats() -> None:
    """Both CI formats are first-class --format choices."""
    parser = build_parser()
    for fmt in ("sarif", "junit"):
        args = parser.parse_args(["host", "user", "pass", "--format", fmt])
        assert args.format == fmt

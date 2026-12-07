"""CI machine-readable exports for archived scan reports.

``render_sarif`` and ``render_junit`` consume the documented JSON report
shape (``auditless --format json``) and are deterministic, offline
conversions. SARIF 2.1.0 feeds code-scanning dashboards; JUnit XML feeds
test-tab ingestion. Only actionable findings become results — ``pass``
checks are represented in the rule catalog, not as alerts.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any, cast

from . import __version__

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

# SARIF has no "unknown" level; a missing assessment is informational.
_LEVELS = {"fail": "error", "warn": "warning", "unknown": "note"}


def _checks(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the report's check objects or raise a readable error."""
    checks = report.get("checks")
    if not isinstance(checks, list):
        raise ValueError("report is missing a checks array")
    return [check for check in checks if isinstance(check, dict)]


def _hostname(report: dict[str, Any]) -> str:
    """Return the report hostname, or ``unknown`` when it is absent."""
    system = report.get("system")
    if not isinstance(system, dict):
        return "unknown"
    return str(system.get("hostname") or "").strip() or "unknown"


def _text(value: Any) -> str:
    """Normalise an optional scalar field to trimmed text."""
    return str(value).strip() if value is not None else ""


def _rule_id(check: dict[str, Any], index: int) -> str:
    """Use the canonical test ID, with a stable fallback for custom checks."""
    return _text(check.get("test_id")) or f"AUDITLESS-{index}"


def _message(check: dict[str, Any]) -> str:
    """Compose the human-readable finding message."""
    item = _text(check.get("item")) or "Auditless finding"
    details = _text(check.get("details"))
    return f"{item}: {details}" if details else item


def build_sarif(report: dict[str, Any]) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document from an archived JSON report."""
    checks = _checks(report)
    hostname = _hostname(report)
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for index, check in enumerate(checks, start=1):
        rule_id = _rule_id(check, index)
        item = _text(check.get("item")) or rule_id
        recommendation = _text(check.get("recommendation"))
        category = _text(check.get("category"))
        status = _text(check.get("status")).lower()

        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": item,
                "shortDescription": {"text": item},
                "help": {"text": recommendation or item},
                "defaultConfiguration": {"level": "warning"},
                "properties": {"category": category},
            }

        level = _LEVELS.get(status)
        if level is None:
            continue

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": _message(check)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"auditless/{hostname}.json",
                            },
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {"fullyQualifiedName": hostname, "kind": "host"}
                        ],
                    }
                ],
                "partialFingerprints": {
                    "auditlessCheck/v1": f"{hostname}:{rule_id}:{item}"
                },
                "properties": {
                    "hostname": hostname,
                    "category": category,
                    "status": status,
                    "recommendation": recommendation,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Auditless",
                        "informationUri": "https://github.com/Greg-2600/auditless",
                        "version": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }


def render_sarif(report: dict[str, Any]) -> str:
    """Render an archived JSON report as a SARIF 2.1.0 document."""
    return json.dumps(build_sarif(report), indent=2, ensure_ascii=False)


def render_junit(report: dict[str, Any]) -> str:
    """Render an archived JSON report as a JUnit XML testsuite.

    FAIL maps to ``<failure>``, WARN stays a passing test with diagnostic
    output, and UNKNOWN maps to ``<skipped>`` because it is not evidence
    of a problem.
    """
    checks = _checks(report)
    hostname = _hostname(report)
    failures = sum(_text(check.get("status")).lower() == "fail" for check in checks)
    skipped = sum(_text(check.get("status")).lower() == "unknown" for check in checks)

    root = ET.Element("testsuites", {"name": "Auditless"})
    suite = ET.SubElement(
        root,
        "testsuite",
        {
            "name": hostname,
            "tests": str(len(checks)),
            "failures": str(failures),
            "errors": "0",
            "skipped": str(skipped),
            "time": "0",
        },
    )

    summary = report.get("summary")
    if isinstance(summary, dict):
        properties = ET.SubElement(suite, "properties")
        for name in ("hardening_index", "hardening_level"):
            value = summary.get(name)
            if value is not None:
                ET.SubElement(
                    properties, "property", {"name": name, "value": str(value)}
                )

    for index, check in enumerate(checks, start=1):
        rule_id = _rule_id(check, index)
        item = _text(check.get("item")) or rule_id
        status = _text(check.get("status")).lower()
        details = _text(check.get("details"))
        recommendation = _text(check.get("recommendation"))
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": _text(check.get("category")) or "Auditless",
                "name": f"{rule_id} {item}",
                "time": "0",
            },
        )

        if status == "fail":
            failure = ET.SubElement(
                case,
                "failure",
                {"message": _message(check), "type": "fail"},
            )
            failure.text = "\n".join(part for part in (details, recommendation) if part)
        elif status == "unknown":
            ET.SubElement(
                case,
                "skipped",
                {"message": details or "check was not assessed"},
            )
        elif status == "warn":
            output = ET.SubElement(case, "system-out")
            output.text = "\n".join(
                part for part in (_message(check), recommendation) if part
            )

    ET.indent(root, space="  ")
    xml = cast(bytes, ET.tostring(root, encoding="utf-8", xml_declaration=True))
    return xml.decode("utf-8")

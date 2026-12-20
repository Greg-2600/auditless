"""Auditor-ready compliance attestation packs (ROADMAP item 78).

The pack is generated entirely offline from an archived JSON report and a
pinned framework mapping. It records the scope (host and evidence
metadata), the scoring method and limitations, the exact framework and
tool versions, the control verdicts, and SHA-256 hashes of the source
report, the live framework mapping and the control evidence. No wall-clock
timestamp is embedded, so the same report and mapping always produce
byte-identical output.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from . import __version__
from .compliance import compliance_summary, framework_by_ref
from .pdf_report import (
    BODY_SIZE,
    FONT_BOLD,
    FONT_MONO,
    SMALL_SIZE,
    _PdfDocument,
)

ATTESTATION_SCHEMA_VERSION = "1.0"

METHOD = {
    "input": (
        "Archived Auditless JSON report scored offline; no live scan, "
        "store or network access was used."
    ),
    "mapping": (
        "Each test ID maps to benchmark controls at a direct or partial "
        "level. Unmapped checks are listed as extended and excluded from "
        "the score."
    ),
    "scoring": (
        "Per control, the worst contributing status across mapped checks "
        "wins (pass=1.0, warn=0.5, fail=0; unknown is excluded). A control "
        "score is the mean contributing status score x100; the overall "
        "score is the unweighted mean of assessed control scores."
    ),
    "limitations": (
        "Best-effort mapping, not a certification. Validate critical "
        "findings against the benchmark or an assessor; this attestation "
        "only reflects the archived report."
    ),
}


def _mapping(value: Any) -> dict[str, Any]:
    """Return a mapping value or an empty mapping."""
    return value if isinstance(value, dict) else {}


def _canonical_hash(value: Any) -> str:
    """Return the SHA-256 of the canonical JSON representation of ``value``."""
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _mapping_snapshot(framework: Any) -> dict[str, Any]:
    """Return the version-pinned framework tables that produced the score."""
    return {
        "id": framework.id,
        "title": framework.title,
        "version": framework.version,
        "ref": framework.ref,
        "sections": framework.sections,
        "titles": framework.titles,
        "mapping": framework.mapping,
        "unmapped": framework.unmapped,
        "deprecated": framework.deprecated,
        "superseded_by": framework.superseded_by,
        "coverage_statement": framework.coverage_statement,
    }


def _redacted_report(report: dict[str, Any], kinds: set[str]) -> dict[str, Any] | None:
    """Return a redacted JSON-report copy when any redaction kind is selected."""
    if not kinds:
        return None
    from .redaction import redact_report

    report_system = _mapping(report.get("system"))
    hostname = report_system.get("hostname")
    hostnames = [hostname] if isinstance(hostname, str) and hostname.strip() else []
    redacted = redact_report(
        json.dumps(report, sort_keys=True),
        kinds,
        hostnames=hostnames,
    )
    parsed = json.loads(redacted)
    if not isinstance(parsed, dict):
        raise ValueError("redacted report must remain a JSON object")
    return parsed


def build_attestation(
    report: dict[str, Any],
    framework: str = "auto",
    redact: Iterable[str] = (),
) -> dict[str, Any]:
    """Build the structured compliance attestation for an archived report.

    Args:
        report: Parsed JSON report payload.
        framework: Framework id, pinned ``id@version`` ref, or ``"auto"``.
        redact: Same kinds as the CLI ``--redact`` flag (``hosts``, ``ips``
            and ``users``). Redaction applies to the exported scope and
            controls, never to the source report hash.

    Returns:
        Deterministic attestation payload with scope, method, versions,
        control verdicts and hashes.

    Raises:
        ValueError: If the report shape, framework or redaction is invalid.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")
    checks = report.get("checks", [])
    if not isinstance(checks, list):
        raise ValueError("report checks must be a list")
    if any(not isinstance(check, dict) for check in checks):
        raise ValueError("report checks entries must be JSON objects")

    kinds = {kind.strip().lower() for kind in redact if kind.strip()}
    # Validate before scoring so an invalid kind fails even on an empty report.
    if kinds:
        from .redaction import redact_report

        redact_report("", kinds)
    redacted = _redacted_report(report, kinds)
    scoped_report = redacted if redacted is not None else report

    summary = compliance_summary(scoped_report, framework)
    active = framework_by_ref(summary["framework_ref"])
    report_system = _mapping(scoped_report.get("system"))
    scan_info = _mapping(scoped_report.get("scan_info"))

    controls = [
        {
            "control": control["control"],
            "title": control["title"],
            "section": control["section"],
            "level": control["level"],
            "status": control["status"],
            "score": control["score"],
            "tests": [
                {
                    "test_id": test.get("test_id", ""),
                    "item": test.get("item", ""),
                    "status": test.get("status", ""),
                }
                for test in control.get("tests", [])
            ],
        }
        for control in summary["controls"]
    ]
    extended = sorted(
        (
            {
                "test_id": entry.get("test_id", ""),
                "item": entry.get("item", ""),
                "status": entry.get("status", ""),
                "reason": active.unmapped.get(
                    entry.get("test_id", ""), "not mapped to this benchmark"
                ),
            }
            for entry in summary["extended"]
        ),
        key=lambda entry: (
            entry["test_id"],
            entry["item"],
            entry["status"],
        ),
    )

    evidence = {"controls": controls, "extended": extended}
    hashes: dict[str, str] = {
        "report_sha256": _canonical_hash(report),
        "mapping_sha256": _canonical_hash(_mapping_snapshot(active)),
        "evidence_sha256": _canonical_hash(evidence),
    }
    if redacted is not None:
        hashes["redacted_report_sha256"] = _canonical_hash(redacted)

    scored = [control for control in controls if control["score"] is not None]
    return {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "title": "Auditless Compliance Attestation",
        "scope": {
            "hostname": str(report_system.get("hostname") or "unknown host"),
            "os": str(report_system.get("os") or ""),
            "kernel": str(report_system.get("kernel") or ""),
            "report_generated_at": str(scan_info.get("generated_at") or ""),
            "report_schema_version": str(scan_info.get("schema_version") or ""),
            "report_scanner": str(scan_info.get("scanner") or ""),
            "report_scanner_version": str(scan_info.get("version") or ""),
            "auditless_version": __version__,
            "framework": {
                "id": active.id,
                "ref": active.ref,
                "title": active.title,
                "version": active.version,
                "benchmark": f"{active.title} {active.version}",
                "detection": summary["detection"],
            },
            "coverage": summary["coverage"],
        },
        "method": dict(METHOD),
        "result": {
            "overall_score": summary["overall_score"],
            "controls_scored": len(scored),
            "controls_total": len(controls),
            "sections": summary["sections"],
        },
        "controls": controls,
        "extended": extended,
        "redaction": sorted(kinds),
        "hashes": hashes,
    }


def _render_scope(doc: _PdfDocument, scope: dict[str, Any]) -> None:
    """Write the host, evidence and framework scope block."""
    doc.heading("Scope")
    doc.line(f"Hostname: {scope.get('hostname', 'unknown host')}", font=FONT_BOLD)
    os_name = scope.get("os") or "unknown"
    kernel = scope.get("kernel") or "unknown"
    doc.line(f"OS: {os_name}  |  Kernel: {kernel}")
    generated = scope.get("report_generated_at") or "unknown"
    doc.line(f"Evidence generated: {generated}")
    schema = scope.get("report_schema_version") or "unversioned"
    scanner = scope.get("report_scanner") or "unknown scanner"
    scanner_version = scope.get("report_scanner_version") or "unknown"
    doc.line(f"Evidence scanner: {scanner} {scanner_version} (report schema {schema})")
    doc.line(f"Attestation generated by Auditless {scope.get('auditless_version')}")
    framework = _mapping(scope.get("framework"))
    doc.line(
        "Framework: "
        f"{framework.get('benchmark', 'unknown')} "
        f"({framework.get('ref', 'unknown')})",
        font=FONT_BOLD,
    )
    detection = _mapping(framework.get("detection"))
    detection_line = (
        f"Detection: mode {detection.get('mode', 'unknown')}, "
        f"matched={str(bool(detection.get('matched'))).lower()}, "
        f"fallback={str(bool(detection.get('fallback'))).lower()}"
    )
    if detection.get("reason"):
        detection_line += f" ({detection['reason']})"
    doc.line(detection_line, size=SMALL_SIZE)
    coverage = _mapping(scope.get("coverage"))
    doc.line(
        f"Checks: {coverage.get('total_checks', 0)} total, "
        f"{coverage.get('mapped_checks', 0)} mapped "
        f"({coverage.get('percent', 0)}% coverage)"
    )


def _render_method(doc: _PdfDocument, method: dict[str, Any]) -> None:
    """Write the method and limitations block."""
    doc.heading("Method")
    for key in ("input", "mapping", "scoring", "limitations"):
        label = key.replace("_", " ").title()
        doc.line(f"{label}: {method.get(key, METHOD[key])}", size=SMALL_SIZE)


def _render_hashes(doc: _PdfDocument, hashes: dict[str, Any]) -> None:
    """Write every SHA-256 digest used by the pack."""
    doc.heading("Hashes (SHA-256)")
    labels = (
        ("report_sha256", "Source report"),
        ("redacted_report_sha256", "Redacted report"),
        ("mapping_sha256", "Framework mapping"),
        ("evidence_sha256", "Control evidence"),
    )
    for key, label in labels:
        value = hashes.get(key)
        if value:
            doc.line(f"{label}: {value}", font=FONT_MONO, size=SMALL_SIZE)


def _render_result(doc: _PdfDocument, result: dict[str, Any]) -> None:
    """Write the overall score and per-section summary."""
    doc.heading("Result")
    score = result.get("overall_score")
    score_text = "n/a" if score is None else f"{score}/100"
    doc.line(f"Overall compliance score: {score_text}", font=FONT_BOLD)
    doc.line(
        f"Controls assessed: {result.get('controls_scored', 0)} "
        f"of {result.get('controls_total', 0)}"
    )
    sections = _mapping(result.get("sections"))
    if not sections:
        doc.line("No section scores.")
        return
    for key in sorted(sections):
        data = _mapping(sections[key])
        section_score = data.get("score")
        section_text = "n/a" if section_score is None else f"{section_score}/100"
        doc.line(
            f"{data.get('section') or key}: {section_text} "
            f"({data.get('controls', 0)} controls)"
        )


def _render_controls(doc: _PdfDocument, controls: list[Any]) -> None:
    """Write every mapped control with its contributing tests."""
    doc.heading("Controls")
    if not controls:
        doc.line("No mapped controls in this report.")
        return
    for raw in controls:
        if not isinstance(raw, dict):
            continue
        title = raw.get("title") or ""
        suffix = f" - {title}" if title else ""
        score = raw.get("score")
        score_text = "n/a" if score is None else f"{score}/100"
        doc.line(
            f"[{str(raw.get('status') or 'unknown').upper()}] "
            f"{raw.get('control', '')}{suffix} "
            f"({raw.get('section', '')}, {raw.get('level', '')})",
            font=FONT_BOLD,
            size=BODY_SIZE,
        )
        tests = [
            f"{test.get('test_id', '')}({test.get('status', '')})"
            for test in raw.get("tests", [])
            if isinstance(test, dict)
        ]
        test_text = ", ".join(tests) if tests else "none"
        doc.line(
            f"Score: {score_text}  |  Tests: {test_text}", size=SMALL_SIZE, indent=10
        )
        doc.space(2.0)


def _render_extended(doc: _PdfDocument, extended: list[Any]) -> None:
    """Write unmapped checks and their documented reasons."""
    doc.heading("Extended (unmapped) checks")
    if not extended:
        doc.line("No extended checks.")
        return
    for raw in extended:
        if not isinstance(raw, dict):
            continue
        status = str(raw.get("status") or "unknown").upper()
        doc.line(
            f"[{status}] {raw.get('test_id', '')} - {raw.get('item', '')}: "
            f"{raw.get('reason', '')}",
            size=SMALL_SIZE,
        )


def render_attestation_pdf(
    report: dict[str, Any],
    framework: str = "auto",
    redact: Iterable[str] = (),
) -> bytes:
    """Render an archived report as a deterministic compliance attestation PDF."""
    attestation = build_attestation(report, framework=framework, redact=redact)
    scope = _mapping(attestation["scope"])
    doc = _PdfDocument(footer="Auditless Compliance Attestation")
    doc.line("Auditless Compliance Attestation", font=FONT_BOLD, size=20)
    doc.line(
        str(scope.get("hostname") or "unknown host"),
        font=FONT_BOLD,
        size=14,
    )
    framework_meta = _mapping(scope.get("framework"))
    meta = " | ".join(
        part
        for part in (
            str(framework_meta.get("benchmark") or ""),
            str(scope.get("report_generated_at") or ""),
        )
        if part
    )
    doc.line(meta or "No framework metadata recorded.", size=SMALL_SIZE)
    if attestation["redaction"]:
        doc.line(
            f"Redaction: {', '.join(attestation['redaction'])}",
            size=SMALL_SIZE,
        )
    doc.space(6.0)

    _render_scope(doc, scope)
    _render_method(doc, _mapping(attestation["method"]))
    _render_hashes(doc, _mapping(attestation["hashes"]))
    _render_result(doc, _mapping(attestation["result"]))
    _render_controls(doc, attestation["controls"])
    _render_extended(doc, attestation["extended"])
    return doc.build()

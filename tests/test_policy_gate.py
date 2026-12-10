"""Offline tests for the OPA/Rego policy gate example (roadmap item 112)."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import types
from typing import Any

from auditless.checks import CheckResult, SystemInfo
from auditless.report import build_report_json

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "policy_gate.py"
REGO = ROOT / "examples" / "opa" / "auditless.rego"
POLICY = ROOT / "examples" / "opa" / "policy.json"
DOC = ROOT / "docs" / "POLICY_GATE.md"


def _mod() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("policy_gate", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check(
    test_id: str,
    status: str,
    category: str = "Authentication",
    item: str = "A finding",
) -> dict[str, str]:
    return {
        "test_id": test_id,
        "status": status,
        "category": category,
        "item": item,
    }


def _report(checks: list[dict[str, str]], index: Any = 82) -> dict[str, Any]:
    return {"summary": {"hardening_index": index}, "checks": checks}


def test_evaluate_fails_every_category_by_default() -> None:
    mod = _mod()
    report = _report(
        [
            _check("AUTH-1", "fail"),
            _check("BOOT-1", "fail", category="Boot/Kernel"),
            _check("AUTH-2", "warn"),
            _check("AUTH-3", "pass"),
        ]
    )
    violations = mod.evaluate(report)
    assert violations == [
        "FAIL AUTH-1 [Authentication] A finding",
        "FAIL BOOT-1 [Boot/Kernel] A finding",
    ]


def test_evaluate_filters_exact_categories() -> None:
    mod = _mod()
    report = _report(
        [
            _check("AUTH-1", "fail", item="SSH root login"),
            _check("BOOT-1", "fail", category="Boot/Kernel"),
        ]
    )
    assert mod.evaluate(report, categories=["Authentication"]) == [
        "FAIL AUTH-1 [Authentication] SSH root login"
    ]
    assert mod.evaluate(report, categories=["Boot/Kernel,Authentication"]) == [
        "FAIL AUTH-1 [Authentication] SSH root login",
        "FAIL BOOT-1 [Boot/Kernel] A finding",
    ]


def test_evaluate_warn_and_index_rules() -> None:
    mod = _mod()
    report = _report([_check("AUTH-1", "warn")], index=62)
    assert mod.evaluate(report) == []
    assert mod.evaluate(report, fail_on_warn=True) == [
        "WARN AUTH-1 [Authentication] A finding"
    ]
    assert mod.evaluate(report, min_index=70) == ["hardening index 62 is below 70"]
    assert mod.evaluate(report, min_index=62) == []


def test_evaluate_rejects_missing_or_invalid_index() -> None:
    mod = _mod()
    assert mod.evaluate(_report([], index=None), min_index=70) == [
        "hardening index missing (required >= 70)"
    ]
    assert mod.evaluate(_report([], index="high"), min_index=70) == [
        "hardening index missing (required >= 70)"
    ]
    assert mod.evaluate({"checks": []}, min_index=70) == [
        "hardening index missing (required >= 70)"
    ]


def test_gate_reads_the_generated_report_payload() -> None:
    """The documented fields come from the real --format json builder."""
    mod = _mod()
    report = build_report_json(
        SystemInfo("web-01", "Ubuntu 22.04", "6.8", "1 day", "admin"),
        [
            CheckResult(
                "Authentication",
                "Default umask",
                "fail",
                "umask 022",
                "Set umask 027",
                test_id="AUTH-9328",
            )
        ],
        [],
    )
    assert mod.evaluate(report, categories=["Authentication"]) == [
        "FAIL AUTH-9328 [Authentication] Default umask"
    ]


def test_cli_exit_codes_and_output(tmp_path, capsys) -> None:
    mod = _mod()
    passing = tmp_path / "pass.json"
    failing = tmp_path / "fail.json"
    passing.write_text(json.dumps(_report([_check("AUTH-1", "pass")])), "utf-8")
    failing.write_text(json.dumps(_report([_check("AUTH-1", "fail")])), "utf-8")

    assert mod.main([str(passing)]) == 0
    assert "policy gate: 0 violations" in capsys.readouterr().out

    assert mod.main([str(failing), "--fail-on-category", "Authentication"]) == 1
    err = capsys.readouterr().err
    assert "FAIL AUTH-1 [Authentication] A finding" in err
    assert "policy gate: 1 violation(s)" in err

    assert mod.main([str(tmp_path / "missing.json")]) == 2
    broken = tmp_path / "broken.json"
    broken.write_text("{", "utf-8")
    assert mod.main([str(broken)]) == 2
    assert mod.main([str(tmp_path / "missing.json")]) == 2


def test_rego_example_covers_the_same_policy_inputs() -> None:
    rego = REGO.read_text(encoding="utf-8")
    for needle in (
        "package auditless.gate",
        "input.checks",
        'check.status == "fail"',
        'check.status == "warn"',
        "fail_on_warn",
        "input.summary.hardening_index",
        'object.get(data.auditless, "categories", [])',
        "deny contains",
    ):
        assert needle in rego, needle

    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    assert isinstance(policy["auditless"]["categories"], list)
    assert isinstance(policy["auditless"]["fail_on_warn"], bool)
    assert isinstance(policy["auditless"]["min_index"], int)


def test_docs_name_both_gate_implementations() -> None:
    text = DOC.read_text(encoding="utf-8")
    for needle in (
        "scripts/policy_gate.py",
        "examples/opa/auditless.rego",
        "opa eval",
        "--fail-defined",
        "--fail-on-category",
        "--fail-on-warn",
        "--min-index",
        "tests/test_policy_gate.py",
    ):
        assert needle in text, needle

"""Tests for the custom Pylint check-authoring rules (ROADMAP item 147)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import astroid
import pytest
from pylint.testutils import UnittestLinter

from auditless.pylint_check_authoring import (
    RESULT_HELPERS,
    CheckAuthoringChecker,
)

ROOT = Path(__file__).resolve().parent.parent


def _lint(source: str, module_name: str = "auditless.checks_sample") -> list[str]:
    """Run the checker over one synthetic module and return message symbols."""
    module = astroid.parse(source, module_name=module_name)
    linter = UnittestLinter()
    checker = CheckAuthoringChecker(linter)
    for node in module.body:
        if isinstance(node, astroid.nodes.FunctionDef):
            checker.visit_functiondef(node)
    return [message.msg_id for message in linter.release_messages()]


def test_complete_literal_check_is_clean() -> None:
    source = '''def check_example(ssh):
    """Example."""
    category = "Custom"
    test_id = "ZZ-9001"
    return _pass("Example", "ok", "No action", category, test_id)
'''
    assert _lint(source) == []


def test_registered_check_uses_registry_test_id() -> None:
    source = """def check_disk_usage(ssh):
    category = "Storage"
    return _warn("Disk", "full", "Free space", category)
"""
    assert _lint(source) == []


def test_missing_and_blank_category_are_reported() -> None:
    assert _lint("""def check_example(ssh):
    test_id = "ZZ-1"
    return _pass("x", "y", "fix", "Custom", test_id)
""") == ["check-authoring-missing-category"]
    assert _lint("""def check_example(ssh):
    category = "   "
    test_id = "ZZ-1"
    return _pass("x", "y", "fix", category, test_id)
""") == ["check-authoring-missing-category"]


def test_missing_or_blank_test_id_is_reported() -> None:
    assert _lint("""def check_example(ssh):
    category = "Custom"
    return _pass("x", "y", "fix", category)
""") == ["check-authoring-missing-test-id"]
    assert _lint("""def check_example(ssh):
    category = "Custom"
    test_id = ""
    return _pass("x", "y", "fix", category, test_id)
""") == ["check-authoring-missing-test-id"]


@pytest.mark.parametrize("helper", sorted(RESULT_HELPERS))
def test_result_helper_without_recommendation_is_reported(helper: str) -> None:
    source = f"""def check_example(ssh):
    category = "Custom"
    test_id = "ZZ-1"
    return {helper}("x", "y", "", category, test_id)
"""
    assert _lint(source) == ["check-authoring-missing-remediation"]
    source = f"""def check_example(ssh):
    category = "Custom"
    test_id = "ZZ-1"
    return {helper}("x", "y", category=category, test_id=test_id)
"""
    assert _lint(source) == ["check-authoring-missing-remediation"]


def test_keyword_recommendation_is_accepted() -> None:
    source = """def check_example(ssh):
    category = "Custom"
    test_id = "ZZ-1"
    return _pass(
        "x",
        "y",
        category=category,
        recommendation="Apply the fix",
        test_id=test_id,
    )
"""
    assert _lint(source) == []


def test_non_check_functions_and_other_modules_are_ignored() -> None:
    source = """def helper_function():
    return _pass("x", "y", "", "Custom")
"""
    assert _lint(source) == []
    assert (
        _lint(
            """def check_catalog():
    return None
""",
            module_name="auditless.check_catalog",
        )
        == []
    )


def test_nested_check_function_is_ignored() -> None:
    source = """def outer():
    def check_nested():
        return _warn("x", "y", "", "Custom")
    return check_nested
"""
    assert _lint(source) == []


def test_live_check_modules_are_clean() -> None:
    """Every shipped check module satisfies the authoring rules today."""
    for path in sorted((ROOT / "auditless").glob("checks*.py")):
        module = astroid.parse(
            path.read_text(encoding="utf-8"), module_name=f"auditless.{path.stem}"
        )
        linter = UnittestLinter()
        checker = CheckAuthoringChecker(linter)
        for node in module.body:
            if isinstance(node, astroid.nodes.FunctionDef):
                checker.visit_functiondef(node)
        assert linter.release_messages() == [], path.name


def test_pylint_rcfile_loads_plugin_and_flags_bad_check(
    tmp_path: Path,
) -> None:
    """The configured Pylint run reports authoring violations."""
    bad = tmp_path / "checks_bad.py"
    bad.write_text(
        'def check_bad():\n    return _warn("x", "y", "", "Custom")\n',
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pylint",
            "--rcfile",
            str(ROOT / ".pylintrc"),
            "--disable=all",
            "--enable=check-authoring-missing-category,"
            "check-authoring-missing-test-id,"
            "check-authoring-missing-remediation",
            "--score=no",
            "--reports=no",
            str(bad),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode != 0
    output = proc.stdout + proc.stderr
    assert "check-authoring-missing-category" in output
    assert "check-authoring-missing-test-id" in output
    assert "check-authoring-missing-remediation" in output

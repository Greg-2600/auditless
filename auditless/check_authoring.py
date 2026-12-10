"""Scaffolding helpers for authoring new security checks.

Implements roadmap item 149: the ``auditless new-check`` template
generator backing ``docs/CHECK_AUTHORING.md``. Everything here is a pure
string transform — no network, filesystem, or clock access — so the
generated scaffold is deterministic and tests stay offline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .test_ids import CHECK_TEST_IDS

_NAME_RE = re.compile(r"[^a-z0-9]+")
_TEST_ID_RE = re.compile(r"^[A-Z][A-Z0-9]{1,7}-\d{3,5}$")
_MAX_NAME_LENGTH = 64


@dataclass(frozen=True)
class CheckScaffold:
    """Validated metadata for one generated check scaffold."""

    function_name: str
    test_id: str
    title: str
    category: str


def normalize_check_name(raw: str) -> str:
    """Return a canonical ``check_*`` function name.

    Accepts ``disk_usage``, ``check-disk-usage`` or ``check_disk_usage``
    and raises ``ValueError`` for names that cannot become a Python
    identifier.
    """
    name = (raw or "").strip().lower()
    slug = _NAME_RE.sub("_", name).strip("_")
    if slug.startswith("check_"):
        slug = slug[len("check_") :]
    if not slug:
        raise ValueError("check name must contain at least one letter or digit")
    if not slug[0].isalpha():
        raise ValueError("check name must start with a letter")
    if len(slug) > _MAX_NAME_LENGTH:
        raise ValueError(f"check name is longer than {_MAX_NAME_LENGTH} characters")
    return f"check_{slug}"


def normalize_test_id(raw: str) -> str:
    """Return an upper-case Lynis-style test ID such as ``AUTH-9328``."""
    test_id = (raw or "").strip().upper()
    if not _TEST_ID_RE.fullmatch(test_id):
        raise ValueError(
            "test ID must look like CATEGORY-1234 "
            "(2-8 upper-case letters/digits, dash, 3-5 digits)"
        )
    return test_id


def _default_title(function_name: str) -> str:
    return function_name.removeprefix("check_").replace("_", " ").capitalize()


def _single_line(value: str, field: str) -> str:
    text = (value or "").strip()
    if not text:
        raise ValueError(f"{field} must not be empty")
    if "\n" in text or "\r" in text or '"""' in text:
        raise ValueError(f"{field} must be one line without triple quotes")
    return text


def build_scaffold(
    name: str,
    test_id: str,
    title: str | None = None,
    category: str = "Custom",
) -> CheckScaffold:
    """Validate names and build the metadata used to render snippets.

    The registry is checked live so a scaffold can never silently shadow
    an existing check function or reuse an allocated test ID.
    """
    function_name = normalize_check_name(name)
    normalized_id = normalize_test_id(test_id)
    if function_name in CHECK_TEST_IDS:
        raise ValueError(f"{function_name} is already registered in CHECK_TEST_IDS")
    if normalized_id in CHECK_TEST_IDS.values():
        owner = next(
            fn
            for fn, registered in CHECK_TEST_IDS.items()
            if registered == normalized_id
        )
        raise ValueError(f"test ID {normalized_id} is already used by {owner}")
    return CheckScaffold(
        function_name=function_name,
        test_id=normalized_id,
        title=_single_line(title or _default_title(function_name), "title"),
        category=_single_line(category or "Custom", "category"),
    )


def render_check_function(scaffold: CheckScaffold) -> str:
    """Render a runnable check-function stub (valid Python on its own)."""
    return f'''def {scaffold.function_name}(
    client: "SSHSession", timeout: int = 60
) -> CheckResult:
    """{scaffold.title}.

    Test ID: {scaffold.test_id}
    Category: {scaffold.category}
    """
    category = {scaffold.category!r}
    test_id = {scaffold.test_id!r}
    try:
        exit_code, stdout, stderr = client.run(
            "<probe command>", timeout=timeout
        )
        output = stdout.strip()
        if exit_code != 0:
            return _warn(
                {scaffold.title!r},
                f"Probe failed: {{output or stderr.strip() or 'no output'}}",
                "Investigate the probe failure before treating this as a finding.",
                category,
                test_id,
            )
        if "<vulnerable indicator>" in output:
            return _fail(
                {scaffold.title!r},
                output,
                "<specific remediation>",
                category,
                test_id,
            )
        return _pass(
            {scaffold.title!r},
            output or "No insecure state found.",
            "No action needed.",
            category,
            test_id,
        )
    except Exception as exc:  # noqa: BLE001 - one check never aborts a scan
        return _fail(
            {scaffold.title!r},
            f"Error checking {scaffold.title.lower()}: {{exc}}",
            "Verify SSH connectivity and permissions.",
            category,
            test_id,
        )
'''


def render_test_stub(scaffold: CheckScaffold) -> str:
    """Render offline pass/fail unit-test stubs for the generated check."""
    return f"""from unittest.mock import Mock

from auditless.checks import {scaffold.function_name}


def test_{scaffold.function_name}_passes_when_secure():
    client = Mock()
    client.run.return_value = (0, "secure", "")
    result = {scaffold.function_name}(client)
    assert result.status == "pass"
    assert result.test_id == {scaffold.test_id!r}


def test_{scaffold.function_name}_fails_when_vulnerable():
    client = Mock()
    client.run.return_value = (0, "<vulnerable indicator>", "")
    result = {scaffold.function_name}(client)
    assert result.status == "fail"
"""


def render_scaffold(scaffold: CheckScaffold) -> str:
    """Render the copy-paste checklist shown by ``auditless new-check``."""
    return (
        "# Generated by `auditless new-check`.\n"
        "# 1. Add the check function to `auditless/checks.py`\n"
        "#    (or the relevant `checks_*.py` module).\n"
        f"{render_check_function(scaffold)}\n"
        "# 2. Register the function in `auditless/test_ids.py` (CHECK_TEST_IDS).\n"
        f'    "{scaffold.function_name}": "{scaffold.test_id}",\n\n'
        "# 3. Wire it into `auditless/checks.py` `_check_thunks()`, in report\n"
        "#    order, so the sequential and parallel runners both execute it.\n"
        f'        ("{scaffold.function_name}", lambda: {scaffold.function_name}(ssh)),\n'
        "\n"
        "# 4. Give the ID a compliance stance in `auditless/compliance.py`:\n"
        "#    add a TEST_CIS mapping, or list it in UNMAPPED_REASONS with a\n"
        "#    documented reason. The registry test rejects silent gaps.\n"
        f'    "{scaffold.test_id}": [("1.1", "partial")],  # or UNMAPPED_REASONS\n'
        "\n"
        "# 5. Add offline tests (tests/test_checks_*.py). Mock the SSH\n"
        "#    client; never touch a live host in unit tests.\n"
        f"{render_test_stub(scaffold)}"
    )

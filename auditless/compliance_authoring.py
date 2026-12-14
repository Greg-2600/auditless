"""Validation and linting for custom compliance framework YAML files.

Roadmap item 72: custom-framework authoring. A framework file describes
section headings, controls, and which canonical check test IDs prove
each control (with a ``direct`` or ``partial`` level). Checks that are
intentionally out of scope are listed under ``unmapped`` with a reason,
so coverage gaps stay explicit instead of silent.

Use ``auditless compliance lint FRAMEWORK.yaml`` to validate a file
against the live test-ID registry before contributing or sharing it.
"""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any

from .compliance import FRAMEWORKS
from .test_ids import CHECK_TEST_IDS

try:
    import yaml  # type: ignore[import-untyped]

    YAML_AVAILABLE = True
except ImportError:  # pragma: no cover - PyYAML is a runtime dependency
    YAML_AVAILABLE = False

#: Top-level keys accepted in a custom framework document.
TOP_LEVEL_KEYS = frozenset(
    {"id", "title", "version", "description", "sections", "controls", "unmapped"}
)
#: Keys accepted inside one control entry.
CONTROL_KEYS = frozenset({"title", "checks"})
#: Valid mapping strengths for a check -> control claim.
LEVELS = frozenset({"direct", "partial"})

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _suggest_test_id(bad_id: str) -> str:
    """Closest registry IDs for an unknown test ID (may be empty)."""
    candidates = sorted(set(CHECK_TEST_IDS.values()))
    matches = difflib.get_close_matches(bad_id.upper(), candidates, n=3, cutoff=0.6)
    if not matches:
        return ""
    return " (did you mean: " + ", ".join(matches) + "?)"


def _non_empty_string(value: object) -> bool:
    """True when ``value`` is a string with non-whitespace content."""
    return isinstance(value, str) and bool(value.strip())


def lint_framework(data: object) -> tuple[list[str], list[str]]:
    """Validate parsed custom-framework data, returning (errors, warnings).

    Checks required keys, unknown keys (likely typos), value types,
    control-to-section prefixes, unknown test IDs with suggestions, and
    reports registry IDs that are neither mapped nor explicitly unmapped.
    Pure function: parsing and file errors belong to
    :func:`lint_framework_file`.
    """
    errors: list[str] = []
    warns: list[str] = []
    if not isinstance(data, dict):
        return ["framework must be a mapping of framework settings"], []

    known_ids = set(CHECK_TEST_IDS.values())
    for key in data:
        if key not in TOP_LEVEL_KEYS:
            errors.append(f"unknown top-level key {key!r} (possible typo)")

    for required in ("id", "title", "version", "sections", "controls"):
        if required not in data:
            errors.append(f"missing required key {required!r}")

    framework_id = data.get("id")
    if "id" in data:
        if not _non_empty_string(framework_id):
            errors.append("'id' must be a non-empty string")
        else:
            assert isinstance(framework_id, str)
            if not _ID_RE.match(framework_id):
                errors.append(
                    "'id' must be a lowercase slug (letters, digits, '.', '_', '-')"
                )
            elif framework_id in FRAMEWORKS:
                errors.append(
                    f"framework id {framework_id!r} is reserved by a built-in framework"
                )

    if "title" in data and not _non_empty_string(data.get("title")):
        errors.append("'title' must be a non-empty string")

    version = data.get("version")
    if "version" in data:
        if not _non_empty_string(version):
            errors.append("'version' must be a non-empty string")
        else:
            assert isinstance(version, str)
            if not _VERSION_RE.match(version):
                errors.append(
                    "'version' must be a single identifier "
                    "(letters, digits, '.', '_', '-')"
                )

    if "description" in data and not isinstance(data.get("description"), str):
        errors.append("'description' must be a string")

    sections = data.get("sections")
    section_keys: set[str] = set()
    if "sections" in data:
        if not isinstance(sections, dict) or not sections:
            errors.append("'sections' must be a non-empty mapping of id to title")
        else:
            for key, value in sections.items():
                if not _non_empty_string(key):
                    errors.append(
                        "section keys must be quoted non-empty strings "
                        '(for example "1")'
                    )
                    continue
                section_keys.add(key)
                if not _non_empty_string(value):
                    errors.append(f"section {key!r} must map to a non-empty title")

    controls = data.get("controls")
    mapped_ids: set[str] = set()
    if "controls" in data:
        if not isinstance(controls, dict) or not controls:
            errors.append("'controls' must be a non-empty mapping of id to control")
        else:
            for control_id, control in controls.items():
                if not _non_empty_string(control_id):
                    errors.append(
                        "control keys must be quoted non-empty strings "
                        '(for example "1.1")'
                    )
                    continue
                if not isinstance(control, dict):
                    errors.append(f"control {control_id!r} must be a mapping")
                    continue
                for key in control:
                    if key not in CONTROL_KEYS:
                        errors.append(f"control {control_id!r} has unknown key {key!r}")
                if not _non_empty_string(control.get("title")):
                    errors.append(f"control {control_id!r} needs a non-empty 'title'")
                if section_keys and not any(
                    control_id == key or control_id.startswith(f"{key}.")
                    for key in section_keys
                ):
                    errors.append(
                        f"control {control_id!r} does not fall under any "
                        "key in 'sections'"
                    )
                checks = control.get("checks")
                if not isinstance(checks, dict) or not checks:
                    errors.append(
                        f"control {control_id!r} needs a non-empty 'checks' "
                        "mapping of TEST-ID to direct|partial"
                    )
                    continue
                for test_id, level in checks.items():
                    if not _non_empty_string(test_id):
                        errors.append(
                            f"control {control_id!r} has a non-string check key"
                        )
                        continue
                    mapped_ids.add(test_id)
                    if test_id not in known_ids:
                        errors.append(
                            f"unknown test ID {test_id!r} in control "
                            f"{control_id!r}{_suggest_test_id(test_id)}"
                        )
                    if not isinstance(level, str) or level not in LEVELS:
                        errors.append(
                            f"control {control_id!r} check {test_id!r} must be "
                            "one of: direct, partial"
                        )

    unmapped = data.get("unmapped", {})
    unmapped_ids: set[str] = set()
    if not isinstance(unmapped, dict):
        errors.append("'unmapped' must be a mapping of TEST-ID to reason")
        unmapped = {}
    else:
        for test_id, reason in unmapped.items():
            if not _non_empty_string(test_id):
                errors.append("'unmapped' keys must be non-empty strings")
                continue
            unmapped_ids.add(test_id)
            if test_id not in known_ids:
                errors.append(
                    f"unknown test ID {test_id!r} in 'unmapped'"
                    f"{_suggest_test_id(test_id)}"
                )
            if not _non_empty_string(reason):
                errors.append(f"'unmapped' reason for {test_id!r} must be non-empty")
            if test_id in mapped_ids:
                errors.append(f"test ID {test_id!r} cannot be both mapped and unmapped")

    if not errors:
        classified = mapped_ids | unmapped_ids
        missing = sorted(known_ids - classified)
        if missing:
            warns.append(
                f"{len(missing)} registry check(s) neither mapped nor listed "
                "in unmapped: " + ", ".join(missing)
            )
    return errors, warns


def lint_framework_file(path: str | Path) -> tuple[list[str], list[str]]:
    """Lint a custom-framework YAML file, returning (errors, warnings)."""
    framework_path = Path(path)
    if not framework_path.is_file():
        return [f"framework file not found: {path}"], []
    if not YAML_AVAILABLE:
        return ["PyYAML is required for compliance framework linting"], []
    try:
        text = framework_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"cannot read {path}: {exc}"], []
    try:
        data: Any = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"invalid YAML in {path}: {exc}"], []
    return lint_framework(data)

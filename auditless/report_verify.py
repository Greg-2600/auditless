"""Schema validation for archived Auditless JSON reports (ROADMAP item 160).

Reports are versioned through ``scan_info.schema_version``.  This module
keeps the supported schema versions, required fields and allowed result
statuses in one offline, dependency-free place so the
``auditless report verify`` command and future ingest paths agree.
"""

from __future__ import annotations

from typing import Any, Final, TypeGuard

REPORT_SCHEMA_VERSION: Final[str] = "1.0"
SUPPORTED_SCHEMA_VERSIONS: Final[frozenset[str]] = frozenset({REPORT_SCHEMA_VERSION})
CHECK_STATUSES: Final[frozenset[str]] = frozenset({"pass", "warn", "fail", "unknown"})


def _is_int(value: Any) -> TypeGuard[int]:
    """Return True for real integers (bools are not counts)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _required_mapping(
    report: dict[str, Any], key: str, errors: list[str]
) -> dict[str, Any] | None:
    """Fetch a required object field, recording a clear error when absent."""
    if key not in report:
        errors.append(f"{key} is required")
        return None
    value = report[key]
    if not isinstance(value, dict):
        errors.append(f"{key} must be an object")
        return None
    return value


def _required_string(
    fields: dict[str, Any],
    key: str,
    path: str,
    errors: list[str],
    *,
    non_empty: bool = False,
) -> None:
    """Require a string field, optionally non-empty."""
    value = fields.get(key)
    if not isinstance(value, str):
        errors.append(f"{path}.{key} must be a string")
    elif non_empty and not value:
        errors.append(f"{path}.{key} must not be empty")


def _required_count(
    fields: dict[str, Any],
    key: str,
    path: str,
    errors: list[str],
    *,
    maximum: int | None = None,
) -> None:
    """Require a non-negative integer field, optionally bounded."""
    value = fields.get(key)
    if not _is_int(value):
        errors.append(f"{path}.{key} must be an integer")
    elif value < 0:
        errors.append(f"{path}.{key} must not be negative")
    elif maximum is not None and value > maximum:
        errors.append(f"{path}.{key} must be at most {maximum}")


def _verify_scan_info(scan_info: dict[str, Any], errors: list[str]) -> None:
    """Validate the versioned scan metadata block."""
    schema = scan_info.get("schema_version")
    if not isinstance(schema, str) or not schema:
        errors.append("scan_info.schema_version is required")
    elif schema not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
        errors.append(f"unsupported schema version {schema!r} (supported: {supported})")
    _required_string(scan_info, "generated_at", "scan_info", errors, non_empty=True)
    _required_string(scan_info, "scanner", "scan_info", errors, non_empty=True)
    _required_string(scan_info, "version", "scan_info", errors, non_empty=True)


def _verify_system(system: dict[str, Any], errors: list[str]) -> None:
    """Validate host identity fields."""
    _required_string(system, "hostname", "system", errors, non_empty=True)
    for key in ("os", "kernel", "uptime", "logged_in_users"):
        _required_string(system, key, "system", errors)


def _verify_summary(summary: dict[str, Any], errors: list[str]) -> None:
    """Validate aggregate counts and the hardening index."""
    for key in ("total_checks", "passed", "warned", "failed", "unknown"):
        _required_count(summary, key, "summary", errors)
    _required_count(summary, "hardening_index", "summary", errors, maximum=100)
    _required_string(summary, "hardening_level", "summary", errors, non_empty=True)


def _verify_categories(categories: Any, errors: list[str]) -> None:
    """Validate the optional per-category score breakdown."""
    if not isinstance(categories, dict):
        errors.append("hardening_by_category must be an object")
        return
    for name, stats in categories.items():
        path = f"hardening_by_category.{name}"
        if not isinstance(stats, dict):
            errors.append(f"{path} must be an object")
            continue
        _required_count(stats, "index", path, errors, maximum=100)
        _required_string(stats, "level", path, errors, non_empty=True)
        for key in ("passed", "warned", "failed", "unknown", "total"):
            _required_count(stats, key, path, errors)


def _verify_checks(checks: Any, errors: list[str]) -> None:
    """Validate every check result entry."""
    if not isinstance(checks, list):
        errors.append("checks must be a list")
        return
    for index, check in enumerate(checks):
        path = f"checks[{index}]"
        if not isinstance(check, dict):
            errors.append(f"{path} must be an object")
            continue
        _required_string(check, "test_id", path, errors)
        _required_string(check, "category", path, errors, non_empty=True)
        _required_string(check, "item", path, errors, non_empty=True)
        _required_string(check, "details", path, errors)
        _required_string(check, "recommendation", path, errors)
        status = check.get("status")
        if not isinstance(status, str):
            errors.append(f"{path}.status must be a string")
        elif status not in CHECK_STATUSES:
            allowed = ", ".join(sorted(CHECK_STATUSES))
            errors.append(f"{path}.status must be one of: {allowed}")


def _verify_ports(ports: Any, errors: list[str]) -> None:
    """Validate port scan totals and the open-port list."""
    if not isinstance(ports, dict):
        errors.append("ports must be an object")
        return
    _required_count(ports, "scanned", "ports", errors)
    _required_count(ports, "open", "ports", errors)
    open_ports = ports.get("open_ports")
    if not isinstance(open_ports, list):
        errors.append("ports.open_ports must be a list")
        return
    for index, port in enumerate(open_ports):
        path = f"ports.open_ports[{index}]"
        if not isinstance(port, dict):
            errors.append(f"{path} must be an object")
            continue
        value = port.get("port")
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{path}.port must be an integer between 1 and 65535")
        elif not 1 <= value <= 65535:
            errors.append(f"{path}.port must be an integer between 1 and 65535")
        if port.get("state") != "open":
            errors.append(f"{path}.state must be 'open'")


def verify_report(report: dict[str, Any]) -> list[str]:
    """Return every schema problem found in a parsed JSON report.

    An empty list means the report is structurally valid for the
    supported schema version.  The function is read-only and never
    raises on malformed input so callers can print all problems at once.
    """
    errors: list[str] = []
    scan_info = _required_mapping(report, "scan_info", errors)
    if scan_info is not None:
        _verify_scan_info(scan_info, errors)

    system = _required_mapping(report, "system", errors)
    if system is not None:
        _verify_system(system, errors)

    summary = _required_mapping(report, "summary", errors)
    if summary is not None:
        _verify_summary(summary, errors)

    if "hardening_by_category" not in report:
        errors.append("hardening_by_category is required")
    else:
        _verify_categories(report["hardening_by_category"], errors)

    if "checks" not in report:
        errors.append("checks is required")
    else:
        _verify_checks(report["checks"], errors)

    if "ports" not in report:
        errors.append("ports is required")
    else:
        _verify_ports(report["ports"], errors)

    return errors

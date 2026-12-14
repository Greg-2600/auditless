"""Machine-readable catalog of the built-in security checks.

Roadmap item 162: ``auditless checks list --format json`` exposes the
canonical test IDs, categories, severities and remediation links so
inventory and ticketing tools can consume them without running a scan.

The catalog is derived from the live registry and check source instead of
a hand-maintained table: categories are the literal ``category`` values
each check reports, and the severity is the strongest verdict the check
can emit (``fail`` when it has a ``_fail`` path, otherwise ``warn``, or
``info`` for a check that only passes or is unknown). Remediation links
come from the live :data:`auditless.remediations.REMEDIATIONS` catalog.
Everything is offline and deterministic.
"""

from __future__ import annotations

import ast
import importlib
import inspect
from dataclasses import dataclass
from typing import Any, Callable, Final, cast

from .remediations import REMEDIATIONS
from .test_ids import CHECK_TEST_IDS

#: Modules that own entries in ``CHECK_TEST_IDS``. Each check function name
#: must resolve on exactly one of these modules.
CHECK_MODULES: Final[tuple[str, ...]] = (
    "checks",
    "checks_audit",
    "checks_container",
    "checks_database",
    "checks_dns",
    "checks_filesystem",
    "checks_packages",
    "checks_tls",
    "checks_webserver",
)

#: Report statuses used as the catalog severity, strongest first.
SEVERITIES: Final[tuple[str, ...]] = ("fail", "warn", "info")

REMEDIATION_DOCS_URL: Final[str] = (
    "https://github.com/Greg-2600/auditless/blob/main/docs/REMEDIATION_COVERAGE.md"
)

#: Tokens that read better upper-case in fallback titles.
_ACRONYMS: Final[frozenset[str]] = frozenset(
    {
        "acct",
        "api",
        "apt",
        "cpu",
        "cve",
        "dbs",
        "dns",
        "fim",
        "gpg",
        "http",
        "https",
        "ids",
        "ips",
        "mac",
        "nfs",
        "os",
        "pam",
        "php",
        "sgid",
        "sql",
        "ssh",
        "suid",
        "tls",
        "usb",
        "yum",
    }
)


@dataclass(frozen=True)
class RemediationLink:
    """One fix catalog entry that can address a check's findings."""

    id: str
    title: str
    risk: str


@dataclass(frozen=True)
class CheckCatalogEntry:
    """Stable metadata for one built-in check."""

    test_id: str
    function: str
    title: str
    description: str
    category: str
    severity: str
    remediations: tuple[RemediationLink, ...]


def _title_from_function(function: str) -> str:
    """Human-readable fallback title from a ``check_*`` function name."""
    words = [
        word.upper() if word in _ACRONYMS else word
        for word in function.removeprefix("check_").split("_")
        if word
    ]
    if not words:
        return function
    rendered = " ".join(words)
    return rendered[:1].upper() + rendered[1:]


def _function_title(fn: Callable[..., object]) -> str:
    """First docstring line when present, else a name-derived title."""
    doc = inspect.getdoc(fn)
    if doc:
        first = doc.splitlines()[0].strip().rstrip(".")
        if first:
            return first[:1].upper() + first[1:]
    return _title_from_function(getattr(fn, "__name__", "check_unknown"))


def _function_description(fn: Callable[..., object]) -> str:
    """Full cleaned docstring when present, else the generated title."""
    doc = inspect.getdoc(fn)
    return doc.strip() if doc else _function_title(fn)


def _parse_check_source(fn: Callable[..., object]) -> ast.FunctionDef:
    """Parse one check function's source (decorators unwrapped)."""
    source = inspect.getsource(fn)
    module = ast.parse(source)
    for node in module.body:
        if isinstance(node, ast.FunctionDef):
            return node
    raise ValueError(f"no function definition found for {fn!r}")


def _category(node: ast.FunctionDef) -> str:
    """First literal ``category = "..."`` assignment inside the check."""
    for child in ast.walk(node):
        if not isinstance(child, ast.Assign):
            continue
        for target in child.targets:
            if (
                isinstance(target, ast.Name)
                and target.id == "category"
                and isinstance(child.value, ast.Constant)
                and isinstance(child.value.value, str)
                and child.value.value.strip()
            ):
                return child.value.value.strip()
    raise ValueError(f"{node.name} does not assign a literal category")


def _severity(node: ast.FunctionDef) -> str:
    """Strongest verdict a check can return, from its direct helper calls."""
    helpers = {
        child.func.id
        for child in ast.walk(node)
        if isinstance(child, ast.Call)
        and isinstance(child.func, ast.Name)
        and child.func.id in {"_fail", "_warn", "_pass", "_unknown"}
    }
    if "_fail" in helpers:
        return "fail"
    if "_warn" in helpers:
        return "warn"
    return "info"


def _find_function(function: str) -> Callable[..., object]:
    """Resolve a registry function name to its live implementation."""
    for module_name in CHECK_MODULES:
        module = importlib.import_module(f".{module_name}", __package__)
        candidate = getattr(module, function, None)
        if callable(candidate):
            return cast(Callable[..., object], candidate)
    raise ValueError(f"{function} is registered but not defined in any check module")


def _remediation_links(test_id: str) -> tuple[RemediationLink, ...]:
    """Fixes whose catalog entry targets this test ID."""
    links = [
        RemediationLink(id=entry.id, title=entry.title, risk=entry.risk)
        for entry in REMEDIATIONS
        if test_id in entry.test_ids
    ]
    return tuple(sorted(links, key=lambda link: link.id))


def check_catalog() -> list[CheckCatalogEntry]:
    """Return every registered check sorted by test ID, then function."""
    entries: list[CheckCatalogEntry] = []
    for function, test_id in CHECK_TEST_IDS.items():
        fn = _find_function(function)
        node = _parse_check_source(fn)
        entries.append(
            CheckCatalogEntry(
                test_id=test_id,
                function=function,
                title=_function_title(fn),
                description=_function_description(fn),
                category=_category(node),
                severity=_severity(node),
                remediations=_remediation_links(test_id),
            )
        )
    return sorted(entries, key=lambda entry: (entry.test_id, entry.function))


def filter_catalog(
    entries: list[CheckCatalogEntry] | None = None,
    *,
    category: str | None = None,
    severity: str | None = None,
) -> list[CheckCatalogEntry]:
    """Return catalog entries matching optional category and severity filters.

    Both filters are matched case-insensitively after trimming surrounding
    whitespace. When both are supplied a check must match both.
    """
    selected = check_catalog() if entries is None else entries
    wanted_category = (
        category.strip().casefold() if category and category.strip() else None
    )
    wanted_severity = (
        severity.strip().lower() if severity and severity.strip() else None
    )
    return [
        entry
        for entry in selected
        if (wanted_category is None or entry.category.casefold() == wanted_category)
        and (wanted_severity is None or entry.severity.lower() == wanted_severity)
    ]


def find_checks(
    test_id: str,
    entries: list[CheckCatalogEntry] | None = None,
) -> list[CheckCatalogEntry]:
    """Return every catalog entry whose test ID matches case-insensitively.

    Test IDs are shared by a few historical checks (for example
    ``AUTH-9408``), so the lookup returns all matches instead of silently
    picking one.
    """
    wanted = test_id.strip().upper()
    selected = check_catalog() if entries is None else entries
    return [entry for entry in selected if entry.test_id.upper() == wanted]


def catalog_as_dicts(
    entries: list[CheckCatalogEntry] | None = None,
) -> list[dict[str, Any]]:
    """JSON-ready view of the catalog (stable keys, tuples become lists)."""
    selected = check_catalog() if entries is None else entries
    return [
        {
            "test_id": entry.test_id,
            "check": entry.function,
            "title": entry.title,
            "description": entry.description,
            "category": entry.category,
            "severity": entry.severity,
            "remediations": [
                {
                    "id": link.id,
                    "title": link.title,
                    "risk": link.risk,
                    "docs_url": REMEDIATION_DOCS_URL,
                }
                for link in entry.remediations
            ],
        }
        for entry in selected
    ]


def _remediation_summary(entry: CheckCatalogEntry) -> str:
    return ", ".join(link.id for link in entry.remediations) or "-"


def render_text(entries: list[CheckCatalogEntry] | None = None) -> str:
    """Render a deterministic plain-text table for terminals."""
    selected = check_catalog() if entries is None else entries
    headers = ("TEST ID", "SEVERITY", "CATEGORY", "CHECK", "REMEDIATIONS")
    rows = [
        (
            entry.test_id,
            entry.severity,
            entry.category,
            entry.function,
            _remediation_summary(entry),
        )
        for entry in selected
    ]
    widths = [
        max([len(headers[index]), *(len(row[index]) for row in rows)])
        for index in range(len(headers))
    ]
    lines = [
        "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)),
        "  ".join("-" * width for width in widths),
    ]
    lines.extend(
        "  ".join(
            value.ljust(widths[index]) for index, value in enumerate(row)
        ).rstrip()
        for row in rows
    )
    return "\n".join(lines)


def _indent(text: str, prefix: str = "  ") -> list[str]:
    """Prefix every non-empty description line for aligned formatting."""
    return [f"{prefix}{line}" if line else line for line in text.splitlines()]


def render_detail(entries: list[CheckCatalogEntry]) -> str:
    """Render one or more checks as a readable detail block.

    A test ID can map to more than one historical check, so each match is
    rendered as its own block separated by a blank line.
    """
    blocks: list[str] = []
    for entry in entries:
        lines = [
            f"TEST ID      {entry.test_id}",
            f"CHECK        {entry.function}",
            f"TITLE        {entry.title}",
            f"CATEGORY     {entry.category}",
            f"SEVERITY     {entry.severity}",
            "DESCRIPTION",
            *_indent(entry.description),
            "REMEDIATIONS",
        ]
        if entry.remediations:
            lines.extend(
                f"  - {link.id} ({link.risk}): {link.title}"
                for link in entry.remediations
            )
            lines.append(f"  docs: {REMEDIATION_DOCS_URL}")
        else:
            lines.append("  none")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


__all__ = [
    "CHECK_MODULES",
    "REMEDIATION_DOCS_URL",
    "SEVERITIES",
    "CheckCatalogEntry",
    "RemediationLink",
    "catalog_as_dicts",
    "check_catalog",
    "filter_catalog",
    "find_checks",
    "render_detail",
    "render_text",
]

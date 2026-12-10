"""CycloneDX and SPDX software bills of materials for Auditless.

The SBOM describes the installed ``auditless`` package and the runtime
dependencies it declares. It is generated offline from package metadata
(no network, no lockfile download) and sorted by package URL so repeated
runs produce identical documents apart from the timestamp.

Roadmap item 106: ship CycloneDX + SPDX artifacts alongside the existing
container SBOM attestation. This module is the reusable, testable half;
release automation can call it without changing how images are signed.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

from . import __version__

CYCLONEDX_SPEC_VERSION = "1.5"
SPDX_SPEC_VERSION = "SPDX-2.3"
SPDX_DATA_LICENSE = "CC0-1.0"
_ROOT_NAME = "auditless"
_ROOT_ID = "SPDXRef-Package-auditless"


@dataclass(frozen=True)
class Component:
    """One dependency component with a deterministic PyPI package URL."""

    name: str
    version: str

    def __post_init__(self) -> None:
        """Normalize the name so documents and purls always agree."""
        object.__setattr__(self, "name", normalize_name(self.name))

    @property
    def purl(self) -> str:
        """Package URL (``pkg:pypi/name@version``) for this component."""
        return component_purl(self.name, self.version)

    @property
    def spdx_id(self) -> str:
        """Stable SPDX element identifier for this component."""
        safe = re.sub(r"[^A-Za-z0-9.-]", "-", self.name)
        return f"SPDXRef-Package-{safe}"


def normalize_name(name: str) -> str:
    """Normalize a distribution name per PEP 503 (lowercase, dashes)."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def component_purl(name: str, version: str) -> str:
    """Build a PyPI package URL with a percent-encoded version."""
    return f"pkg:pypi/{normalize_name(name)}@{quote(version, safe='.-_~')}"


def parse_requirement_name(requirement: str) -> str | None:
    """Extract the distribution name from a PEP 508 requirement string.

    Returns ``None`` for comments, options and empty lines. Extras,
    version specifiers and environment markers are ignored because the
    installed distribution already carries the authoritative version.
    """
    text = requirement.split(";", 1)[0].strip()
    if not text or text.startswith("#") or text.startswith("-"):
        return None
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", text)
    return match.group(1) if match else None


def _declared_requirements() -> list[str]:
    """Return installed metadata requires, or local requirements.txt."""
    declared: list[str] | None
    try:
        declared = metadata.requires(_ROOT_NAME)
    except metadata.PackageNotFoundError:
        declared = None
    if declared is not None:
        return [requirement for requirement in declared if requirement.strip()]
    local = Path(__file__).resolve().parent.parent / "requirements.txt"
    if not local.is_file():
        return []
    return [
        line.strip()
        for line in local.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def collect_installed_components(
    requirements: Iterable[str] | None = None,
) -> list[Component]:
    """Collect installed runtime dependencies as sorted components.

    Missing distributions are skipped instead of being guessed: an SBOM
    must describe what is actually installed. The document root
    (``auditless`` itself) is represented separately by the callers.
    """
    declared = (
        list(requirements) if requirements is not None else _declared_requirements()
    )
    found: dict[str, Component] = {}
    for requirement in declared:
        parsed = parse_requirement_name(requirement)
        if parsed is None:
            continue
        normalized = normalize_name(parsed)
        if normalized == _ROOT_NAME:
            continue
        try:
            installed = metadata.version(parsed)
        except metadata.PackageNotFoundError:
            continue
        found[normalized] = Component(normalized, installed)
    return [found[name] for name in sorted(found)]


def _sorted_components(components: Iterable[Component]) -> list[Component]:
    """De-duplicate components by purl and sort for deterministic output."""
    unique: dict[str, Component] = {}
    for component in components:
        unique[component.purl] = component
    return [unique[purl] for purl in sorted(unique)]


def _now() -> datetime:
    """Current UTC time, honoring SOURCE_DATE_EPOCH for reproducible runs."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        try:
            return datetime.fromtimestamp(int(epoch), tz=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _rfc3339(value: datetime | None) -> str:
    """Format an optional datetime as an RFC 3339 UTC timestamp."""
    moment = value or _now()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_cyclonedx(
    components: Iterable[Component],
    *,
    version: str = __version__,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON document for the given components."""
    deps = _sorted_components(components)
    root_purl = component_purl(_ROOT_NAME, version)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": _rfc3339(timestamp),
            "tools": [{"vendor": "Greg-2600", "name": _ROOT_NAME, "version": version}],
            "component": {
                "type": "application",
                "name": _ROOT_NAME,
                "version": version,
                "purl": root_purl,
                "bom-ref": root_purl,
            },
        },
        "components": [
            {
                "type": "library",
                "name": component.name,
                "version": component.version,
                "purl": component.purl,
                "bom-ref": component.purl,
            }
            for component in deps
        ],
        "dependencies": [
            {
                "ref": root_purl,
                "dependsOn": [component.purl for component in deps],
            }
        ],
    }


def _spdx_package(
    name: str,
    version: str,
    spdx_id: str,
    purl: str,
) -> dict[str, Any]:
    """Build one SPDX 2.3 package entry."""
    return {
        "SPDXID": spdx_id,
        "name": name,
        "versionInfo": version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }
        ],
    }


def build_spdx(
    components: Iterable[Component],
    *,
    version: str = __version__,
    timestamp: datetime | None = None,
) -> dict[str, Any]:
    """Build an SPDX 2.3 JSON document for the given components."""
    deps = _sorted_components(components)
    root_purl = component_purl(_ROOT_NAME, version)
    packages = [_spdx_package(_ROOT_NAME, version, _ROOT_ID, root_purl)]
    packages.extend(
        _spdx_package(
            component.name,
            component.version,
            component.spdx_id,
            component.purl,
        )
        for component in deps
    )
    relationships: list[dict[str, str]] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": _ROOT_ID,
        }
    ]
    relationships.extend(
        {
            "spdxElementId": _ROOT_ID,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": component.spdx_id,
        }
        for component in deps
    )
    return {
        "spdxVersion": SPDX_SPEC_VERSION,
        "dataLicense": SPDX_DATA_LICENSE,
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{_ROOT_NAME}-{version}",
        "documentNamespace": (
            f"https://github.com/Greg-2600/auditless/spdx/{_ROOT_NAME}-{version}"
        ),
        "creationInfo": {
            "created": _rfc3339(timestamp),
            "creators": [f"Tool: {_ROOT_NAME}-{version}"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def render_cyclonedx(
    components: Iterable[Component],
    *,
    version: str = __version__,
    timestamp: datetime | None = None,
) -> str:
    """Render a deterministic CycloneDX JSON document."""
    payload = build_cyclonedx(components, version=version, timestamp=timestamp)
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_spdx(
    components: Iterable[Component],
    *,
    version: str = __version__,
    timestamp: datetime | None = None,
) -> str:
    """Render a deterministic SPDX JSON document."""
    payload = build_spdx(components, version=version, timestamp=timestamp)
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"

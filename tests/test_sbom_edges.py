"""Edge-case tests for the offline SBOM generators (issue #349).

Covers empty component lists, duplicate and unusual package names and
versions, deterministic output ordering and invalid inputs for
``auditless/sbom.py``. Everything here is offline: package metadata
lookups are monkeypatched and no SSH or network access is involved.
"""

import json
import random
from datetime import datetime, timedelta, timezone
from importlib import metadata

import pytest

from auditless import sbom

FIXED = datetime(2026, 12, 31, 0, 0, tzinfo=timezone.utc)


def _fake_versions(versions: dict[str, str]):
    """Build a metadata.version stub keyed by PEP 503 normalized name."""

    def fake_version(name: str) -> str:
        normalized = sbom.normalize_name(name)
        if normalized not in versions:
            raise metadata.PackageNotFoundError(name)
        return versions[normalized]

    return fake_version


def _all_missing(name: str) -> str:
    raise metadata.PackageNotFoundError(name)


# ---------------------------------------------------------------------------
# Empty package lists
# ---------------------------------------------------------------------------


def test_sorted_components_of_empty_input() -> None:
    assert sbom._sorted_components([]) == []


def test_collect_installed_components_with_empty_requirements() -> None:
    assert sbom.collect_installed_components([]) == []


def test_build_cyclonedx_with_no_components() -> None:
    document = sbom.build_cyclonedx([], version="9.9.9", timestamp=FIXED)
    assert document["components"] == []
    assert document["dependencies"] == [
        {"ref": "pkg:pypi/auditless@9.9.9", "dependsOn": []}
    ]
    assert document["metadata"]["component"]["name"] == "auditless"


def test_build_spdx_with_no_components() -> None:
    document = sbom.build_spdx([], version="9.9.9", timestamp=FIXED)
    packages = document["packages"]
    assert len(packages) == 1
    assert packages[0]["name"] == "auditless"
    assert packages[0]["SPDXID"] == "SPDXRef-Package-auditless"
    assert document["relationships"] == [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Package-auditless",
        }
    ]


def test_renderers_accept_empty_components() -> None:
    cyclonedx = sbom.render_cyclonedx([], timestamp=FIXED)
    spdx = sbom.render_spdx([], timestamp=FIXED)
    for text, key, expected in (
        (cyclonedx, "bomFormat", "CycloneDX"),
        (spdx, "spdxVersion", "SPDX-2.3"),
    ):
        assert text.endswith("\n")
        assert json.loads(text)[key] == expected
    # Empty input must still be deterministic across renders.
    assert cyclonedx == sbom.render_cyclonedx([], timestamp=FIXED)
    assert spdx == sbom.render_spdx([], timestamp=FIXED)


# ---------------------------------------------------------------------------
# Duplicate package names
# ---------------------------------------------------------------------------


def test_sorted_components_dedupes_identical_purls() -> None:
    components = [
        sbom.Component("paramiko", "5.1.0"),
        sbom.Component("paramiko", "5.1.0"),
        sbom.Component("PyYAML", "6.0.3"),
    ]
    result = sbom._sorted_components(components)
    assert [(component.name, component.version) for component in result] == [
        ("paramiko", "5.1.0"),
        ("pyyaml", "6.0.3"),
    ]


def test_sorted_components_keeps_same_name_different_versions() -> None:
    components = [
        sbom.Component("alpha", "2.0"),
        sbom.Component("alpha", "1.0"),
    ]
    result = sbom._sorted_components(components)
    assert [component.purl for component in result] == [
        "pkg:pypi/alpha@1.0",
        "pkg:pypi/alpha@2.0",
    ]


def test_collect_installed_components_dedupes_name_spellings(monkeypatch) -> None:
    monkeypatch.setattr(
        sbom.metadata,
        "version",
        _fake_versions({"pyyaml": "6.0.3", "paramiko": "5.1.0"}),
    )
    components = sbom.collect_installed_components(
        ["PyYAML>=6", "pyyaml", "Py_Yaml", "py-yaml", "paramiko"]
    )
    assert [component.name for component in components] == ["paramiko", "pyyaml"]
    assert components[1].purl == "pkg:pypi/pyyaml@6.0.3"


def test_component_equality_ignores_name_spelling() -> None:
    upper = sbom.Component("PyYAML", "6.0.3")
    lower = sbom.Component("pyyaml", "6.0.3")
    assert upper == lower
    assert hash(upper) == hash(lower)
    assert upper.purl == lower.purl


# ---------------------------------------------------------------------------
# Unusual package names and versions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("zope.interface", "zope-interface"),
        ("My_Package", "my-package"),
        ("A__B..C", "a-b-c"),
        ("  PyYAML  ", "pyyaml"),
        ("typing-Extensions", "typing-extensions"),
        ("a-b_c.d", "a-b-c-d"),
    ],
)
def test_normalize_name_unusual_spellings(name: str, expected: str) -> None:
    assert sbom.normalize_name(name) == expected


def test_component_normalizes_and_sanitizes_name() -> None:
    component = sbom.Component("  My.Package_Name  ", "1.0")
    assert component.name == "my-package-name"
    assert component.purl == "pkg:pypi/my-package-name@1.0"
    assert component.spdx_id == "SPDXRef-Package-my-package-name"


@pytest.mark.parametrize(
    ("version", "expected_purl"),
    [
        ("2!1.0", "pkg:pypi/demo@2%211.0"),
        ("1.0/2", "pkg:pypi/demo@1.0%2F2"),
        ("1.0 beta", "pkg:pypi/demo@1.0%20beta"),
        ("1.0ü", "pkg:pypi/demo@1.0%C3%BC"),
        ("1.0+local", "pkg:pypi/demo@1.0%2Blocal"),
        ("", "pkg:pypi/demo@"),
        ("6.0.3", "pkg:pypi/demo@6.0.3"),
    ],
)
def test_component_purl_unusual_versions(version: str, expected_purl: str) -> None:
    assert sbom.component_purl("demo", version) == expected_purl


def test_build_cyclonedx_keeps_unusual_versions_encoded() -> None:
    components = [
        sbom.Component("demo", "2!1.0"),
        sbom.Component("my.pkg", "1.0+local"),
    ]
    document = sbom.build_cyclonedx(components, version="9.9.9", timestamp=FIXED)
    assert [component["purl"] for component in document["components"]] == [
        "pkg:pypi/demo@2%211.0",
        "pkg:pypi/my-pkg@1.0%2Blocal",
    ]


def test_build_documents_encode_root_version() -> None:
    timestamp = FIXED
    cyclonedx = sbom.build_cyclonedx([], version="1.0+local", timestamp=timestamp)
    assert (
        cyclonedx["metadata"]["component"]["purl"] == "pkg:pypi/auditless@1.0%2Blocal"
    )
    spdx = sbom.build_spdx([], version="1.0+local", timestamp=timestamp)
    assert spdx["name"] == "auditless-1.0+local"
    assert (
        spdx["packages"][0]["externalRefs"][0]["referenceLocator"]
        == "pkg:pypi/auditless@1.0%2Blocal"
    )


# ---------------------------------------------------------------------------
# Deterministic output ordering
# ---------------------------------------------------------------------------


def test_render_output_is_order_independent() -> None:
    components = [
        sbom.Component("paramiko", "5.1.0"),
        sbom.Component("PyYAML", "6.0.3"),
        sbom.Component("FastAPI", "0.115.0"),
        sbom.Component("uvicorn", "0.29.0"),
        sbom.Component("click", "8.1.7"),
        sbom.Component("httpx", "0.27.0"),
    ]
    shuffled = list(components)
    random.Random(349).shuffle(shuffled)
    assert sbom.render_cyclonedx(components, timestamp=FIXED) == (
        sbom.render_cyclonedx(shuffled, timestamp=FIXED)
    )
    assert sbom.render_spdx(components, timestamp=FIXED) == (
        sbom.render_spdx(shuffled, timestamp=FIXED)
    )


def test_documents_sort_components_by_purl() -> None:
    components = [
        sbom.Component("zeta", "1.0"),
        sbom.Component("alpha", "2.0"),
        sbom.Component("beta", "0.1"),
    ]
    cyclonedx = sbom.build_cyclonedx(components, version="9.9.9", timestamp=FIXED)
    purls = [component["purl"] for component in cyclonedx["components"]]
    assert purls == sorted(purls)
    assert purls == [
        "pkg:pypi/alpha@2.0",
        "pkg:pypi/beta@0.1",
        "pkg:pypi/zeta@1.0",
    ]
    assert cyclonedx["dependencies"][0]["dependsOn"] == purls

    spdx = sbom.build_spdx(components, version="9.9.9", timestamp=FIXED)
    names = [package["name"] for package in spdx["packages"]][1:]
    assert names == ["alpha", "beta", "zeta"]


def test_render_is_stable_across_repeated_calls() -> None:
    components = [
        sbom.Component("paramiko", "5.1.0"),
        sbom.Component("pyyaml", "6.0.3"),
    ]
    renders = {sbom.render_cyclonedx(components, timestamp=FIXED) for _ in range(3)}
    assert len(renders) == 1
    spdx_renders = {sbom.render_spdx(components, timestamp=FIXED) for _ in range(3)}
    assert len(spdx_renders) == 1


# ---------------------------------------------------------------------------
# Invalid inputs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "requirement",
    [
        "@@bad",
        ";",
        "   ",
        "!x",
        "(",
        "--global-option=x",
        "#",
        "",
    ],
)
def test_parse_requirement_name_rejects_invalid(requirement: str) -> None:
    assert sbom.parse_requirement_name(requirement) is None


def test_collect_installed_components_skips_invalid_and_uninstalled(
    monkeypatch,
) -> None:
    monkeypatch.setattr(sbom.metadata, "version", _all_missing)
    components = sbom.collect_installed_components(
        [
            "git+https://example.com/repo.git@v1",
            "# comment",
            "-r requirements.txt",
            "",
            "   ",
            "@@bad",
        ]
    )
    assert components == []


def test_collect_installed_components_accepts_generator(monkeypatch) -> None:
    monkeypatch.setattr(
        sbom.metadata,
        "version",
        _fake_versions({"paramiko": "5.1.0"}),
    )
    components = sbom.collect_installed_components(
        requirement for requirement in ["paramiko>=5", "# skip", ""]
    )
    assert [component.name for component in components] == ["paramiko"]


def test_collect_installed_components_never_includes_root(monkeypatch) -> None:
    monkeypatch.setattr(
        sbom.metadata,
        "version",
        _fake_versions({"auditless": "4.0.1", "paramiko": "5.1.0"}),
    )
    components = sbom.collect_installed_components(
        ["auditless==4.0.1", "paramiko", "auditless"]
    )
    assert [component.name for component in components] == ["paramiko"]


def test_now_with_empty_source_date_epoch_falls_back_to_now(monkeypatch) -> None:
    class FixedDateTime(datetime):
        @classmethod
        def fromtimestamp(cls, timestamp, tz=None):
            raise AssertionError("fromtimestamp must not run for an empty epoch")

        @classmethod
        def now(cls, tz=None):
            return FIXED

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "")
    monkeypatch.setattr(sbom, "datetime", FixedDateTime)
    assert sbom._now() == FIXED


def test_now_with_fractional_source_date_epoch_falls_back_to_now(
    monkeypatch,
) -> None:
    class FixedDateTime(datetime):
        @classmethod
        def fromtimestamp(cls, timestamp, tz=None):
            raise AssertionError("fromtimestamp must not run for a fractional epoch")

        @classmethod
        def now(cls, tz=None):
            return FIXED

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000.5")
    monkeypatch.setattr(sbom, "datetime", FixedDateTime)
    assert sbom._now() == FIXED


def test_now_with_negative_source_date_epoch(monkeypatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "-1")
    document = sbom.build_cyclonedx([], timestamp=None)
    assert document["metadata"]["timestamp"] == "1969-12-31T23:59:59Z"


def test_rfc3339_converts_non_utc_offsets() -> None:
    moment = datetime(
        2026, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    assert sbom._rfc3339(moment) == "2026-01-01T06:30:00Z"

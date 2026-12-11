"""Tests for the offline CycloneDX and SPDX SBOM generators (item 106)."""

import json
from datetime import datetime, timezone
from importlib import metadata

import pytest

from auditless import cli, sbom

FIXED = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)


def _components() -> list[sbom.Component]:
    return [
        sbom.Component("PyYAML", "6.0.3"),
        sbom.Component("paramiko", "5.1.0"),
    ]


def test_normalize_name_follows_pep503() -> None:
    assert sbom.normalize_name("PyYAML") == "pyyaml"
    assert sbom.normalize_name("zope.interface") == "zope-interface"
    assert sbom.normalize_name("My_Package") == "my-package"


def test_component_purl_encodes_version() -> None:
    assert sbom.component_purl("PyYAML", "6.0.3") == "pkg:pypi/pyyaml@6.0.3"
    assert sbom.component_purl("demo", "1.0+local") == "pkg:pypi/demo@1.0%2Blocal"


@pytest.mark.parametrize(
    ("requirement", "expected"),
    [
        ("paramiko>=4.0.1", "paramiko"),
        ("uvicorn[standard]>=0.29.0", "uvicorn"),
        ("pyyaml ; python_version >= '3.11'", "pyyaml"),
        ("# comment", None),
        ("-r requirements.txt", None),
        ("", None),
    ],
)
def test_parse_requirement_name(requirement: str, expected: str | None) -> None:
    assert sbom.parse_requirement_name(requirement) == expected


def test_collect_installed_components_filters_and_dedupes(monkeypatch) -> None:
    versions = {
        "paramiko": "5.1.0",
        "PyYAML": "6.0.3",
        "auditless": "4.0.1",
    }

    def fake_version(name: str) -> str:
        if name not in versions:
            raise metadata.PackageNotFoundError(name)
        return versions[name]

    monkeypatch.setattr(sbom.metadata, "version", fake_version)
    components = sbom.collect_installed_components(
        [
            "paramiko>=4.0.1",
            "pyyaml>=6",
            "PyYAML",
            "auditless==4.0.1",
            "missing-dist>=1",
            "# comment",
            "-r requirements.txt",
            "",
        ]
    )
    assert [component.name for component in components] == ["paramiko", "pyyaml"]
    assert components[0].purl == "pkg:pypi/paramiko@5.1.0"


def test_declared_requirements_prefers_installed_metadata(monkeypatch) -> None:
    monkeypatch.setattr(
        sbom.metadata,
        "requires",
        lambda _name: ["paramiko>=4.0.1", "", "pyyaml>=6.0", "   "],
    )
    assert sbom._declared_requirements() == ["paramiko>=4.0.1", "pyyaml>=6.0"]


def test_declared_requirements_fall_back_to_source_checkout(
    monkeypatch,
) -> None:
    def missing(_name: str) -> list[str]:
        raise metadata.PackageNotFoundError("auditless")

    monkeypatch.setattr(sbom.metadata, "requires", missing)
    declared = sbom._declared_requirements()
    assert any(name.startswith("paramiko") for name in declared)


def test_declared_requirements_empty_without_metadata_or_local_file(
    monkeypatch, tmp_path
) -> None:
    def missing(_name: str) -> list[str]:
        raise metadata.PackageNotFoundError("auditless")

    monkeypatch.setattr(sbom.metadata, "requires", missing)
    monkeypatch.setattr(sbom, "Path", lambda _path: tmp_path / "missing.txt")
    assert sbom._declared_requirements() == []


def test_build_cyclonedx_is_sorted_and_has_dependency_graph() -> None:
    document = sbom.build_cyclonedx(_components(), version="4.0.1", timestamp=FIXED)
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    assert document["metadata"]["timestamp"] == "2026-12-10T12:00:00Z"
    assert document["metadata"]["component"]["purl"] == ("pkg:pypi/auditless@4.0.1")
    assert [component["name"] for component in document["components"]] == [
        "paramiko",
        "pyyaml",
    ]
    assert document["dependencies"] == [
        {
            "ref": "pkg:pypi/auditless@4.0.1",
            "dependsOn": [
                "pkg:pypi/paramiko@5.1.0",
                "pkg:pypi/pyyaml@6.0.3",
            ],
        }
    ]


def test_build_spdx_has_packages_and_relationships() -> None:
    document = sbom.build_spdx(_components(), version="4.0.1", timestamp=FIXED)
    assert document["spdxVersion"] == "SPDX-2.3"
    assert document["dataLicense"] == "CC0-1.0"
    assert document["creationInfo"]["created"] == "2026-12-10T12:00:00Z"
    assert [package["name"] for package in document["packages"]] == [
        "auditless",
        "paramiko",
        "pyyaml",
    ]
    assert (
        document["packages"][1]["externalRefs"][0]["referenceLocator"]
        == "pkg:pypi/paramiko@5.1.0"
    )
    relationships = {
        relationship["relatedSpdxElement"]
        for relationship in document["relationships"]
        if relationship["relationshipType"] == "DEPENDS_ON"
    }
    assert relationships == {
        "SPDXRef-Package-paramiko",
        "SPDXRef-Package-pyyaml",
    }


def test_renderers_are_deterministic_and_deduplicate() -> None:
    first = sbom.render_cyclonedx(_components(), timestamp=FIXED)
    second = sbom.render_cyclonedx(
        list(reversed(_components())) + _components(), timestamp=FIXED
    )
    assert first == second
    assert json.loads(first)["bomFormat"] == "CycloneDX"

    spdx_first = sbom.render_spdx(_components(), timestamp=FIXED)
    spdx_second = sbom.render_spdx(list(reversed(_components())), timestamp=FIXED)
    assert spdx_first == spdx_second
    assert json.loads(spdx_first)["spdxVersion"] == "SPDX-2.3"


def test_source_date_epoch_pins_timestamp(monkeypatch) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    document = sbom.build_cyclonedx(_components())
    assert document["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"


def test_invalid_source_date_epoch_falls_back_to_now(monkeypatch) -> None:
    class FixedDateTime(datetime):
        @classmethod
        def fromtimestamp(cls, timestamp, tz=None):
            raise ValueError(timestamp)

        @classmethod
        def now(cls, tz=None):
            return FIXED

    monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-timestamp")
    monkeypatch.setattr(sbom, "datetime", FixedDateTime)
    assert sbom._now() == FIXED


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (FIXED, "2026-12-10T12:00:00Z"),
        (datetime(2026, 12, 10, 12, 0), "2026-12-10T12:00:00Z"),
    ],
)
def test_rfc3339_handles_aware_and_naive_datetimes(
    value: datetime, expected: str
) -> None:
    assert sbom._rfc3339(value) == expected


def _patch_components(monkeypatch) -> None:
    monkeypatch.setattr(
        sbom, "collect_installed_components", lambda *args, **kwargs: _components()
    )


def test_sbom_cli_writes_cyclonedx_file(tmp_path, monkeypatch) -> None:
    _patch_components(monkeypatch)
    target = tmp_path / "auditless.cdx.json"
    assert cli.main(["sbom", "--format", "cyclonedx", "--output", str(target)]) == 0
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["bomFormat"] == "CycloneDX"
    assert [component["name"] for component in document["components"]] == [
        "paramiko",
        "pyyaml",
    ]


def test_sbom_cli_defaults_to_cyclonedx_on_stdout(monkeypatch, capsys) -> None:
    _patch_components(monkeypatch)
    assert cli.main(["sbom"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["bomFormat"] == "CycloneDX"


def test_sbom_cli_renders_spdx_on_stdout(monkeypatch, capsys) -> None:
    _patch_components(monkeypatch)
    assert cli.main(["sbom", "--format", "spdx"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["spdxVersion"] == "SPDX-2.3"


def test_sbom_cli_help_and_invalid_format(capsys) -> None:
    assert cli.main(["sbom", "-h"]) == 0
    assert "cyclonedx" in capsys.readouterr().out
    assert cli.main(["sbom", "--format", "bogus"]) == 2

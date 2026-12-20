"""Offline checks for roadmap item 154: community health and triage."""

from __future__ import annotations

import importlib.util
import pathlib
import re
import types
from collections.abc import Iterator

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
GITHUB = ROOT / ".github"
LABELS_SCRIPT = ROOT / "scripts" / "sync_labels.py"
COMMUNITY_MARKDOWN = [
    GITHUB / "CONTRIBUTING.md",
    GITHUB / "PULL_REQUEST_TEMPLATE.md",
    GITHUB / "CODE_OF_CONDUCT.md",
]


def _labels_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("sync_labels", LABELS_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def _template(name: str) -> dict:
    return yaml.safe_load(_read(GITHUB / "ISSUE_TEMPLATE" / name))


def _template_labels() -> set[str]:
    labels: set[str] = set()
    for name in ("bug_report.yml", "feature_request.yml"):
        labels.update(_template(name).get("labels", []))
    dependabot = yaml.safe_load(_read(GITHUB / "dependabot.yml"))
    for update in dependabot["updates"]:
        labels.update(update.get("labels", []))
    return labels


def _local_links(path: pathlib.Path) -> Iterator[str]:
    pattern = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for match in pattern.finditer(_read(path)):
        target = match.group(1).split("#", 1)[0].strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        yield target


def test_canonical_labels_cover_templates_and_dependabot() -> None:
    """Every label referenced by templates or Dependabot is defined once."""
    module = _labels_module()
    labels = {entry["name"] for entry in module.load_labels()}
    assert {"bug", "enhancement", "triage"} <= labels
    assert {"good first issue", "help wanted", "roadmap"} <= labels
    assert _template_labels() <= labels


def test_duplicate_label_is_rejected(tmp_path: pathlib.Path) -> None:
    """A duplicated name would make gh updates order-dependent."""
    module = _labels_module()
    path = tmp_path / "labels.yml"
    path.write_text(
        "- name: bug\n  color: d73a4a\n  description: One\n"
        "- name: bug\n  color: d73a4a\n  description: Two\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate label"):
        module.load_labels(path)


def test_invalid_label_color_is_rejected(tmp_path: pathlib.Path) -> None:
    """GitHub labels require a six-digit hex color."""
    module = _labels_module()
    path = tmp_path / "labels.yml"
    path.write_text(
        "- name: bug\n  color: red\n  description: Not a hex color\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="six-digit hex color"):
        module.load_labels(path)


def test_sync_labels_dry_run_and_apply_are_offline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Dry-run only prints, while --apply delegates to the injected runner."""
    module = _labels_module()
    labels = module.load_labels()
    assert module.main([]) == 0
    out = capsys.readouterr().out
    assert "gh label create bug" in out
    assert "gh label create 'good first issue'" in out

    calls: list[list[str]] = []

    def fake_apply(entries: list[dict[str, str]]) -> None:
        calls.extend(module.gh_command(entry) for entry in entries)

    monkeypatch.setattr(module, "apply_labels", fake_apply)
    assert module.main(["--apply"]) == 0
    assert len(calls) == len(labels)
    assert calls[0][:4] == ["gh", "label", "create", "bug"]
    assert calls[0][-1] == "--force"


def test_issue_config_closes_blank_issues_and_routes_reports() -> None:
    """Blank issues are disabled and sensitive reports get a private route."""
    config = yaml.safe_load(_read(GITHUB / "ISSUE_TEMPLATE" / "config.yml"))
    assert config["blank_issues_enabled"] is False
    urls = {link["url"] for link in config["contact_links"]}
    assert "https://github.com/Greg-2600/auditless/security/advisories/new" in urls
    assert "https://github.com/Greg-2600/auditless/discussions" in urls
    assert "https://github.com/Greg-2600/auditless/labels/good%20first%20issue" in urls


def test_bug_template_lists_current_distros_and_version() -> None:
    """Bug reports should not send users to EOL releases or a stale version."""
    text = _read(GITHUB / "ISSUE_TEMPLATE" / "bug_report.yml")
    for stale in ("Ubuntu 20.04", "Debian 11", "CentOS 8", '"2.0.0"'):
        assert stale not in text
    for current in ("Ubuntu 24.04", "Debian 13", "Rocky Linux 9", "AlmaLinux 9"):
        assert current in text
    assert "auditless --version" in text


def test_feature_template_checks_discussions_and_roadmap() -> None:
    """Feature requests point at the live discussions and roadmap pages."""
    text = _read(GITHUB / "ISSUE_TEMPLATE" / "feature_request.yml")
    assert "https://github.com/Greg-2600/auditless/discussions" in text
    assert "../../discussions" not in text
    assert "../../ROADMAP.md" in text


def test_community_markdown_relative_links_resolve() -> None:
    """Community docs never point at a file that does not exist."""
    missing = []
    for path in COMMUNITY_MARKDOWN:
        for target in _local_links(path):
            if not (path.parent / target).resolve().exists():
                missing.append(f"{path.relative_to(ROOT)} -> {target}")
    assert missing == []


def test_code_of_conduct_uses_confidential_contact() -> None:
    """The enforcement contact is real and never a placeholder address."""
    text = _read(GITHUB / "CODE_OF_CONDUCT.md")
    assert "example.com" not in text
    assert text.count("security/advisories/new") >= 2
    assert "confidential" in text.lower()


def test_contributing_documents_good_first_issue_workflow() -> None:
    """Contributors can find labels, the sync script, and the starter label."""
    text = _read(GITHUB / "CONTRIBUTING.md")
    assert "## Labels and triage" in text
    assert "good first issue" in text
    assert "python scripts/sync_labels.py --apply" in text
    assert "labels/good%20first%20issue" in text


def test_pull_request_template_names_roadmap_item_and_labels() -> None:
    """PRs state their roadmap item and link to a live contribution guide."""
    text = _read(GITHUB / "PULL_REQUEST_TEMPLATE.md")
    assert "## Roadmap / Backlog" in text
    assert "ROADMAP.md" in text
    assert "[CONTRIBUTING.md](CONTRIBUTING.md)" in text
    assert "../CONTRIBUTING.md" not in text


def test_roadmap_marks_item_154_done() -> None:
    """The backlog reflects the shipped community-health work."""
    assert "- [x] 154 —" in _read(ROOT / "ROADMAP.md")

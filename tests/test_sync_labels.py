"""Offline edge-case tests for ``scripts/sync_labels.py``."""

from __future__ import annotations

import importlib.util
import subprocess
import types
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SYNC_SCRIPT = ROOT / "scripts" / "sync_labels.py"
VALID_LABEL = "- name: bug\n  color: d73a4a\n  description: Something is not working\n"


def _load_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("sync_labels_edges", SYNC_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_labels(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "labels.yml"
    path.write_text(content, encoding="utf-8")
    return path


def test_load_labels_normalizes_entries(tmp_path: Path) -> None:
    """Names, colors, and descriptions are trimmed and colors lose ``#``."""
    module = _load_module()
    path = _write_labels(
        tmp_path,
        "- name: '  good first issue  '\n"
        "  color: ' #A1B2C3 '\n"
        "  description: '  Newcomer-friendly task  '\n",
    )
    assert module.load_labels(path) == [
        {
            "name": "good first issue",
            "color": "A1B2C3",
            "description": "Newcomer-friendly task",
        }
    ]


def test_load_labels_accepts_uppercase_hex_and_boundary_lengths(
    tmp_path: Path,
) -> None:
    """Boundary-length names and descriptions remain valid."""
    module = _load_module()
    name = "n" * 50
    description = "d" * 100
    path = _write_labels(
        tmp_path,
        f"- name: {name}\n  color: ABCDEF\n  description: {description}\n",
    )
    assert module.load_labels(path)[0] == {
        "name": name,
        "color": "ABCDEF",
        "description": description,
    }


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "YAML list"),
        ("name: bug\ncolor: d73a4a\ndescription: x\n", "YAML list"),
        ("[]\n", "at least one label"),
        ("- just-a-string\n", "must be a mapping"),
        ("- color: d73a4a\n  description: Missing name\n", "must not be empty"),
        (
            "- name: '   '\n  color: d73a4a\n  description: Blank name\n",
            "must not be empty",
        ),
        (
            "- name: bug\n  color: d73a4a\n  description: One\n"
            "- name: bug\n  color: d73a4a\n  description: Two\n",
            "duplicate label",
        ),
        (
            "- name: bug\n  color: d73a4a\n  description: '  '\n",
            "needs a description",
        ),
        (
            "- name: bug\n  description: Missing color\n",
            "six-digit hex color",
        ),
        (
            "- name: bug\n  color: '#12345'\n  description: Too short\n",
            "six-digit hex color",
        ),
        (
            "- name: bug\n  color: '1234567'\n  description: Too long\n",
            "six-digit hex color",
        ),
        (
            "- name: bug\n  color: 'zzzzzz'\n  description: Not hex\n",
            "six-digit hex color",
        ),
        (
            f"- name: {'n' * 51}\n  color: d73a4a\n  description: Long name\n",
            "longer than 50 chars",
        ),
        (
            f"- name: bug\n  color: d73a4a\n  description: {'d' * 101}\n",
            "longer than 100 chars",
        ),
    ],
)
def test_load_labels_rejects_malformed_input(
    tmp_path: Path, content: str, message: str
) -> None:
    """Malformed label files fail with a specific validation error."""
    module = _load_module()
    path = _write_labels(tmp_path, content)
    with pytest.raises(ValueError, match=message):
        module.load_labels(path)


def test_load_labels_raises_yaml_error_for_broken_syntax(tmp_path: Path) -> None:
    """Invalid YAML surfaces as a YAML error rather than a partial list."""
    module = _load_module()
    path = _write_labels(tmp_path, "- name: [unterminated\n")
    with pytest.raises(yaml.YAMLError):
        module.load_labels(path)


def test_load_labels_raises_os_error_when_file_missing(tmp_path: Path) -> None:
    """A missing label file is reported as an OS error."""
    module = _load_module()
    with pytest.raises(OSError):
        module.load_labels(tmp_path / "missing.yml")


def test_gh_command_renders_all_fields_and_force() -> None:
    """Each command includes the label fields plus ``--force`` for updates."""
    module = _load_module()
    label = {
        "name": "good first issue",
        "color": "0e8a16",
        "description": "Newcomer-friendly task",
    }
    assert module.gh_command(label) == [
        "gh",
        "label",
        "create",
        "good first issue",
        "--color",
        "0e8a16",
        "--description",
        "Newcomer-friendly task",
        "--force",
    ]


def test_render_commands_shell_quotes_special_characters() -> None:
    """Rendered commands quote names and descriptions for a shell."""
    module = _load_module()
    labels = [
        {
            "name": "good first issue",
            "color": "7057ff",
            "description": "Newcomer's clear, small scope",
        },
        {
            "name": "security",
            "color": "b60205",
            "description": "Security-sensitive change; avoid $detail",
        },
    ]
    rendered = module.render_commands(labels).splitlines()
    assert rendered == [
        "gh label create 'good first issue' --color 7057ff "
        "--description 'Newcomer'\"'\"'s clear, small scope' --force",
        "gh label create security --color b60205 "
        "--description 'Security-sensitive change; avoid $detail' --force",
    ]


def test_apply_labels_updates_existing_and_creates_missing() -> None:
    """Every desired label is pushed with ``--force`` to update existing ones."""
    module = _load_module()
    desired = [
        {"name": "bug", "color": "d73a4a", "description": "Updated description"},
        {"name": "triage", "color": "fbca04", "description": "Needs triage"},
    ]
    existing = {
        "bug": {"color": "ffffff", "description": "Stale description"},
        "obsolete": {"color": "000000", "description": "Not in labels.yml"},
    }
    runner_calls: list[tuple[list[str], bool]] = []

    def fake_runner(command: list[str], **kwargs: Any) -> None:
        runner_calls.append((command, bool(kwargs.get("check"))))
        name = command[3]
        color = command[command.index("--color") + 1]
        description = command[command.index("--description") + 1]
        existing[name] = {"color": color, "description": description}

    module.apply_labels(desired, runner=fake_runner)
    assert runner_calls == [(module.gh_command(entry), True) for entry in desired]
    for entry in desired:
        assert existing[entry["name"]] == {
            "color": entry["color"],
            "description": entry["description"],
        }


def test_apply_labels_propagates_runner_failure() -> None:
    """A failed ``gh`` call is not swallowed by ``apply_labels``."""
    module = _load_module()
    label = {"name": "bug", "color": "d73a4a", "description": "Broken"}

    def failing_runner(command: list[str], **kwargs: Any) -> None:
        raise subprocess.CalledProcessError(1, command)

    with pytest.raises(subprocess.CalledProcessError):
        module.apply_labels([label], runner=failing_runner)


def test_main_dry_run_prints_commands_without_applying(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without ``--apply`` main only prints shell-quoted commands."""
    module = _load_module()
    labels = [
        {"name": "bug", "color": "d73a4a", "description": "Something is not working"}
    ]
    monkeypatch.setattr(module, "load_labels", lambda: labels)

    def unexpected_apply(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("dry run must not call apply_labels")

    monkeypatch.setattr(module, "apply_labels", unexpected_apply)
    assert module.main([]) == 0
    captured = capsys.readouterr()
    assert captured.out == module.render_commands(labels) + "\n"
    assert captured.err == ""


def test_main_apply_reports_success_and_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--apply`` prints the count on success and returns 1 on runner failure."""
    module = _load_module()
    labels = [
        {"name": "bug", "color": "d73a4a", "description": "One"},
        {"name": "triage", "color": "fbca04", "description": "Two"},
    ]
    applied: list[list[dict[str, str]]] = []

    monkeypatch.setattr(module, "load_labels", lambda: labels)

    def fake_apply(entries: list[dict[str, str]]) -> None:
        applied.append(list(entries))

    monkeypatch.setattr(module, "apply_labels", fake_apply)
    assert module.main(["--apply"]) == 0
    captured = capsys.readouterr()
    assert applied == [labels]
    assert captured.out == "applied 2 labels\n"
    assert captured.err == ""

    def failing_apply(entries: list[dict[str, str]]) -> None:
        raise subprocess.CalledProcessError(1, ["gh"])

    monkeypatch.setattr(module, "apply_labels", failing_apply)
    assert module.main(["--apply"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "could not apply labels" in captured.err


@pytest.mark.parametrize(
    "error",
    [
        OSError("missing labels.yml"),
        ValueError("labels file must define at least one label"),
        yaml.YAMLError("bad yaml"),
    ],
)
def test_main_reports_load_errors_with_exit_code_two(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
) -> None:
    """Load failures print an error to stderr and return exit code 2."""
    module = _load_module()

    def failing_load() -> list[dict[str, str]]:
        raise error

    monkeypatch.setattr(module, "load_labels", failing_load)
    assert module.main([]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: {error}\n"

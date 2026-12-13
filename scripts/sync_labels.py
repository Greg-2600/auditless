"""Create or update GitHub labels from ``.github/labels.yml``.

Usage::

    python scripts/sync_labels.py            # print commands (dry run)
    python scripts/sync_labels.py --apply    # apply with the gh CLI

The label file is the single source of truth used by issue templates and
Dependabot. ``--apply`` is never run by the test suite or CI; tests only
exercise parsing and command rendering offline.
"""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Sequence

import yaml

ROOT = Path(__file__).resolve().parent.parent
LABELS = ROOT / ".github" / "labels.yml"
_COLOR_RE = re.compile(r"^[0-9a-fA-F]{6}$")
_MAX_NAME = 50
_MAX_DESCRIPTION = 100


def load_labels(path: Path = LABELS) -> list[dict[str, str]]:
    """Parse and validate the label file, returning canonical mappings."""
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("labels file must contain a YAML list")
    labels: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            raise ValueError("each label must be a mapping")
        name = str(entry.get("name", "")).strip()
        color = str(entry.get("color", "")).strip().lstrip("#")
        description = str(entry.get("description", "")).strip()
        if not name:
            raise ValueError("label name must not be empty")
        if name in seen:
            raise ValueError(f"duplicate label {name!r}")
        if not _COLOR_RE.fullmatch(color):
            raise ValueError(f"label {name!r} needs a six-digit hex color")
        if len(name) > _MAX_NAME:
            raise ValueError(f"label {name!r} is longer than {_MAX_NAME} chars")
        if not description:
            raise ValueError(f"label {name!r} needs a description")
        if len(description) > _MAX_DESCRIPTION:
            raise ValueError(
                f"label {name!r} description is longer than {_MAX_DESCRIPTION} chars"
            )
        seen.add(name)
        labels.append({"name": name, "color": color, "description": description})
    if not labels:
        raise ValueError("labels file must define at least one label")
    return labels


def gh_command(label: dict[str, str]) -> list[str]:
    """Return the ``gh label create`` argument vector for one label."""
    return [
        "gh",
        "label",
        "create",
        label["name"],
        "--color",
        label["color"],
        "--description",
        label["description"],
        "--force",
    ]


def render_commands(labels: Sequence[dict[str, str]]) -> str:
    """Render the commands as one shell-quoted line per label."""
    return "\n".join(shlex.join(gh_command(label)) for label in labels)


def apply_labels(
    labels: Sequence[dict[str, str]],
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    """Run ``gh label create ... --force`` for every label."""
    for label in labels:
        runner(gh_command(label), check=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="run gh instead of printing the commands",
    )
    options = parser.parse_args(argv)
    try:
        labels = load_labels()
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not options.apply:
        print(render_commands(labels))
        return 0
    try:
        apply_labels(labels)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"error: could not apply labels: {exc}", file=sys.stderr)
        return 1
    print(f"applied {len(labels)} labels")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

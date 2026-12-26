"""CSV and JSON host inventory import and export.

Each row is validated on its own. Invalid rows are reported and skipped;
valid rows still apply. Passwords and private keys are refused so a
spreadsheet cannot persist credentials. Re-import matches an existing
host by hostname and username.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .store import decode_tags, normalize_tags

MAX_IMPORT_ROWS = 500
MAX_IMPORT_CHARS = 1_000_000

EXPORT_COLUMNS = (
    "name",
    "hostname",
    "port",
    "username",
    "auth",
    "jump_hostname",
    "jump_port",
    "jump_username",
    "jump_auth",
    "tags",
)

_SECRET_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "private_key",
        "key",
        "ssh_password",
        "ssh_key",
    }
)
_PORT_KEYS = frozenset({"port", "jump_port"})
_JSON_SHAPE = 'JSON inventory must be a list of hosts or {"hosts": [...]}'


@dataclass(frozen=True)
class ImportRow:
    """One validated host, tagged with its source row number."""

    row: int
    name: str
    hostname: str
    username: str
    port: int
    auth: str
    jump_hostname: str = ""
    jump_port: int = 22
    jump_username: str = ""
    jump_auth: str = "password"
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class RowIssue:
    """A skipped inventory row and the reason it was not applied."""

    row: int
    detail: str


def parse_inventory(
    fmt: str,
    text: str = "",
    hosts: list[Any] | None = None,
) -> tuple[list[ImportRow], list[RowIssue]]:
    """Parse CSV text, JSON text, or a list of host objects.

    Document-level problems (bad format, empty file, unreadable JSON,
    too many rows) raise ``ValueError``. Row problems are returned.
    """
    kind = (fmt or "").strip().lower()
    if kind not in {"csv", "json"}:
        raise ValueError("format must be csv or json")
    if len(text) > MAX_IMPORT_CHARS:
        raise ValueError(f"inventory exceeds {MAX_IMPORT_CHARS} characters")
    body = text[1:] if text.startswith("\ufeff") else text
    if hosts is not None and body.strip():
        raise ValueError("provide either text or hosts, not both")
    if hosts is not None:
        if kind != "json":
            raise ValueError("hosts list is only valid when format is json")
        records = _object_records(hosts)
    elif kind == "csv":
        records = _csv_records(body)
    else:
        records = _json_records(body)
    return _validate_records(records)


def plan_import(
    rows: Sequence[ImportRow], existing: Sequence[Mapping[Any, Any]]
) -> tuple[list[tuple[str | None, ImportRow]], list[RowIssue]]:
    """Pair each row with an existing host id, or None to create one.

    Two saved hosts with the same hostname and username are left unchanged
    and reported. The caller applies the returned plan.
    """
    grouped: dict[tuple[str, str], list[str]] = {}
    for host in existing:
        identity = (str(host.get("hostname", "")), str(host.get("username", "")))
        grouped.setdefault(identity, []).append(str(host.get("id", "")))
    planned: list[tuple[str | None, ImportRow]] = []
    issues: list[RowIssue] = []
    for row in rows:
        matches = grouped.get((row.hostname, row.username), [])
        if len(matches) > 1:
            issues.append(
                RowIssue(
                    row.row,
                    "more than one saved host matches this hostname and username",
                )
            )
            continue
        planned.append((matches[0] if matches else None, row))
    return planned, issues


def render_csv(rows: Iterable[Mapping[str, Any]]) -> str:
    """Render hosts as CSV. Formula-like cells are prefixed so spreadsheets do not execute them."""
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer, fieldnames=list(EXPORT_COLUMNS), lineterminator="\n"
    )
    writer.writeheader()
    for row in rows:
        record = export_record(row)
        cells: dict[str, str] = {}
        for key in EXPORT_COLUMNS:
            value = record[key]
            if isinstance(value, list):
                value = ";".join(value)
            cells[key] = _formula_guard(value)
        writer.writerow(cells)
    return buffer.getvalue()


def render_json(
    rows: Iterable[Mapping[str, Any]],
) -> list[dict[str, str | int | list[str]]]:
    """Render hosts as JSON objects. Keys and passwords are omitted."""
    return [export_record(row) for row in rows]


def export_record(row: Mapping[str, Any]) -> dict[str, str | int | list[str]]:
    """Public inventory fields for one host. Secret material is not copied."""
    record: dict[str, str | int | list[str]] = {}
    for key in EXPORT_COLUMNS:
        if key == "tags":
            record[key] = _export_tags(row.get("tags"))
            continue
        value = row.get(key, "")
        if key in _PORT_KEYS:
            record[key] = _export_port(value)
        elif key in {"auth", "jump_auth"}:
            text = "" if value is None else str(value)
            record[key] = text or "password"
        else:
            record[key] = "" if value is None else str(value)
    return record


def _export_tags(value: object) -> list[str]:
    if isinstance(value, str) and value.strip().startswith("["):
        return decode_tags(value)
    if isinstance(value, str):
        try:
            return normalize_tags(value)
        except ValueError:
            return []
    if isinstance(value, (list, tuple)):
        try:
            return normalize_tags(value)
        except ValueError:
            return []
    return []


def _export_port(value: object) -> int:
    if isinstance(value, bool) or value is None or value == "":
        return 22
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 22


def _formula_guard(value: object) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def _object_records(
    hosts: list[Any],
) -> list[tuple[int, dict[str, object] | None]]:
    if not hosts:
        raise ValueError("inventory has no host rows")
    if len(hosts) > MAX_IMPORT_ROWS:
        raise ValueError(f"inventory exceeds {MAX_IMPORT_ROWS} hosts")
    records: list[tuple[int, dict[str, object] | None]] = []
    for number, item in enumerate(hosts, start=1):
        if isinstance(item, dict):
            records.append((number, _normalize(item)))
        else:
            records.append((number, None))
    return records


def _json_records(text: str) -> list[tuple[int, dict[str, object] | None]]:
    if not text.strip():
        raise ValueError("inventory has no host rows")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("inventory is not valid JSON") from exc
    if isinstance(payload, dict):
        inner = payload.get("hosts")
        if not isinstance(inner, list):
            raise ValueError(_JSON_SHAPE)
        payload = inner
    if not isinstance(payload, list):
        raise ValueError(_JSON_SHAPE)
    return _object_records(payload)


def _csv_records(text: str) -> list[tuple[int, dict[str, object] | None]]:
    if not text.strip():
        raise ValueError("inventory has no host rows")
    first = next((line for line in text.splitlines() if line.strip()), "")
    delimiter = "\t" if "\t" in first else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if not reader.fieldnames or not any(
        str(name).strip() for name in reader.fieldnames if name is not None
    ):
        raise ValueError("CSV inventory needs a header row")
    records: list[tuple[int, dict[str, object] | None]] = []
    for number, raw in enumerate(reader, start=2):
        normalized = _normalize(raw)
        if not any(_nonempty(value) for value in normalized.values()):
            continue
        records.append((number, normalized))
    if not records:
        raise ValueError("inventory has no host rows")
    if len(records) > MAX_IMPORT_ROWS:
        raise ValueError(f"inventory exceeds {MAX_IMPORT_ROWS} hosts")
    return records


def _validate_records(
    records: list[tuple[int, dict[str, object] | None]],
) -> tuple[list[ImportRow], list[RowIssue]]:
    accepted: list[ImportRow] = []
    issues: list[RowIssue] = []
    seen: dict[tuple[str, str], int] = {}
    for number, raw in records:
        if raw is None:
            issues.append(RowIssue(number, "host must be an object"))
            continue
        row, issue = _validate_row(number, raw)
        if row is None:
            issues.append(issue or RowIssue(number, "host must be an object"))
            continue
        identity = (row.hostname, row.username)
        prior = seen.get(identity)
        if prior is not None:
            issues.append(
                RowIssue(
                    number,
                    f"duplicate hostname and username of row {prior}",
                )
            )
            continue
        seen[identity] = number
        accepted.append(row)
    issues.sort(key=lambda item: item.row)
    return accepted, issues


def _validate_row(
    number: int, raw: dict[str, object]
) -> tuple[ImportRow | None, RowIssue | None]:
    if any(_nonempty(raw.get(key)) for key in _SECRET_KEYS):
        return None, RowIssue(
            number,
            "passwords and private keys are not imported; "
            "save the host, then upload a key",
        )
    problems: list[str] = []
    name = _optional_text(raw, "name", "name", problems)
    hostname = _optional_text(raw, "hostname", "hostname", problems)
    username = _optional_text(raw, "username", "username", problems)
    jump_hostname = _optional_text(raw, "jump_hostname", "jump hostname", problems)
    jump_username = _optional_text(raw, "jump_username", "jump username", problems)
    _check_label(name, "name", problems, required=True, max_len=128, no_space=False)
    _check_label(
        hostname,
        "hostname",
        problems,
        required=True,
        max_len=253,
        no_space=True,
    )
    _check_label(
        username,
        "username",
        problems,
        required=True,
        max_len=64,
        no_space=True,
    )
    _check_label(
        jump_hostname,
        "jump hostname",
        problems,
        required=False,
        max_len=253,
        no_space=True,
    )
    _check_label(
        jump_username,
        "jump username",
        problems,
        required=False,
        max_len=64,
        no_space=True,
    )
    port = _port(raw, "port", "port", problems, 22)
    jump_port = _port(raw, "jump_port", "jump port", problems, 22)
    auth = _auth(raw, "auth", "auth", problems)
    jump_auth = _auth(raw, "jump_auth", "jump auth", problems)
    tags = _tags(raw, problems)
    if problems:
        return None, RowIssue(number, "; ".join(problems))
    return (
        ImportRow(
            row=number,
            name=name,
            hostname=hostname,
            username=username,
            port=port,
            auth=auth,
            jump_hostname=jump_hostname,
            jump_port=jump_port,
            jump_username=jump_username,
            jump_auth=jump_auth,
            tags=tuple(tags),
        ),
        None,
    )


def _optional_text(
    raw: Mapping[str, object], key: str, label: str, problems: list[str]
) -> str:
    if key not in raw or raw[key] is None:
        return ""
    try:
        return _text(raw[key])
    except ValueError:
        problems.append(f"{label} must be text")
        return ""


def _text(value: object) -> str:
    if (
        isinstance(value, bool)
        or isinstance(value, float)
        or not isinstance(value, (str, int))
    ):
        raise ValueError("must be text")
    return _unformula(str(value).strip())


def _unformula(value: str) -> str:
    if len(value) > 1 and value[0] == "'" and value[1] in "=+-@":
        return value[1:]
    return value


def _check_label(
    value: str,
    label: str,
    problems: list[str],
    *,
    required: bool,
    max_len: int,
    no_space: bool,
) -> None:
    if any(item.startswith(f"{label} must be text") for item in problems):
        return
    if not value:
        if required:
            problems.append(f"{label} is required")
        return
    if len(value) > max_len:
        problems.append(f"{label} must be {max_len} characters or fewer")
    elif _has_control(value):
        problems.append(f"{label} contains a control character")
    elif no_space and any(char.isspace() for char in value):
        problems.append(f"{label} cannot contain whitespace")


def _has_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _port(
    raw: Mapping[str, object],
    key: str,
    label: str,
    problems: list[str],
    default: int,
) -> int:
    if key not in raw or raw[key] is None or raw[key] == "":
        return default
    value = raw[key]
    number: int | None = None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return default
        if text.isdigit():
            number = int(text)
    elif isinstance(value, int) and not isinstance(value, bool):
        number = value
    if number is None or number < 1 or number > 65535:
        problems.append(f"{label} must be an integer from 1 to 65535")
        return default
    return number


def _auth(raw: Mapping[str, object], key: str, label: str, problems: list[str]) -> str:
    if key not in raw or raw[key] is None or raw[key] == "":
        return "password"
    try:
        text = _text(raw[key]).lower()
    except ValueError:
        problems.append(f"{label} must be text")
        return "password"
    if text in {"", "password", "key"}:
        return text or "password"
    problems.append(f"{label} must be password or key")
    return "password"


def _tags(raw: Mapping[str, object], problems: list[str]) -> list[str]:
    if "tags" not in raw or raw["tags"] is None:
        return []
    value = raw["tags"]
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                value = json.loads(text)
            except ValueError:
                problems.append("tags must be a list or separated text")
                return []
        elif ";" in text:
            value = text.split(";")
        else:
            value = text.split(",")
    if not isinstance(value, (list, tuple)):
        problems.append("tags must be a list of strings or separated text")
        return []
    try:
        return normalize_tags(value)
    except ValueError as exc:
        problems.append(str(exc))
        return []


def _nonempty(value: object) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return True


def _normalize(raw: Mapping[Any, Any]) -> dict[str, object]:
    normalized: dict[str, object] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            continue
        normalized[_norm_key(key)] = value
    return normalized


def _norm_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")

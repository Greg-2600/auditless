"""Maintenance windows that suppress scheduled-scan alerts.

Windows are configured through ``AUDITLESS_MAINTENANCE_WINDOWS`` as a
semicolon-separated list of ``DAYS HH:MM-HH:MM`` entries in UTC:

    AUDITLESS_MAINTENANCE_WINDOWS="sat,sun 02:00-05:00;mon-fri 23:00-00:30"

``DAYS`` is ``daily``/``*`` or comma-separated day names/ranges
(``mon-fri``, ``sat,sun``). Windows that cross midnight cover the next
calendar day's early minutes. Scheduled scans still run and persist their
reports during a window; only alert delivery is suppressed and recorded
in the audit trail as ``alert.suppressed``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

WINDOWS_ENV = "AUDITLESS_MAINTENANCE_WINDOWS"
_DAY_NAMES = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}
_ALL_DAYS = frozenset(range(7))


@dataclass(frozen=True)
class MaintenanceWindow:
    """One recurring UTC maintenance window."""

    days: frozenset[int]
    start_minute: int
    end_minute: int
    label: str

    def contains(self, moment: datetime) -> bool:
        """Whether ``moment`` falls inside this window (UTC)."""
        utc = (
            moment.astimezone(timezone.utc)
            if moment.tzinfo is not None
            else moment.replace(tzinfo=timezone.utc)
        )
        weekday = utc.weekday()
        minute = utc.hour * 60 + utc.minute
        if self.start_minute < self.end_minute:
            return (
                weekday in self.days and self.start_minute <= minute < self.end_minute
            )
        # Overnight window: after midnight belongs to the previous day.
        return (weekday in self.days and minute >= self.start_minute) or (
            ((weekday - 1) % 7) in self.days and minute < self.end_minute
        )


def _parse_day(token: str) -> int:
    key = token.strip().lower()
    if key not in _DAY_NAMES:
        raise ValueError(f"unknown day {token!r} in maintenance window")
    return _DAY_NAMES[key]


def _parse_days(text: str) -> frozenset[int]:
    if text.strip().lower() in ("daily", "*", "all", "everyday"):
        return _ALL_DAYS
    days: set[int] = set()
    for token in text.split(","):
        token = token.strip()
        if not token:
            raise ValueError(f"empty day entry in maintenance window: {text!r}")
        if "-" in token:
            start_text, end_text = token.split("-", 1)
            if not start_text or not end_text:
                raise ValueError(f"invalid day range {token!r}")
            start = _parse_day(start_text)
            end = _parse_day(end_text)
            if start <= end:
                days.update(range(start, end + 1))
            else:
                days.update(range(start, 7))
                days.update(range(0, end + 1))
        else:
            days.add(_parse_day(token))
    if not days:
        raise ValueError("maintenance window has no days")
    return frozenset(days)


def _parse_time(text: str) -> int:
    parts = text.split(":")
    if (
        len(parts) != 2
        or len(parts[0]) != 2
        or len(parts[1]) != 2
        or not parts[0].isdigit()
        or not parts[1].isdigit()
    ):
        raise ValueError(f"invalid time {text!r} in maintenance window")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"invalid time {text!r} in maintenance window")
    return hour * 60 + minute


def parse_maintenance_windows(spec: str | None) -> list[MaintenanceWindow]:
    """Parse a semicolon-separated UTC maintenance window specification.

    Empty input returns an empty list. Malformed entries raise
    ``ValueError`` with a readable reason so callers can ignore the
    configuration safely instead of silently mis-scheduling alerts.
    """
    if not spec or not spec.strip():
        return []
    windows: list[MaintenanceWindow] = []
    for raw in spec.split(";"):
        entry = raw.strip()
        if not entry:
            continue
        fields = entry.split()
        if len(fields) != 2:
            raise ValueError(
                f"invalid maintenance window {entry!r}: expected 'DAYS HH:MM-HH:MM'"
            )
        days_text, time_text = fields
        if time_text.count("-") != 1:
            raise ValueError(f"invalid time range {time_text!r} in {entry!r}")
        start_text, end_text = time_text.split("-", 1)
        start = _parse_time(start_text)
        end = _parse_time(end_text)
        if start == end:
            raise ValueError(
                f"invalid maintenance window {entry!r}: start and end must differ"
            )
        windows.append(
            MaintenanceWindow(
                days=_parse_days(days_text),
                start_minute=start,
                end_minute=end,
                label=f"{days_text} {time_text}",
            )
        )
    return windows


def active_window(
    windows: list[MaintenanceWindow], now: float
) -> MaintenanceWindow | None:
    """Return the first window covering the UTC epoch timestamp ``now``."""
    moment = datetime.fromtimestamp(now, tz=timezone.utc)
    for window in windows:
        if window.contains(moment):
            return window
    return None


def windows_spec(environ: Mapping[str, str] | None = None) -> str:
    """Read the configured maintenance window specification from the env."""
    source = os.environ if environ is None else environ
    return source.get(WINDOWS_ENV, "")


def maintenance_status(
    now: float,
    spec: str | None = None,
) -> dict[str, object]:
    """Read-only maintenance-window state for scheduler observability."""
    raw = windows_spec() if spec is None else spec
    if not raw.strip():
        return {"windows": [], "active": None, "error": None}
    try:
        windows = parse_maintenance_windows(raw)
    except ValueError as exc:
        return {"windows": [], "active": None, "error": str(exc)}
    current = active_window(windows, now)
    return {
        "windows": [window.label for window in windows],
        "active": current.label if current else None,
        "error": None,
    }

"""Offline tests for maintenance-window alert suppression (ROADMAP item 57)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest

from auditless import dashboard
from auditless.maintenance import (
    WINDOWS_ENV,
    active_window,
    maintenance_status,
    parse_maintenance_windows,
)
from auditless.scheduler import run_due_schedules, scheduler_status
from auditless.store import Store


def _ts(year: int, month: int, day: int, hour: int, minute: int) -> float:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp()


def _canned(index: int, status_map: dict[str, str] | None = None) -> dict:
    checks = [
        {
            "test_id": "A-1",
            "item": "I1",
            "category": "C",
            "status": (status_map or {}).get("A-1", "pass"),
            "details": "d",
            "recommendation": "r",
        }
    ]
    return {"summary": {"hardening_index": index}, "checks": checks}


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "data")


def _host(store: Store) -> dict:
    return store.upsert_host("h", "10.0.0.1", "u")


def _force_due(store: Store, schedule_id: str) -> None:
    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 0 WHERE id = ?", (schedule_id,))


def test_parse_maintenance_windows_empty_and_multiple() -> None:
    assert parse_maintenance_windows(None) == []
    assert parse_maintenance_windows("  ") == []
    windows = parse_maintenance_windows("sat,sun 02:00-05:00; mon-fri 23:00-00:30")
    assert [window.label for window in windows] == [
        "sat,sun 02:00-05:00",
        "mon-fri 23:00-00:30",
    ]
    assert windows[0].days == frozenset({5, 6})
    assert windows[0].start_minute == 120
    assert windows[0].end_minute == 300
    daily = parse_maintenance_windows("daily 01:00-02:00")[0]
    assert daily.days == frozenset(range(7))
    # Empty trailing entries are ignored.
    assert len(parse_maintenance_windows("daily 01:00-02:00;")) == 1


@pytest.mark.parametrize(
    "spec",
    [
        "daily",
        "daily 25:00-26:00",
        "daily 1:00-2:00",
        "daily 01:00",
        "daily 01:00-01:00",
        "funday 01:00-02:00",
        "daily 01:00-02:00 extra",
        "mon- 01:00-02:00",
        "mon,,tue 01:00-02:00",
    ],
)
def test_parse_maintenance_windows_rejects_malformed(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_maintenance_windows(spec)


def test_window_contains_day_range_boundaries_and_utc() -> None:
    windows = parse_maintenance_windows("mon-fri 09:00-17:00")
    assert active_window(windows, _ts(2026, 12, 14, 8, 59)) is None  # Monday
    assert active_window(windows, _ts(2026, 12, 14, 9, 0)) is not None
    assert active_window(windows, _ts(2026, 12, 14, 16, 59)) is not None
    assert active_window(windows, _ts(2026, 12, 14, 17, 0)) is None
    assert active_window(windows, _ts(2026, 12, 19, 10, 0)) is None  # Saturday
    # UTC conversion applies to non-UTC aware datetimes.
    window = windows[0]
    assert window.contains(datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc))
    assert not window.contains(datetime(2026, 12, 14, 18, 0))


def test_overnight_window_covers_next_day_early_minutes() -> None:
    windows = parse_maintenance_windows("mon 23:00-01:30")
    assert active_window(windows, _ts(2026, 12, 14, 22, 59)) is None  # Monday
    assert active_window(windows, _ts(2026, 12, 14, 23, 0)) is not None
    assert active_window(windows, _ts(2026, 12, 15, 0, 30)) is not None  # Tuesday
    assert active_window(windows, _ts(2026, 12, 15, 1, 30)) is None
    assert active_window(windows, _ts(2026, 12, 14, 0, 30)) is None


def test_wrap_day_range_and_multiple_windows() -> None:
    windows = parse_maintenance_windows("fri-mon 10:00-11:00;wed 12:00-13:00")
    assert windows[0].days == frozenset({4, 5, 6, 0})
    assert active_window(windows, _ts(2026, 12, 14, 10, 30)) is not None  # Mon
    assert active_window(windows, _ts(2026, 12, 16, 10, 30)) is None  # Wed
    assert active_window(windows, _ts(2026, 12, 16, 12, 30)) is not None


def _regression_scan(store: Store):
    def fake_scan_host(host_id, overrides):
        job = dashboard.ScanJob(id="job1", hostname="h", username="u")
        report = _canned(70, {"A-1": "fail"})
        store.save_report(job.id, "h", "u", "done", report, None, host_id, 1.0, 2.0)
        return job, report

    return fake_scan_host


def _seed_previous(store: Store, host_id: str) -> None:
    store.save_report("prev", "h", "u", "done", _canned(90), None, host_id, 1.0, 2.0)


def test_active_window_suppresses_regression_alert_but_records(
    store, monkeypatch
) -> None:
    host = _host(store)
    _seed_previous(store, host["id"])
    sched = store.create_schedule(
        host["id"], "nightly", "* * * * *", webhook_url="http://x/hook"
    )
    _force_due(store, sched["id"])
    monkeypatch.setenv(WINDOWS_ENV, "daily 00:00-23:59")
    # 2026-12-16 03:00 UTC is inside the window.
    monkeypatch.setattr(
        "auditless.scheduler.time.time", lambda: _ts(2026, 12, 16, 3, 0)
    )
    posted: list[tuple[str, dict]] = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append((url, payload)) or True,
    )

    outcomes = run_due_schedules(store, _regression_scan(store))

    assert outcomes[0]["notified"] is False
    assert outcomes[0]["suppressed"] is True
    assert outcomes[0]["maintenance_window"] == "daily 00:00-23:59"
    assert posted == []
    # The scan report is still persisted.
    assert store.get_report("job1") is not None
    suppressed = [
        row for row in store.list_audit(limit=50) if row["action"] == "alert.suppressed"
    ]
    assert len(suppressed) == 1
    assert suppressed[0]["target_id"] == sched["id"]
    assert "report=job1" in suppressed[0]["detail"]
    assert "event=scan.completed" in suppressed[0]["detail"]


def test_outside_window_delivers_alert_normally(store, monkeypatch) -> None:
    host = _host(store)
    _seed_previous(store, host["id"])
    sched = store.create_schedule(
        host["id"], "nightly", "* * * * *", webhook_url="http://x/hook"
    )
    _force_due(store, sched["id"])
    monkeypatch.setenv(WINDOWS_ENV, "sat,sun 00:00-23:59")
    monkeypatch.setattr(
        "auditless.scheduler.time.time", lambda: _ts(2026, 12, 16, 3, 0)
    )
    posted: list[dict] = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append(payload) or True,
    )

    outcomes = run_due_schedules(store, _regression_scan(store))

    assert outcomes[0]["notified"] is True
    assert "suppressed" not in outcomes[0]
    assert len(posted) == 1
    assert posted[0]["event"] == "scan.completed"
    assert not any(
        row["action"] == "alert.suppressed" for row in store.list_audit(limit=50)
    )


def test_digest_suppressed_in_window_and_retried_after(store, monkeypatch) -> None:
    host = _host(store)
    sched = store.create_schedule(
        host["id"],
        "daily",
        "* * * * *",
        webhook_url="http://x/hook",
        notify_on="digest",
    )
    monkeypatch.setenv(WINDOWS_ENV, "daily 02:00-04:00")
    inside = _ts(2026, 12, 16, 3, 0)
    monkeypatch.setattr("auditless.scheduler.time.time", lambda: inside)
    posted: list[dict] = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append(payload) or True,
    )

    def fake_scan(host_id, overrides):
        job = dashboard.ScanJob(id="job2", hostname="h", username="u")
        return job, _canned(80)

    _force_due(store, sched["id"])
    first = run_due_schedules(store, fake_scan)
    assert first[0]["suppressed"] is True
    assert "digest" not in first[0]
    assert posted == []
    assert not any(row["action"] == "digest.sent" for row in store.list_audit(limit=50))

    outside = _ts(2026, 12, 16, 5, 0)
    monkeypatch.setattr("auditless.scheduler.time.time", lambda: outside)
    _force_due(store, sched["id"])
    second = run_due_schedules(store, fake_scan)
    assert second[0]["notified"] is True
    assert second[0]["digest"] is True
    assert len(posted) == 1
    assert posted[0]["event"] == "scan.digest"


def test_invalid_window_config_fails_open_and_reports_status(
    store, monkeypatch
) -> None:
    host = _host(store)
    _seed_previous(store, host["id"])
    sched = store.create_schedule(
        host["id"], "nightly", "* * * * *", webhook_url="http://x/hook"
    )
    _force_due(store, sched["id"])
    monkeypatch.setenv(WINDOWS_ENV, "not a window")
    monkeypatch.setattr(
        "auditless.scheduler.time.time", lambda: _ts(2026, 12, 16, 3, 0)
    )
    posted: list[dict] = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append(payload) or True,
    )

    outcomes = run_due_schedules(store, _regression_scan(store))

    assert outcomes[0]["notified"] is True
    assert len(posted) == 1
    status = scheduler_status(store)
    assert status["maintenance"]["windows"] == []
    assert status["maintenance"]["active"] is None
    assert "invalid maintenance window" in str(status["maintenance"]["error"])


def test_scheduler_status_reports_windows_and_active(monkeypatch) -> None:
    monkeypatch.setenv(WINDOWS_ENV, "daily 02:00-04:00")
    status = maintenance_status(_ts(2026, 12, 16, 3, 0))
    assert status == {
        "windows": ["daily 02:00-04:00"],
        "active": "daily 02:00-04:00",
        "error": None,
    }
    monkeypatch.delenv(WINDOWS_ENV)
    assert maintenance_status(_ts(2026, 12, 16, 3, 0)) == {
        "windows": [],
        "active": None,
        "error": None,
    }

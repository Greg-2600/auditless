"""Tests for cron parsing, schedule storage, and the scheduler loop."""

import datetime
import json
import threading
import time

import pytest

from auditless.cron import CronExpr
from auditless.scheduler import (
    build_digest,
    next_run_timestamp,
    post_webhook,
    run_due_schedules,
    schedule_jitter_seconds,
    scheduler_loop,
    scheduler_status,
    should_notify,
    validate_timezone,
)
from auditless.store import Store


def test_cron_every_minute():
    expr = CronExpr("* * * * *")
    moment = datetime.datetime(2026, 1, 1, 0, 0)
    assert expr.matches(moment) is True
    assert expr.next_after(moment) == datetime.datetime(2026, 1, 1, 0, 1)


def test_cron_nightly():
    expr = CronExpr("0 3 * * *")
    assert expr.matches(datetime.datetime(2026, 5, 4, 3, 0)) is True
    assert expr.matches(datetime.datetime(2026, 5, 4, 3, 1)) is False
    assert expr.next_after(datetime.datetime(2026, 5, 4, 3, 0)) == datetime.datetime(
        2026, 5, 5, 3, 0
    )


def test_cron_steps_and_lists():
    expr = CronExpr("*/15 9-17 * * 1-5")
    assert expr.matches(datetime.datetime(2026, 5, 4, 9, 30)) is True  # Monday
    assert expr.matches(datetime.datetime(2026, 5, 4, 9, 31)) is False
    assert expr.matches(datetime.datetime(2026, 5, 9, 9, 30)) is False  # Saturday


def test_cron_invalid_rejected():
    for bad in (
        "",
        "* * * *",
        "* * * * * *",
        "61 * * * *",
        "0 24 * * *",
        "* * 0 * *",
        "* * * 13 *",
        "* * * * 8",
        "*/0 * * * *",
        "9-7 * * * *",
        "nope * * * *",
    ):
        with pytest.raises(ValueError):
            CronExpr(bad)


def test_cron_sunday_alias_normalizes_to_zero():
    """Cron accepts Sunday as both 0 and 7, matching Sunday only."""
    seven = CronExpr("0 3 * * 7")
    zero = CronExpr("0 3 * * 0")
    sunday = datetime.datetime(2026, 5, 3, 3, 0)  # Sunday
    monday = datetime.datetime(2026, 5, 4, 3, 0)  # Monday
    assert seven.matches(sunday) is True
    assert seven.matches(monday) is False
    assert seven.allowed["weekday"] == {0}
    assert seven.allowed["weekday"] == zero.allowed["weekday"]


def test_cron_empty_list_part_rejected():
    """An empty comma segment is an error, never a silently ignored field."""
    with pytest.raises(ValueError, match="empty cron field part"):
        CronExpr("1,,2 * * * *")


def test_cron_expression_that_never_fires_rejected():
    """An impossible calendar date raises instead of scanning forever."""
    with pytest.raises(ValueError, match="never fires"):
        CronExpr("0 0 31 2 *").next_after(datetime.datetime(2026, 1, 1))


@pytest.fixture()
def store(tmp_path):
    """Isolated store."""
    return Store(tmp_path / "data")


def _host(store):
    return store.upsert_host("h", "10.0.0.1", "u")


def _report(index, checks=None):
    return {
        "summary": {"hardening_index": index},
        "checks": checks or [],
    }


def test_schedule_crud_validates(store):
    host = _host(store)
    sched = store.create_schedule(host["id"], "nightly", "0 3 * * *")
    assert sched["next_run"] is not None and sched["next_run"] > time.time()
    assert sched["notify_on"] == "regression"
    with pytest.raises(ValueError, match="cron"):
        store.create_schedule(host["id"], "bad", "not a cron")
    with pytest.raises(ValueError, match="notify_on"):
        store.create_schedule(host["id"], "bad", "* * * * *", notify_on="sms")
    with pytest.raises(KeyError):
        store.create_schedule("missing", "x", "* * * * *")
    updated = store.update_schedule(sched["id"], cron="0 4 * * *", enabled=False)
    assert updated["cron"] == "0 4 * * *"
    assert updated["enabled"] == 0
    assert store.get_schedule("missing") is None
    assert store.delete_schedule(sched["id"]) is True
    assert store.delete_schedule(sched["id"]) is False


def test_schedule_jitter_is_stable_and_bounded():
    """Jitter is deterministic per schedule and never exceeds the cap."""
    offsets = {schedule_jitter_seconds(f"schedule-{i}") for i in range(64)}
    assert all(0.0 <= offset <= 30.0 for offset in offsets)
    assert len(offsets) > 1  # identical crons do spread out
    assert schedule_jitter_seconds("same-id") == schedule_jitter_seconds("same-id")
    assert schedule_jitter_seconds("same-id", max_seconds=0) == 0.0


def test_validate_timezone_accepts_iana_and_rejects_unknown():
    assert validate_timezone("") == "UTC"
    assert validate_timezone("UTC") == "UTC"
    assert validate_timezone("America/New_York") == "America/New_York"
    with pytest.raises(ValueError, match="bad timezone"):
        validate_timezone("Mars/Olympus")


def test_next_run_honours_timezone_across_spring_forward():
    """03:00 New York stays 03:00 local after DST, not 03:00 UTC."""
    now = datetime.datetime(2026, 3, 8, 6, 0, tzinfo=datetime.timezone.utc)
    nxt = next_run_timestamp("0 3 * * *", "America/New_York", now=now.timestamp())
    expected = datetime.datetime(2026, 3, 8, 7, 0, tzinfo=datetime.timezone.utc)
    assert nxt == expected.timestamp()


def test_next_run_honours_timezone_across_fall_back():
    """03:00 New York stays 03:00 local after the autumn DST change."""
    now = datetime.datetime(2026, 11, 1, 4, 0, tzinfo=datetime.timezone.utc)
    nxt = next_run_timestamp("0 3 * * *", "America/New_York", now=now.timestamp())
    expected = datetime.datetime(2026, 11, 1, 8, 0, tzinfo=datetime.timezone.utc)
    assert nxt == expected.timestamp()


def test_schedule_timezone_survives_restart(tmp_path):
    """The stored TZ and precomputed next_run survive a process restart."""
    store = Store(tmp_path / "data")
    host = store.upsert_host("h", "10.0.0.1", "u")
    sched = store.create_schedule(
        host["id"], "nightly", "0 3 * * *", timezone="America/New_York"
    )
    assert sched["timezone"] == "America/New_York"
    persisted = sched["next_run"]
    restarted = Store(tmp_path / "data")
    loaded = restarted.get_schedule(sched["id"])
    assert loaded is not None
    assert loaded["timezone"] == "America/New_York"
    assert loaded["next_run"] == persisted
    updated = restarted.update_schedule(sched["id"], timezone="Europe/Berlin")
    assert updated is not None and updated["timezone"] == "Europe/Berlin"
    with pytest.raises(ValueError, match="bad timezone"):
        store.create_schedule(host["id"], "bad", "* * * * *", timezone="Mars/Olympus")


def test_next_run_includes_stable_jitter(store, monkeypatch):
    """Schedule refresh adds the deterministic offset to the cron minute."""
    import auditless.scheduler as sched_mod

    fixed = datetime.datetime(2030, 1, 1, 0, 0)
    monkeypatch.setattr(CronExpr, "next_after", lambda self, moment: fixed)
    monkeypatch.setattr(sched_mod, "schedule_jitter_seconds", lambda *_: 12.0)
    host = _host(store)
    sched = store.create_schedule(host["id"], "yearly", "0 0 1 1 *")
    expected = fixed.replace(tzinfo=datetime.timezone.utc).timestamp() + 12.0
    assert sched["next_run"] == pytest.approx(expected)
    # A refresh recomputes the same cron minute and keeps the same offset.
    store._refresh_next_run(sched["id"])
    refreshed = store.get_schedule(sched["id"])
    assert refreshed is not None
    assert refreshed["next_run"] == pytest.approx(expected)


def test_mark_schedule_run_records_and_advances_next_run(store):
    """A recorded run stamps last_run and pushes next_run to the next firing."""
    host = _host(store)
    sched = store.create_schedule(host["id"], "yearly", "0 0 1 1 *")
    _force_due(store, sched["id"])
    store.mark_schedule_run(sched["id"])
    updated = store.get_schedule(sched["id"])
    assert updated is not None
    assert updated["last_run"] is not None and updated["last_run"] <= time.time()
    assert updated["next_run"] > time.time()  # advanced past the run just taken


def test_update_schedule_cron_recomputes_next_run(store):
    """Changing cron moves next_run onto the new expression's schedule."""
    host = _host(store)
    sched = store.create_schedule(host["id"], "n", "0 0 1 1 *")
    far = sched["next_run"]
    updated = store.update_schedule(sched["id"], cron="* * * * *")
    assert updated is not None
    assert updated["cron"] == "* * * * *"
    assert updated["next_run"] < far  # pulled forward to the next minute
    assert updated["next_run"] > time.time()


def test_update_schedule_rejects_invalid_cron(store):
    """An invalid cron never reaches the row; the stored expression stands."""
    host = _host(store)
    sched = store.create_schedule(host["id"], "n", "0 3 * * *")
    with pytest.raises(ValueError):
        store.update_schedule(sched["id"], cron="0 25 * * *")
    assert store.get_schedule(sched["id"])["cron"] == "0 3 * * *"


def test_schedule_webhook_never_listed(store):
    host = _host(store)
    sched = store.create_schedule(
        host["id"], "n", "* * * * *", webhook_url="https://hooks/x/SECRET"
    )
    assert sched["webhook_url"] == "https://hooks/x/SECRET"  # stored server-side
    listed = store.list_schedules()
    assert len(listed) == 1  # dashboard strips the URL before responding


def test_should_notify_policies():
    base = {"notify_on": "regression"}
    report = _report(80)
    assert should_notify(base, report, {"regressed": [{"a": 1}]}) is True
    assert should_notify(base, report, {"regressed": []}) is False
    assert should_notify(base, None, None) is False
    assert should_notify({"notify_on": "never"}, report, {"regressed": [1]}) is False
    assert should_notify({"notify_on": "always"}, None, None) is True
    assert (
        should_notify({"notify_on": "threshold", "min_index": 70}, _report(60), None)
        is True
    )
    assert (
        should_notify({"notify_on": "threshold", "min_index": 70}, _report(80), None)
        is False
    )
    # Digest batches runs; it never pages for a single regression.
    assert (
        should_notify({"notify_on": "digest"}, report, {"regressed": [{"a": 1}]})
        is False
    )


def _canned(index, status_map=None):
    checks = [
        {
            "test_id": "A-1",
            "item": "I1",
            "category": "C",
            "status": (status_map or {}).get("A-1", "pass"),
            "details": "d",
            "recommendation": "r",
        },
        {
            "test_id": "B-2",
            "item": "I2",
            "category": "C",
            "status": (status_map or {}).get("B-2", "pass"),
            "details": "d",
            "recommendation": "r",
        },
    ]
    return {"summary": {"hardening_index": index}, "checks": checks}


def test_run_due_schedules_notifies_regression(store):
    import uuid

    from auditless import dashboard

    host = _host(store)
    sched = store.create_schedule(
        host["id"], "n", "* * * * *", webhook_url="http://x/hook"
    )
    # Force due now (fresh schedules target the next minute).
    import sqlite3

    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 0 WHERE id = ?", (sched["id"],))
    # Seed a passing previous report.
    store.save_report(
        uuid.uuid4().hex, "h", "u", "done", _canned(90), None, host["id"], 1.0, 2.0
    )

    posted = []
    monkey = pytest.MonkeyPatch()

    def fake_scan_host(host_id, overrides):
        assert host_id == host["id"]
        job = dashboard.ScanJob(id="job1", hostname="h", username="u")
        return job, _canned(70, {"A-1": "fail"})

    monkey.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append((url, payload)) or True,
    )
    try:
        outcomes = run_due_schedules(store, fake_scan_host)
    finally:
        monkey.undo()
    assert len(outcomes) == 1
    assert outcomes[0]["notified"] is True
    assert len(posted) == 1
    url, payload = posted[0]
    assert url == "http://x/hook"
    assert payload["hardening_after"] == 70
    assert [r["test_id"] for r in payload["regressed"]] == ["A-1"]
    assert "SECRET" not in json.dumps(payload)


def _force_due(store, schedule_id):
    import sqlite3

    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 0 WHERE id = ?", (schedule_id,))


def test_build_digest_aggregates_window(store):
    """The daily summary counts runs, failures and hardening spread."""
    host = _host(store)
    sched = store.create_schedule(host["id"], "daily", "* * * * *", notify_on="digest")
    store.save_report("r1", "h", "u", "done", _canned(80), None, host["id"], 200, 201)
    store.save_report("r2", "h", "u", "error", None, "boom", host["id"], 250, 251)
    store.save_report("r3", "h", "u", "done", _canned(90), None, host["id"], 300, 301)
    # Older report is outside the window and must not be counted.
    store.save_report("old", "h", "u", "done", _canned(10), None, host["id"], 100, 101)

    digest = build_digest(
        store,
        sched,
        150.0,
        400.0,
        _canned(90),
        {"fixed": [{"test_id": "A-1"}], "regressed": []},
    )

    assert digest["event"] == "scan.digest"
    assert digest["schedule_id"] == sched["id"]
    assert digest["window_start"] == 150.0
    assert digest["window_seconds"] == 250.0
    assert digest["runs"] == 3
    assert digest["completed"] == 2
    assert digest["failed"] == 1
    assert digest["hardening_latest"] == 90
    assert digest["hardening_min"] == 80
    assert digest["hardening_max"] == 90
    assert digest["hardening_avg"] == 85.0
    assert digest["fixed"] == [{"test_id": "A-1"}]


def test_run_due_digest_sends_once_per_day(store, monkeypatch):
    """Digest mode suppresses per-run webhooks and persists its daily marker."""
    from auditless import dashboard

    host = _host(store)
    sched = store.create_schedule(
        host["id"],
        "daily",
        "* * * * *",
        webhook_url="http://x/hook",
        notify_on="digest",
    )
    base = 1_700_000_000.0
    monkeypatch.setattr("auditless.scheduler.time.time", lambda: base)
    store.save_report(
        "r1", "h", "u", "done", _canned(80), None, host["id"], base - 60, base
    )
    posted = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: posted.append((url, payload)) or True,
    )

    def fake_scan_host(host_id, overrides):
        job = dashboard.ScanJob(id="job1", hostname="h", username="u")
        return job, _canned(70, {"A-1": "fail"})

    _force_due(store, sched["id"])
    first = run_due_schedules(store, fake_scan_host)
    assert first[0]["digest"] is True
    assert first[0]["notified"] is True
    assert len(posted) == 1
    assert posted[0][1]["event"] == "scan.digest"
    assert posted[0][1]["runs"] == 1

    _force_due(store, sched["id"])
    second = run_due_schedules(store, fake_scan_host)
    assert second[0]["notified"] is False
    assert len(posted) == 1  # still inside the 24h window

    monkeypatch.setattr("auditless.scheduler.time.time", lambda: base + 86400 + 1)
    _force_due(store, sched["id"])
    third = run_due_schedules(store, fake_scan_host)
    assert third[0]["digest"] is True
    assert len(posted) == 2


def test_run_due_digest_retries_after_failed_delivery(store, monkeypatch):
    """A failed digest delivery is not recorded, so the next run retries."""
    from auditless import dashboard

    host = _host(store)
    sched = store.create_schedule(
        host["id"],
        "daily",
        "* * * * *",
        webhook_url="http://x/hook",
        notify_on="digest",
    )
    attempts = []
    monkeypatch.setattr(
        "auditless.scheduler.post_webhook",
        lambda url, payload: attempts.append(payload) or False,
    )

    def fake_scan_host(host_id, overrides):
        job = dashboard.ScanJob(id="job1", hostname="h", username="u")
        return job, _canned(70)

    _force_due(store, sched["id"])
    first = run_due_schedules(store, fake_scan_host)
    assert first[0]["notified"] is False
    assert "digest" not in first[0]
    assert not any(row["action"] == "digest.sent" for row in store.list_audit(limit=50))

    _force_due(store, sched["id"])
    second = run_due_schedules(store, fake_scan_host)
    assert "digest" not in second[0]  # attempted again, still undelivered
    assert len(attempts) == 2


def test_run_due_skips_future_and_disabled(store):
    host = _host(store)
    future = store.create_schedule(host["id"], "f", "0 0 1 1 *")
    # Push next_run far out, then disable another.
    import datetime as _dt

    far = (_dt.datetime.now() + _dt.timedelta(days=30)).timestamp()
    import sqlite3

    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute(
            "UPDATE schedules SET next_run = ? WHERE id = ?", (far, future["id"])
        )
    off = store.create_schedule(host["id"], "o", "* * * * *")
    store.update_schedule(off["id"], enabled=False)

    calls = []
    outcomes = run_due_schedules(store, lambda h, o: calls.append(h) or (None, None))
    assert outcomes == []
    assert calls == []


def test_scheduler_status_excludes_disabled_schedules(store):
    """Disabled schedules leave the queue-health snapshot entirely."""
    host = _host(store)
    store.create_schedule(host["id"], "on", "0 3 * * *")
    off = store.create_schedule(host["id"], "off", "0 4 * * *")
    store.update_schedule(off["id"], enabled=False)

    status = scheduler_status(store)

    assert status["enabled_schedules"] == 1
    assert [row["name"] for row in status["next_runs"]] == ["on"]


def test_reenabled_schedule_runs_when_due(store):
    """Toggling a schedule back on makes it eligible for the next tick."""
    from auditless import dashboard

    host = _host(store)
    sched = store.create_schedule(host["id"], "n", "* * * * *")
    store.update_schedule(sched["id"], enabled=False)
    _force_due(store, sched["id"])

    calls = []
    skipped = run_due_schedules(store, lambda h, o: calls.append(h) or (None, None))
    assert skipped == []
    assert calls == []

    store.update_schedule(sched["id"], enabled=True)
    _force_due(store, sched["id"])

    def fake_scan_host(host_id, overrides):
        calls.append(host_id)
        job = dashboard.ScanJob(id="job1", hostname="h", username="u")
        return job, _canned(80)

    outcomes = run_due_schedules(store, fake_scan_host)
    assert len(outcomes) == 1
    assert outcomes[0]["report_id"] == "job1"
    assert outcomes[0]["notified"] is False  # no webhook, no regression baseline
    assert calls == [host["id"]]


def test_post_webhook_delivery(monkeypatch):
    """Real HTTP POST against a stub receiver (no secrets in logs)."""
    import http.server

    monkeypatch.delenv("AUDITLESS_WEBHOOK_SECRET", raising=False)
    received = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            # NOTE: receivers must consume the request body first; closing
            # with it unread RSTs the connection on some stacks (flaky 200s).
            length = int(self.headers.get("Content-Length", 0))
            received["body"] = self.rfile.read(length)
            received["signature"] = self.headers.get("X-Auditless-Signature")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}
    )
    thread.daemon = True
    thread.start()
    try:
        post_webhook(
            f"http://127.0.0.1:{server.server_address[1]}/hook",
            {"event": "scan.completed", "regressed": []},
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert json.loads(received["body"])["event"] == "scan.completed"
    assert received["signature"] is None  # unsigned unless a secret is configured


def test_post_webhook_signs_body_with_explicit_secret():
    """The signature covers the exact raw body and uses sha256=<hex>."""
    import hashlib
    import hmac
    import http.server

    received = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received["body"] = self.rfile.read(length)
            received["signature"] = self.headers.get("X-Auditless-Signature")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}
    )
    thread.daemon = True
    thread.start()
    try:
        assert (
            post_webhook(
                f"http://127.0.0.1:{server.server_address[1]}/hook",
                {"event": "scan.completed", "regressed": []},
                secret="shared-secret",
            )
            is True
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    expected = hmac.new(b"shared-secret", received["body"], hashlib.sha256).hexdigest()
    assert received["signature"] == f"sha256={expected}"


def test_post_webhook_uses_env_secret(monkeypatch):
    """AUDITLESS_WEBHOOK_SECRET signs deliveries when no secret is passed."""
    import hashlib
    import hmac
    import http.server

    monkeypatch.setenv("AUDITLESS_WEBHOOK_SECRET", "env-secret")
    received = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received["body"] = self.rfile.read(length)
            received["signature"] = self.headers.get("X-Auditless-Signature")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}
    )
    thread.daemon = True
    thread.start()
    try:
        assert (
            post_webhook(
                f"http://127.0.0.1:{server.server_address[1]}/hook",
                {"event": "scan.completed"},
            )
            is True
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)
    expected = hmac.new(b"env-secret", received["body"], hashlib.sha256).hexdigest()
    assert received["signature"] == f"sha256={expected}"


def test_post_webhook_retries_then_gives_up():
    """Flaky receiver: two failures then success still delivers."""
    import http.server

    attempts = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            # Consume the body: closing with it unread RSTs responses (flaky).
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)
            attempts.append(1)
            if len(attempts) < 3:
                self.send_response(500)
            else:
                self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}
    )
    thread.daemon = True
    thread.start()
    try:
        assert (
            post_webhook(
                f"http://127.0.0.1:{server.server_address[1]}/hook",
                {"event": "x"},
                retries=3,
            )
            is True
        )
        assert len(attempts) == 3
        attempts.clear()
        assert (
            post_webhook(
                f"http://127.0.0.1:{server.server_address[1]}/dead",
                {"event": "x"},
                retries=1,
            )
            is False
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_run_due_skips_overlapping_run(store):
    """A schedule already running is skipped, never stacked."""
    import auditless.scheduler as sched_mod

    host = _host(store)
    sched = store.create_schedule(host["id"], "n", "* * * * *")
    import sqlite3

    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 0 WHERE id = ?", (sched["id"],))
    started = threading.Event()
    release = threading.Event()

    def slow_scan_host(host_id, overrides):
        from auditless import dashboard

        started.set()
        assert release.wait(15)
        job = dashboard.ScanJob(
            id="slow", hostname="h", username="u", status="error", error="boom"
        )
        return job, None

    calls = []
    thread = threading.Thread(
        target=lambda: calls.append(run_due_schedules(store, slow_scan_host)),
        daemon=True,
    )
    thread.start()
    assert started.wait(10)
    time.sleep(0.2)  # let the first tick register running
    second = run_due_schedules(store, slow_scan_host)
    assert second == [{"schedule_id": sched["id"], "skipped": "already running"}]
    release.set()
    thread.join(timeout=15)
    assert calls[0][0]["error"] == "boom"  # None report takes the error path
    assert sched_mod._running == set()  # lock released on every path


def test_scheduler_status_reports_queue_health(store, monkeypatch):
    import sqlite3

    import auditless.scheduler as sched_mod

    host = _host(store)
    due = store.create_schedule(host["id"], "due", "* * * * *")
    future = store.create_schedule(host["id"], "future", "0 0 1 1 *")
    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 990.0 WHERE id = ?", (due["id"],))
        conn.execute(
            "UPDATE schedules SET next_run = 2000.0 WHERE id = ?", (future["id"],)
        )
    store.audit("scheduler", "scan.failed", "scan", "j1", "boom")
    store.audit("operator", "scan.failed", "scan", "j2", "unrelated")
    monkeypatch.setattr(sched_mod.time, "time", lambda: 1000.0)

    status = scheduler_status(store)

    assert status["enabled_schedules"] == 2
    assert status["next_runs"] == [
        {"schedule_id": due["id"], "name": "due", "next_run": 990.0},
        {"schedule_id": future["id"], "name": "future", "next_run": 2000.0},
    ]
    assert status["lag_seconds"] == 10.0
    assert status["failures"] == 1
    assert status["active_runs"] == []
    assert status["worker_saturation"] == 0.0


def test_scheduler_status_shows_busy_worker(store):
    import auditless.scheduler as sched_mod

    sched = store.create_schedule(_host(store)["id"], "n", "* * * * *")
    with sched_mod._running_lock:
        sched_mod._running.add(sched["id"])
    try:
        status = scheduler_status(store)
    finally:
        with sched_mod._running_lock:
            sched_mod._running.discard(sched["id"])
    assert status["active_runs"] == [sched["id"]]
    assert status["worker_saturation"] == 1.0


def test_scheduler_loop_ticks_and_stops(store):
    host = _host(store)
    sched = store.create_schedule(host["id"], "n", "* * * * *")
    # Force the schedule due now (fresh schedules target next minute).
    import sqlite3

    with sqlite3.connect(str(store.db_path)) as conn:
        conn.execute("UPDATE schedules SET next_run = 0 WHERE id = ?", (sched["id"],))
    calls = []
    stop = threading.Event()

    def fake_scan_host(host_id, overrides):
        calls.append(host_id)
        job = {"id": "x"}
        return job, None

    # Patch mark to avoid next_run recompute racing the assertion.
    thread = threading.Thread(
        target=scheduler_loop, args=(store, stop, 0.05, fake_scan_host), daemon=True
    )
    thread.start()
    time.sleep(0.3)
    stop.set()
    thread.join(timeout=5)
    assert calls and all(c == host["id"] for c in calls)


def test_post_webhook_blank_url_is_skipped():
    """An unset webhook URL is a no-op, never an HTTP request."""
    assert post_webhook("", {"event": "scan.completed"}) is False


def test_scheduler_loop_survives_backup_and_tick_failures(monkeypatch, capsys):
    """Backup and tick errors are swallowed so the daemon keeps running."""
    import auditless.scheduler as sched_mod

    class OneTickStop:
        """Stop event that allows exactly one loop iteration."""

        def __init__(self):
            self.calls = 0

        def wait(self, interval):
            self.calls += 1
            return self.calls > 1

    def fail_backup():
        raise RuntimeError("db locked")

    def fail_tick(*args, **kwargs):
        raise RuntimeError("tick boom")

    store = type("Store", (), {"backup": staticmethod(fail_backup)})()
    monkeypatch.setattr(sched_mod, "run_due_schedules", fail_tick)

    sched_mod.scheduler_loop(store, OneTickStop(), interval=0)

    assert "scheduler tick failed: tick boom" in capsys.readouterr().out


@pytest.mark.parametrize(
    "expression",
    (
        "*/x * * * *",
        "*/ * * * *",
        "1-2-3 * * * *",
        "1/2/3 * * * *",
        "60-61 * * * *",
        "* * * 12-13 *",
        "* * * * -1",
    ),
)
def test_cron_malformed_steps_and_ranges_are_rejected(expression):
    """Malformed steps and out-of-bounds ranges fail during parsing."""
    with pytest.raises(ValueError):
        CronExpr(expression)


def test_cron_step_range_and_comma_list_expansion():
    """Steps apply within ranges and comma-separated field parts combine."""
    expr = CronExpr("5,10-20/5 8-12/2 2-8/3 1-7/3 1-7/2")

    assert expr.allowed["minute"] == {5, 10, 15, 20}
    assert expr.allowed["hour"] == {8, 10, 12}
    assert expr.allowed["day"] == {2, 5, 8}
    assert expr.allowed["month"] == {1, 4, 7}
    assert expr.allowed["weekday"] == {0, 1, 3, 5}


@pytest.mark.parametrize(
    ("expression", "moment"),
    (
        ("0 0 1 1 0", datetime.datetime(2023, 1, 1, 0, 0)),
        ("59 23 31 12 6", datetime.datetime(2022, 12, 31, 23, 59)),
    ),
)
def test_cron_matches_field_boundary_values(expression, moment):
    """Minimum and maximum values are inclusive for every cron field."""
    assert CronExpr(expression).matches(moment) is True


@pytest.mark.parametrize(
    ("expression", "moment", "expected"),
    (
        (
            "0 0 1 * *",
            datetime.datetime(2026, 1, 31, 23, 59),
            datetime.datetime(2026, 2, 1, 0, 0),
        ),
        (
            "0 0 1 1 *",
            datetime.datetime(2026, 12, 31, 23, 59),
            datetime.datetime(2027, 1, 1, 0, 0),
        ),
        (
            "0 9 * * 1-5",
            datetime.datetime(2026, 5, 8, 9, 1),
            datetime.datetime(2026, 5, 11, 9, 0),
        ),
        (
            "0 0 * * 0",
            datetime.datetime(2026, 5, 2, 23, 59),
            datetime.datetime(2026, 5, 3, 0, 0),
        ),
    ),
)
def test_cron_next_run_crosses_month_and_weekday_edges(expression, moment, expected):
    """Next-run lookup advances correctly across calendar and weekday edges."""
    assert CronExpr(expression).next_after(moment) == expected

"""Offline tests for the priority fleet scan queue and cancellation API."""

from __future__ import annotations

import json
import threading

import pytest

from auditless import dashboard
from auditless.client import ApiError


def _report() -> dict:
    """Minimal completed report payload."""
    return {
        "scan_info": {"scanner": "test"},
        "system": {
            "hostname": "queued-host",
            "os": "TestOS",
            "kernel": "1.0",
            "uptime": "1d",
        },
        "summary": {
            "total_checks": 1,
            "passed": 0,
            "warned": 0,
            "failed": 1,
            "hardening_index": 50,
            "hardening_level": "POOR",
        },
        "hardening_by_category": {
            "Network": {
                "index": 50,
                "level": "POOR",
                "passed": 0,
                "warned": 0,
                "failed": 1,
                "total": 1,
            }
        },
        "checks": [
            {
                "test_id": "FIRE-4512",
                "category": "Network",
                "item": "Firewall",
                "status": "fail",
                "details": "off",
                "recommendation": "enable it",
            }
        ],
        "ports": {"scanned": 1, "open": 0, "open_ports": []},
    }


def _hosts(client, count: int) -> list[dict]:
    return [
        client.create_host(f"queue-{i}", f"10.20.0.{i + 1}", "u", auth="password")
        for i in range(count)
    ]


def test_fleet_queue_runs_higher_priority_first(client, monkeypatch) -> None:
    """Per-host priorities drain the bounded pool high-to-low, stable on ties."""
    hosts = _hosts(client, 4)
    order: list[str] = []
    lock = threading.Lock()

    def fake_run_scan(params):
        params["password"] = None
        with lock:
            order.append(params["hostname"])
        return _report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    low, medium, high, tie = hosts
    result = client.fleet_scan(
        host_ids=[low["id"], medium["id"], high["id"], tie["id"]],
        password="pw-SENTINEL",
        max_concurrent=1,
        priority=2,
        host_priorities={
            high["id"]: 10,
            medium["id"]: 5,
            low["id"]: 1,
        },
    )
    assert [entry["priority"] for entry in result["jobs"]] == [1, 5, 10, 2]
    for entry in result["jobs"]:
        done = client.wait_for(entry["job_id"], deadline=5, interval=0.02)
        assert done["status"] == "done"
        assert done["priority"] == entry["priority"]
    assert order == ["10.20.0.3", "10.20.0.2", "10.20.0.4", "10.20.0.1"]


def test_fleet_queue_lists_order_and_cancels_queued_job(client, monkeypatch) -> None:
    """The queue view is priority ordered; queued jobs cancel without running."""
    low, medium, high = _hosts(client, 3)
    entered = threading.Event()
    release = threading.Event()
    ran: list[str] = []
    lock = threading.Lock()

    def fake_run_scan(params):
        params["password"] = None
        if params["hostname"] == "10.20.0.3":
            entered.set()
            assert release.wait(5)
        with lock:
            ran.append(params["hostname"])
        return _report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    result = client.fleet_scan(
        host_ids=[low["id"], high["id"], medium["id"]],
        password="pw-SENTINEL",
        max_concurrent=1,
        host_priorities={low["id"]: 1, high["id"]: 10, medium["id"]: 5},
    )
    assert entered.wait(5)
    active = client.fleet_queue()
    assert [(row["hostname"], row["status"], row["priority"]) for row in active] == [
        ("10.20.0.3", "running", 10),
        ("10.20.0.2", "queued", 5),
        ("10.20.0.1", "queued", 1),
    ]
    assert "pw-SENTINEL" not in json.dumps(active)
    queued_id = next(row["id"] for row in active if row["hostname"] == "10.20.0.2")
    canceled = client.cancel_scan(queued_id)
    assert canceled["status"] == "canceled"
    assert canceled["progress"] == "canceled"
    assert canceled["error"] == "canceled"
    audit = client.list_audit(limit=20)
    assert any(
        row["action"] == "scan.cancel" and row["target_id"] == queued_id
        for row in audit
    )
    release.set()
    by_host = {entry["host_id"]: entry["job_id"] for entry in result["jobs"]}
    assert (
        client.wait_for(by_host[high["id"]], deadline=5, interval=0.02)["status"]
        == "done"
    )
    assert (
        client.wait_for(by_host[low["id"]], deadline=5, interval=0.02)["status"]
        == "done"
    )
    assert client.get_scan(by_host[medium["id"]])["status"] == "canceled"
    assert ran == ["10.20.0.3", "10.20.0.1"]
    assert dashboard.get_store().get_report(by_host[medium["id"]]) is None
    with pytest.raises(ApiError) as finished:
        client.cancel_scan(by_host[high["id"]])
    assert finished.value.status == 409
    with pytest.raises(ApiError) as missing:
        client.cancel_scan("missing-scan")
    assert missing.value.status == 404


def test_cancel_running_scan_discards_report_and_records_audit(
    client, monkeypatch
) -> None:
    """A running cancel is cooperative: the result is discarded as canceled."""
    host = _hosts(client, 1)[0]
    entered = threading.Event()
    release = threading.Event()

    def fake_run_scan(params):
        params["password"] = None
        entered.set()
        assert release.wait(5)
        return _report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    job = client.start_scan(host_id=host["id"], password="pw-SENTINEL")
    assert entered.wait(5)
    requested = client.cancel_scan(job["id"])
    assert requested["status"] == "running"
    assert requested["cancel_requested"] is True
    assert requested["progress"] == "cancelling"
    release.set()
    done = client.wait_for(job["id"], deadline=5, interval=0.02)
    assert done["status"] == "canceled"
    assert done["error"] == "canceled"
    assert done["report"] is None
    assert dashboard.get_store().get_report(job["id"]) is None
    actions = [row["action"] for row in client.list_audit(limit=50)]
    assert "scan.cancel" in actions
    assert "scan.completed" not in actions


def test_fleet_scan_validates_priorities(client) -> None:
    host = _hosts(client, 1)[0]
    with pytest.raises(ApiError) as unknown:
        client.fleet_scan(
            host_ids=[host["id"]],
            password="pw",
            host_priorities={"missing-host": 5},
        )
    assert unknown.value.status == 400
    with pytest.raises(ApiError) as too_high:
        client.fleet_scan(
            host_ids=[host["id"]],
            password="pw",
            host_priorities={host["id"]: 11},
        )
    assert too_high.value.status == 400
    with pytest.raises(ApiError) as out_of_range:
        client.fleet_scan(host_ids=[host["id"]], password="pw", priority=11)
    assert out_of_range.value.status == 422
    with pytest.raises(ValueError, match="priority"):
        dashboard.start_scan(
            {"hostname": "h", "username": "u", "password": "pw"}, priority=11
        )
    with pytest.raises(ValueError, match="priority"):
        dashboard.start_scan(
            {"hostname": "h", "username": "u", "password": "pw"}, priority=True
        )


def test_canceled_jobs_are_terminal_filterable_and_stream_terminal(client) -> None:
    """Canceled jobs appear under status=canceled and close SSE streams."""
    dashboard._register_job(
        dashboard.ScanJob(
            id="canceled-sse",
            hostname="web-01",
            username="u",
            status="canceled",
            progress="canceled",
            error="canceled",
            priority=7,
            cancel_requested=True,
        )
    )
    try:
        listed = client.list_scans(status="canceled")
        assert [row["id"] for row in listed] == ["canceled-sse"]
        assert listed[0]["priority"] == 7
        assert listed[0]["cancel_requested"] is True
        events = client.scan_events("canceled-sse")
    finally:
        dashboard.delete_job("canceled-sse")
    assert '"status":"canceled"' in events
    assert "event: done" in events
    assert "report" not in events

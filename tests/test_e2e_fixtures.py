"""Offline tests for e2e ordering, port parsing, and scored-trend selection.

These do not need a docker daemon. They lock the helpers that keep the
containerized suite from depending on port races, file order, or a
minutely cron that records a failed scan next to a successful one.
"""

import socket
import subprocess
from pathlib import Path

import pytest

import test_e2e


class _Item:
    def __init__(self, name: str, filename: str) -> None:
        self.name = name
        self.path = Path(filename)
        module_name = "test_e2e" if filename == "test_e2e.py" else "test_other"
        self.module = type("Module", (), {"__name__": module_name})()


def test_reserve_ports_are_distinct_and_free():
    """Two reservations must not collide, and the ports are released."""
    first, second = test_e2e.reserve_ports(2)
    assert first != second
    for port in (first, second):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", port))


def test_port_already_allocated_matches_docker_race_text():
    stolen = subprocess.CalledProcessError(
        1,
        ["docker", "run"],
        stderr="Bind for 127.0.0.1:1234 failed: port is already allocated",
    )
    assert test_e2e.port_already_allocated(stolen) is True
    other = subprocess.CalledProcessError(1, ["docker", "run"], stderr="no such image")
    assert test_e2e.port_already_allocated(other) is False


def test_parse_published_port_prefers_loopback():
    text = "0.0.0.0:32768\n127.0.0.1:32769\n"
    assert test_e2e.parse_published_port(text) == 32769


def test_parse_published_port_single_binding():
    assert test_e2e.parse_published_port("127.0.0.1:34567\n") == 34567


def test_parse_published_port_rejects_empty_output():
    with pytest.raises(AssertionError):
        test_e2e.parse_published_port("  \n")


def test_scored_trend_drops_unscored_rows():
    """Error rows and done rows without an index are not scores.

    A zero index is a real score and must stay.
    """
    rows = [
        {"status": "done", "hardening_index": 70, "report_id": "a"},
        {"status": "error", "hardening_index": None, "report_id": "b"},
        {"status": "done", "hardening_index": None, "report_id": "c"},
        {"status": "done", "hardening_index": 0, "report_id": "d"},
    ]
    assert [row["report_id"] for row in test_e2e.scored_trend(rows)] == ["a", "d"]


def test_wait_for_scored_scheduled_skips_failed_ticks(monkeypatch):
    """A null-index error row must not satisfy the scheduled-run wait."""
    sleeps: list[float] = []
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    class Api:
        def __init__(self) -> None:
            self.calls = 0

        def list_reports(self, host_id: str) -> list[dict]:
            self.calls += 1
            rows = [
                {"id": "base", "status": "done", "hardening_index": 70},
                {"id": "bad", "status": "error", "hardening_index": None},
            ]
            if self.calls >= 2:
                rows.append({"id": "ok", "status": "done", "hardening_index": 71})
            return rows

    found = test_e2e.wait_for_scored_scheduled(Api(), "host", "base", deadline=30)
    assert found == "ok"
    assert sleeps == [2]


def test_order_e2e_items_moves_destructive_test_to_end_of_module():
    items = [
        _Item("test_cli_text_scan", "test_e2e.py"),
        _Item(test_e2e.DESTRUCTIVE_E2E_TEST, "test_e2e.py"),
        _Item("test_livefire_scheduled_range", "test_e2e.py"),
        _Item("test_store", "test_store.py"),
    ]
    test_e2e.order_e2e_items(items)
    assert [item.name for item in items] == [
        "test_cli_text_scan",
        "test_livefire_scheduled_range",
        test_e2e.DESTRUCTIVE_E2E_TEST,
        "test_store",
    ]


def test_order_e2e_items_leaves_noncontiguous_modules_alone():
    """A gap of other tests must not stretch the e2e fixture across them."""
    items = [
        _Item("test_cli_text_scan", "test_e2e.py"),
        _Item("test_store", "test_store.py"),
        _Item(test_e2e.DESTRUCTIVE_E2E_TEST, "test_e2e.py"),
    ]
    original = [item.name for item in items]
    test_e2e.order_e2e_items(items)
    assert [item.name for item in items] == original

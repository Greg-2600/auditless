"""Tests for SQLite persistence (hosts, keys metadata, reports)."""

import os
import sqlite3
import stat
from pathlib import Path

import pytest

from auditless.store import Store, data_dir


@pytest.fixture()
def store(tmp_path):
    """Isolated store (never touches the real ./data)."""
    return Store(tmp_path / "data")


def test_data_dir_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDITLESS_DATA_DIR", str(tmp_path / "custom"))
    assert data_dir() == tmp_path / "custom"
    assert (tmp_path / "custom").is_dir()


def test_data_dir_default_is_relative_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unset AUDITLESS_DATA_DIR resolves to ./data, created on demand."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AUDITLESS_DATA_DIR", raising=False)
    assert data_dir() == Path("data")
    assert (tmp_path / "data").is_dir()


def test_host_crud(store):
    host = store.upsert_host("web", "10.0.0.1", "admin", port=2222, auth="key")
    assert host["name"] == "web"
    assert host["has_key"] == 0
    assert store.get_host(host["id"])["hostname"] == "10.0.0.1"
    assert len(store.list_hosts()) == 1
    assert store.get_host("missing") is None
    assert store.delete_host(host["id"]) is True
    assert store.delete_host(host["id"]) is False
    assert store.list_hosts() == []


def test_host_auth_validated(store):
    with pytest.raises(ValueError, match="auth must be"):
        store.upsert_host("x", "h", "u", auth="token")


def test_key_bytes_never_in_records(store):
    host = store.upsert_host("k", "h", "u", auth="key")
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nSENTINEL-KEY-BYTES\n"
    store.set_host_key(host["id"], secret)
    assert store.has_host_key(host["id"]) is True
    assert store.get_host(host["id"])["has_key"] == 1
    path = store.key_path(host["id"])
    assert path.read_text() == secret
    if os.name != "nt":  # Windows has no POSIX permission bits
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == 0o600, oct(mode)
    # Metadata-only: no public surface carries the bytes.
    dumped = repr(store.get_host(host["id"])) + repr(store.list_hosts())
    assert "SENTINEL-KEY-BYTES" not in dumped
    store.clear_host_key(host["id"])
    assert store.has_host_key(host["id"]) is False
    assert not path.exists()
    with pytest.raises(KeyError):
        store.set_host_key("missing", secret)


def test_report_roundtrip(store):
    report = {"summary": {"hardening_index": 82}, "checks": []}
    store.save_report("r1", "h", "u", "done", report, None, "host1", 1.0, 2.0)
    store.save_report("r2", "h", "u", "error", None, "boom", None, 3.0, 4.0)
    rows = store.list_reports()
    assert [r["id"] for r in rows] == ["r2", "r1"]
    assert rows[0]["hardening_index"] is None
    assert store.list_reports(host_id="host1")[0]["id"] == "r1"
    import json

    full = store.get_report("r1")
    assert json.loads(full["report_json"])["summary"]["hardening_index"] == 82
    assert store.get_report("missing") is None
    assert store.delete_report("r1") is True
    assert store.delete_report("r1") is False


def test_report_metrics_aggregates_and_ignores_bad_durations(store):
    """Metrics count all rows but score/duration only usable ones; gauges drop."""
    assert store.report_metrics()["total"] == 0
    store.save_report(
        "r1",
        "h",
        "u",
        "done",
        {"summary": {"hardening_index": 80}},
        None,
        "host1",
        1.0,
        5.0,
    )
    store.save_report("r2", "h", "u", "error", None, "boom", None, 2.0, 1.0)
    store.save_report("r3", "h", "u", "queued", None, None, None, 3.0, None)
    snapshot = store.report_metrics()
    assert snapshot["total"] == 3
    assert snapshot["by_status"] == {"done": 1, "error": 1, "queued": 1}
    assert (snapshot["scored"], snapshot["score_avg"]) == (1, 80.0)
    assert (snapshot["score_min"], snapshot["score_max"]) == (80, 80)
    assert (snapshot["durations"], snapshot["duration_total"]) == (1, 4.0)
    assert (snapshot["duration_avg"], snapshot["duration_max"]) == (4.0, 4.0)
    assert store.delete_report("r1") is True
    assert store.report_metrics()["total"] == 2
    assert store.report_metrics()["scored"] == 0


def test_host_id_traversal_rejected(store, tmp_path):
    """Hostile ids must never reach the filesystem (CodeQL py/path-injection)."""
    from auditless.store import _safe_id

    for hostile in ("../escape", "..\\escape", "a/b", "", "x" * 65, ".", "a b"):
        with pytest.raises(ValueError):
            _safe_id(hostile)
        with pytest.raises(ValueError):
            store.key_path(hostile)
    # Unknown hostile ids vanish as 404-shaped KeyErrors, touching nothing.
    outside = tmp_path / "data" / "escape"
    assert not outside.exists()
    assert store.delete_host("../escape") is False
    assert not outside.exists()


def test_jump_host_fields_and_keys(store):
    """Jump columns persist; jump keys live apart from host keys."""
    host = store.upsert_host(
        "j",
        "inner",
        "u",
        jump_hostname="bastion",
        jump_port=2222,
        jump_username="b",
        jump_auth="key",
    )
    assert host["jump_hostname"] == "bastion"
    assert host["has_jump_key"] == 0
    store.set_host_key(host["id"], "HOST-PEM", kind="jump")
    assert store.get_host(host["id"])["has_jump_key"] == 1
    assert store.read_host_key(host["id"], kind="jump") == "HOST-PEM"
    assert store.key_path(host["id"], kind="jump").name.endswith(".jump")
    with pytest.raises(ValueError, match="kind must be"):
        store.set_host_key(host["id"], "x", kind="weird")
    store.clear_host_key(host["id"], kind="jump")
    assert store.get_host(host["id"])["has_jump_key"] == 0


def test_legacy_db_gains_jump_columns(tmp_path):
    """Stores created before jump support migrate on open."""
    import sqlite3

    from auditless.store import Store

    directory = tmp_path / "legacy"
    directory.mkdir()
    with sqlite3.connect(str(directory / "auditless.db")) as conn:
        conn.execute(
            "CREATE TABLE hosts (id TEXT PRIMARY KEY, name TEXT, hostname TEXT,"
            " port INTEGER, username TEXT, auth TEXT, has_key INTEGER,"
            " created_at REAL, updated_at REAL)"
        )
        conn.execute(
            "INSERT INTO hosts VALUES ('h1','n','h',22,'u','password',0,1.0,2.0)"
        )
        conn.commit()
    store = Store(directory)
    row = store.get_host("h1")
    assert row["jump_hostname"] == ""
    assert row["jump_port"] == 22
    updated = store.upsert_host("n", "h", "u", host_id="h1", jump_hostname="b")
    assert updated["jump_hostname"] == "b"


def test_backup_roundtrip_and_prune(store):
    """Snapshots restore fully; only the newest `keep` are retained."""
    store.upsert_host("b", "h", "u")
    first = store.backup(keep=2)
    assert first.exists()
    restored = Store(first.parent.parent)
    assert [h["name"] for h in restored.list_hosts()] == ["b"]
    # Rapid snapshots get unique names; only newest `keep` are retained.
    for _ in range(3):
        store.backup(keep=2)
    remaining = sorted((store.directory / "backups").glob("auditless-*.db"))
    assert len(remaining) == 2


def test_upsert_host_validates_jump_auth(store):
    """Jump auth is validated like primary auth."""
    with pytest.raises(ValueError, match="jump_auth must be"):
        store.upsert_host("x", "h", "u", jump_auth="token")


@pytest.mark.parametrize(
    "port",
    [0, -1, 65536, 70000, True, False, "22", "nope", 1.5, None],
)
def test_upsert_host_rejects_bad_ports(store, port):
    """Host ports outside 1..65535, and non-integers, are not stored."""
    with pytest.raises(ValueError, match="port must be an integer from 1 to 65535"):
        store.upsert_host("x", "h", "u", port=port)
    assert store.list_hosts() == []


@pytest.mark.parametrize(
    "jump_port",
    [0, -1, 65536, 70000, True, "nope", 1.5],
)
def test_upsert_host_rejects_bad_jump_ports(store, jump_port):
    """Jump ports use the same 1..65535 integer rule."""
    with pytest.raises(
        ValueError, match="jump_port must be an integer from 1 to 65535"
    ):
        store.upsert_host("x", "h", "u", jump_port=jump_port)
    assert store.list_hosts() == []


def test_upsert_host_accepts_port_boundaries(store):
    """1 and 65535 are valid host and jump ports."""
    low = store.upsert_host("low", "h", "u", port=1, jump_port=1)
    high = store.upsert_host("high", "h", "u", port=65535, jump_port=65535)
    assert (low["port"], low["jump_port"]) == (1, 1)
    assert (high["port"], high["jump_port"]) == (65535, 65535)


def test_list_hosts_offset_without_limit(store):
    """Offset-only pagination uses SQLite's unbounded LIMIT -1 form."""
    for name in ("a", "b", "c"):
        store.upsert_host(name, f"{name}.example", "u")
    page = store.list_hosts(offset=1)
    assert len(page) == 2
    assert {host["name"] for host in page} <= {"a", "b", "c"}
    assert len(store.list_hosts(limit=1, offset=2)) == 1


def test_unknown_host_key_helpers_are_safe(store):
    """Key helpers treat a vanished host as absent rather than crashing."""
    with pytest.raises(KeyError, match="unknown host"):
        store.read_host_key("missing")
    store.clear_host_key("missing")
    store.clear_host_key("missing", kind="jump")
    assert store.has_host_key("missing") is False


def test_refresh_next_run_ignores_unknown_schedule(store):
    """Best-effort refresh returns quietly when the row disappeared."""
    store._refresh_next_run("missing")


def test_update_schedule_validates_and_handles_empty_updates(store):
    """Bad notify_on is rejected; an empty update is a read-only no-op."""
    host = store.upsert_host("s", "h", "u")
    schedule = store.create_schedule(host["id"], "nightly", "0 3 * * *")
    with pytest.raises(ValueError, match="bad notify_on"):
        store.update_schedule(schedule["id"], notify_on="sms")
    assert store.update_schedule(schedule["id"]) == store.get_schedule(schedule["id"])
    assert store.update_schedule("missing") is None


def test_store_migrates_legacy_schedules_without_timezone(tmp_path):
    """Opening an older database adds the timezone column with a UTC default."""
    directory = tmp_path / "data"
    directory.mkdir()
    old_schema = """
        CREATE TABLE schedules (
            id TEXT PRIMARY KEY,
            host_id TEXT NOT NULL,
            name TEXT NOT NULL,
            cron TEXT NOT NULL,
            profile TEXT NOT NULL DEFAULT '',
            webhook_url TEXT NOT NULL DEFAULT '',
            notify_on TEXT NOT NULL DEFAULT 'regression',
            min_index INTEGER,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run REAL,
            next_run REAL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
    """
    with sqlite3.connect(directory / "auditless.db") as conn:
        conn.execute(old_schema)
    store = Store(directory)
    with sqlite3.connect(store.db_path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(schedules)")}
    assert "timezone" in columns
    host = store.upsert_host("s", "h", "u")
    schedule = store.create_schedule(host["id"], "nightly", "0 3 * * *")
    assert schedule["timezone"] == "UTC"


def test_mark_schedule_run_swallows_storage_errors(store):
    """A failing database never breaks the scheduler tick."""
    host = store.upsert_host("s", "h", "u")
    schedule = store.create_schedule(host["id"], "nightly", "0 3 * * *")
    store.db_path = store.directory / "missing-dir" / "auditless.db"
    store.mark_schedule_run(schedule["id"])


def test_compliance_waiver_lifecycle(store):
    """Waivers persist, filter by host/framework/expiry and revoke once."""
    host = store.upsert_host("wv", "10.0.0.9", "u")
    first = store.create_compliance_waiver(
        host["id"],
        "cis-ubuntu22",
        "5.2",
        "Compensating control",
        "security-lead",
        2000.0,
        created_by="operator",
    )
    second = store.create_compliance_waiver(
        host["id"],
        "pci-dss4",
        "2.2",
        "Migration window",
        "ciso",
        500.0,
        created_by="operator",
    )
    assert store.get_compliance_waiver("missing") is None
    assert store.get_compliance_waiver(first["id"])["approver"] == "security-lead"
    assert [row["id"] for row in store.list_compliance_waivers(host["id"])] == [
        second["id"],
        first["id"],
    ]
    assert [
        row["id"]
        for row in store.list_compliance_waivers(host["id"], framework="cis-ubuntu22")
    ] == [first["id"]]
    assert [
        row["id"]
        for row in store.list_compliance_waivers(host["id"], active_only=True, now=1000)
    ] == [first["id"]]
    assert store.list_compliance_waivers(host["id"], active_only=True, now=3000) == []
    revoked = store.revoke_compliance_waiver(first["id"], revoked_by="alice")
    assert revoked is not None and revoked["revoked_by"] == "alice"
    again = store.revoke_compliance_waiver(first["id"], revoked_by="bob")
    assert again is not None and again["revoked_by"] == "alice"
    assert store.revoke_compliance_waiver("missing") is None


def test_connect_rolls_back_failed_transaction(store):
    """Exceptions inside _connect roll back and propagate."""
    from auditless.store import _connect

    with pytest.raises(RuntimeError, match="boom"):
        with _connect(store.db_path) as conn:
            conn.execute(
                "INSERT INTO hosts (id, name, hostname, username, created_at,"
                " updated_at) VALUES ('rollback', 'n', 'h', 'u', 1.0, 1.0)"
            )
            raise RuntimeError("boom")
    with _connect(store.db_path) as conn:
        row = conn.execute("SELECT id FROM hosts WHERE id = 'rollback'").fetchone()
    assert row is None

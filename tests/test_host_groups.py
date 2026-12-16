"""Host groups/tags and group-level fleet rollups (ROADMAP item 32)."""

from __future__ import annotations

import json
import sqlite3

import pytest

from auditless import dashboard
from auditless.host_import import (
    export_record,
    parse_inventory,
    render_csv,
    render_json,
)
from auditless.store import (
    MAX_HOST_TAGS,
    Store,
    decode_tags,
    normalize_tags,
)


def test_normalize_tags_accepts_lists_and_text_forms() -> None:
    assert normalize_tags(None) == []
    assert normalize_tags("") == []
    assert normalize_tags([" Prod ", "team:web", "prod"]) == ["prod", "team:web"]
    assert normalize_tags("prod; team:web") == ["prod", "team:web"]
    assert normalize_tags("prod, team:web") == ["prod", "team:web"]
    assert normalize_tags('["Prod", "team:web"]') == ["prod", "team:web"]


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (42, "list of strings"),
        ([1], "list of strings"),
        ("bad tag", "may only contain"),
        ("-leading", "may only contain"),
        ("x" * 41, "40 characters or fewer"),
        ([f"tag{i}" for i in range(MAX_HOST_TAGS + 1)], "at most"),
        ("[not-json", "list or separated text"),
    ],
)
def test_normalize_tags_rejects_invalid_values(value: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        normalize_tags(value)


def test_decode_tags_is_defensive_about_legacy_values() -> None:
    assert decode_tags("") == []
    assert decode_tags("not json") == []
    assert decode_tags('{"a": 1}') == []
    assert decode_tags('["Prod"]') == ["prod"]
    assert decode_tags('["bad tag"]') == []
    assert decode_tags(["Prod"]) == ["prod"]
    assert decode_tags(42) == []


def test_store_persists_updates_and_filters_tags(tmp_path) -> None:
    store = Store(tmp_path / "data")
    first = store.upsert_host("a", "10.0.0.1", "u", tags=["Prod", "team:payments"])
    second = store.upsert_host("b", "10.0.0.2", "u", tags=["staging"])
    third = store.upsert_host("c", "10.0.0.3", "u")
    assert json.loads(first["tags"]) == ["prod", "team:payments"]
    assert decode_tags(second["tags"]) == ["staging"]
    assert decode_tags(third["tags"]) == []

    preserved = store.upsert_host("a2", "10.0.0.1", "u", host_id=first["id"])
    assert decode_tags(preserved["tags"]) == ["prod", "team:payments"]
    cleared = store.upsert_host("a2", "10.0.0.1", "u", host_id=first["id"], tags=[])
    assert decode_tags(cleared["tags"]) == []
    restored = store.upsert_host(
        "a2", "10.0.0.1", "u", host_id=first["id"], tags=["prod", "team:payments"]
    )
    assert decode_tags(restored["tags"]) == ["prod", "team:payments"]

    assert [row["id"] for row in store.list_hosts(tag="PROD")] == [first["id"]]
    assert [row["id"] for row in store.list_hosts(tag="team:payments")] == [first["id"]]
    assert store.list_hosts(tag="missing") == []

    store.upsert_host("d", "10.0.0.4", "u", tags=["prod"])
    store.upsert_host("e", "10.0.0.5", "u", tags=["prod"])
    tagged = store.list_hosts(tag="prod")
    assert len(tagged) == 3
    assert store.list_hosts(tag="prod", limit=1, offset=1) == tagged[1:2]
    with pytest.raises(ValueError, match="single tag"):
        store.list_hosts(tag="prod,staging")
    with pytest.raises(ValueError, match="may only contain"):
        store.list_hosts(tag="bad tag")
    with pytest.raises(ValueError, match="may only contain"):
        store.upsert_host("x", "10.0.0.9", "u", tags=["bad tag"])


def test_legacy_db_gains_tags_column(tmp_path) -> None:
    directory = tmp_path / "legacy-tags"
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
    assert row is not None and decode_tags(row["tags"]) == []
    updated = store.upsert_host("n", "h", "u", host_id="h1", tags=["prod"])
    assert decode_tags(updated["tags"]) == ["prod"]


def test_inventory_import_export_tags() -> None:
    rows, issues = parse_inventory(
        "csv",
        "name,hostname,username,tags\n"
        "web,192.0.2.1,root,Prod;team:web\n"
        "bad,192.0.2.2,root,bad tag\n",
    )
    assert issues[0].row == 3
    assert "tags may only contain" in issues[0].detail
    assert rows[0].tags == ("prod", "team:web")

    json_rows, json_issues = parse_inventory(
        "json",
        text=json.dumps(
            [
                {
                    "name": "web",
                    "hostname": "192.0.2.3",
                    "username": "root",
                    "tags": ["Prod", "team:web"],
                },
                {
                    "name": "staging",
                    "hostname": "192.0.2.4",
                    "username": "root",
                    "tags": "staging",
                },
                {
                    "name": "bad",
                    "hostname": "192.0.2.5",
                    "username": "root",
                    "tags": 42,
                },
            ]
        ),
    )
    assert json_rows[0].tags == ("prod", "team:web")
    assert json_rows[1].tags == ("staging",)
    assert json_issues[0].detail == "tags must be a list of strings or separated text"

    record = export_record(
        {
            "name": "web",
            "hostname": "192.0.2.1",
            "username": "root",
            "tags": '["prod", "team:web"]',
        }
    )
    assert record["tags"] == ["prod", "team:web"]
    csv_text = render_csv(
        [
            {
                "name": "web",
                "hostname": "192.0.2.1",
                "username": "root",
                "tags": ["prod", "team:web"],
            }
        ]
    )
    assert "prod;team:web" in csv_text
    rendered = render_json(
        [
            {
                "name": "web",
                "hostname": "192.0.2.1",
                "username": "root",
                "tags": ["prod", "team:web"],
            }
        ]
    )
    assert rendered[0]["tags"] == ["prod", "team:web"]


def test_host_tags_api_crud_filter_and_validation(asgi_client) -> None:
    created = asgi_client.post(
        "/api/hosts",
        json={
            "name": "web-a",
            "hostname": "192.0.2.10",
            "username": "root",
            "tags": ["Prod", "Team:Web"],
        },
    )
    assert created.status_code == 201, created.text
    host = created.json()
    assert host["tags"] == ["prod", "team:web"]
    host_id = host["id"]

    staging = asgi_client.post(
        "/api/hosts",
        json={
            "name": "web-b",
            "hostname": "192.0.2.11",
            "username": "root",
            "tags": ["staging"],
        },
    )
    assert staging.status_code == 201
    third = asgi_client.post(
        "/api/hosts",
        json={"name": "plain", "hostname": "192.0.2.12", "username": "root"},
    )
    assert third.status_code == 201
    assert third.json()["tags"] == []

    filtered = asgi_client.get("/api/hosts", params={"tag": "PROD"})
    assert filtered.status_code == 200
    assert [row["id"] for row in filtered.json()] == [host_id]
    assert asgi_client.get("/api/hosts", params={"tag": "bad tag"}).status_code == 400

    patched = asgi_client.patch(
        f"/api/hosts/{host_id}", json={"tags": ["Staging", "team:web"]}
    )
    assert patched.status_code == 200
    assert patched.json()["tags"] == ["staging", "team:web"]
    renamed = asgi_client.patch(f"/api/hosts/{host_id}", json={"name": "renamed"})
    assert renamed.json()["tags"] == ["staging", "team:web"]
    cleared = asgi_client.patch(f"/api/hosts/{host_id}", json={"tags": []})
    assert cleared.json()["tags"] == []
    assert (
        asgi_client.patch(
            f"/api/hosts/{host_id}", json={"tags": ["bad tag"]}
        ).status_code
        == 400
    )
    assert (
        asgi_client.post(
            "/api/hosts",
            json={
                "name": "bad",
                "hostname": "192.0.2.13",
                "username": "root",
                "tags": ["bad tag"],
            },
        ).status_code
        == 400
    )


def test_import_export_api_round_trips_tags(asgi_client) -> None:
    body = (
        "name,hostname,username,tags\n"
        "alpha,192.0.2.40,admin,prod;team:payments\n"
        "beta,192.0.2.41,root,staging\n"
    )
    imported = asgi_client.post(
        "/api/hosts/import", json={"format": "csv", "text": body}
    )
    assert imported.status_code == 200, imported.text
    payload = imported.json()
    assert payload["errors"] == []
    tags = {row["name"]: row["tags"] for row in payload["created"]}
    assert tags == {
        "alpha": ["prod", "team:payments"],
        "beta": ["staging"],
    }

    exported_json = asgi_client.get("/api/hosts/export", params={"format": "json"})
    rows = {row["name"]: row["tags"] for row in exported_json.json()}
    assert rows == tags
    exported_csv = asgi_client.get("/api/hosts/export", params={"format": "csv"})
    assert "prod;team:payments" in exported_csv.text
    assert "alpha,192.0.2.40,22,admin,password,,22,,password,prod;team:payments" in (
        exported_csv.text
    )

    updated = asgi_client.post(
        "/api/hosts/import",
        json={
            "format": "json",
            "hosts": [
                {
                    "name": "alpha",
                    "hostname": "192.0.2.40",
                    "username": "admin",
                    "tags": ["prod"],
                }
            ],
        },
    )
    assert updated.status_code == 200
    assert updated.json()["updated"][0]["tags"] == ["prod"]


def test_fleet_groups_rollups_and_tag_filter(asgi_client, client) -> None:
    store = dashboard.get_store()
    web_a = store.upsert_host("web-a", "10.0.0.1", "u", tags=["prod", "team:web"])
    web_b = store.upsert_host("web-b", "10.0.0.2", "u", tags=["prod"])
    db_a = store.upsert_host("db-a", "10.0.0.3", "u", tags=["prod", "team:db"])
    untagged = store.upsert_host("untagged", "10.0.0.4", "u")

    store.save_report(
        "r-a1",
        "web-a",
        "u",
        "done",
        {"summary": {"hardening_index": 70}},
        None,
        web_a["id"],
        50.0,
        51.0,
    )
    store.save_report(
        "r-a2",
        "web-a",
        "u",
        "done",
        {"summary": {"hardening_index": 80}},
        None,
        web_a["id"],
        100.0,
        101.0,
    )
    store.save_report(
        "r-b",
        "web-b",
        "u",
        "done",
        {"summary": {"hardening_index": 60}},
        None,
        web_b["id"],
        300.0,
        301.0,
    )
    store.save_report(
        "r-d",
        "untagged",
        "u",
        "done",
        {"summary": {"hardening_index": 10}},
        None,
        untagged["id"],
        400.0,
        401.0,
    )

    response = asgi_client.get("/api/fleet/groups")
    assert response.status_code == 200, response.text
    groups = response.json()
    assert [group["tag"] for group in groups] == ["prod", "team:db", "team:web"]
    prod = groups[0]
    assert prod["host_count"] == 3
    assert prod["scanned_hosts"] == 2
    assert prod["average_index"] == 70.0
    assert prod["min_index"] == 60
    assert prod["max_index"] == 80
    assert prod["latest_at"] == 300.0
    assert [row["name"] for row in prod["hosts"]] == ["db-a", "web-a", "web-b"]
    by_name = {row["name"]: row for row in prod["hosts"]}
    assert by_name["web-a"]["latest_index"] == 80
    assert by_name["web-a"]["total_reports"] == 2
    assert by_name["db-a"]["latest_index"] is None
    assert by_name["db-a"]["latest_report_id"] is None
    assert by_name["db-a"]["total_reports"] == 0

    assert groups[1]["host_count"] == 1
    assert groups[1]["scanned_hosts"] == 0
    assert groups[1]["average_index"] is None
    assert groups[2]["average_index"] == 80.0
    assert all(
        untagged["id"] != row["host_id"] for group in groups for row in group["hosts"]
    )

    assert asgi_client.get("/api/fleet", params={"tag": "bad tag"}).status_code == 400
    prod_fleet = asgi_client.get("/api/fleet", params={"tag": "prod"}).json()
    assert {row["host_id"] for row in prod_fleet} == {
        web_a["id"],
        web_b["id"],
        db_a["id"],
    }

    # ApiClient parity for the tag filter and the new groups endpoint.
    assert [row["id"] for row in client.list_hosts(tag="team:web")] == [web_a["id"]]
    client_groups = client.fleet_groups()
    assert [group["tag"] for group in client_groups] == [
        "prod",
        "team:db",
        "team:web",
    ]
    assert {row["host_id"] for row in client.fleet(tag="prod")} == {
        web_a["id"],
        web_b["id"],
        db_a["id"],
    }


def test_openapi_documents_fleet_groups(asgi_client) -> None:
    spec = asgi_client.get("/openapi.json").json()
    assert "/api/fleet/groups" in spec["paths"]
    params = {
        param["name"]
        for param in spec["paths"]["/api/hosts"]["get"].get("parameters", [])
    }
    assert "tag" in params

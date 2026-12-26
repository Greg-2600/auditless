"""Bulk host import and export (CSV/TSV/JSON) with per-row errors."""

from __future__ import annotations

import json

import pytest

from auditless import dashboard
from auditless.host_import import (
    MAX_IMPORT_CHARS,
    MAX_IMPORT_ROWS,
    export_record,
    parse_inventory,
    plan_import,
    render_csv,
    render_json,
)


def _csv(*rows: str) -> str:
    return "name,hostname,username,port,auth\n" + "\n".join(rows) + "\n"


def test_csv_keeps_valid_rows_and_numbers_errors() -> None:
    rows, issues = parse_inventory(
        "csv",
        _csv(
            "web,192.0.2.10,admin,22,key",
            ",192.0.2.11,admin,22,key",
            "db,192.0.2.12,root,nope,password",
            "web,192.0.2.10,admin,2222,key",
        ),
    )
    assert [row.hostname for row in rows] == ["192.0.2.10"]
    assert rows[0].row == 2
    assert rows[0].auth == "key"
    assert [(issue.row, issue.detail) for issue in issues] == [
        (3, "name is required"),
        (4, "port must be an integer from 1 to 65535"),
        (5, "duplicate hostname and username of row 2"),
    ]


def test_tsv_inventory_ignores_notes_and_blank_passwords() -> None:
    text = (
        "name\thostname\tport\tusername\tpassword\tnotes\n"
        "web-01\t192.0.2.10\t22\toperator\t\tweb tier\n"
        "db-01\t192.0.2.20\t2222\toperator\t\tdatabase\n"
    )
    rows, issues = parse_inventory("csv", text)
    assert issues == []
    assert [(row.name, row.port, row.auth) for row in rows] == [
        ("web-01", 22, "password"),
        ("db-01", 2222, "password"),
    ]


def test_secret_columns_are_rejected_without_echoing_the_value() -> None:
    secret = "s3cret-password-value"
    _rows, issues = parse_inventory(
        "csv",
        "name,hostname,username,password\n"
        f"ok,192.0.2.10,root,\n"
        f"bad,192.0.2.11,root,{secret}\n",
    )
    assert issues[0].row == 3
    assert "not imported" in issues[0].detail
    assert secret not in issues[0].detail


def test_json_list_wrapper_and_object_errors() -> None:
    text = json.dumps(
        {
            "hosts": [
                {
                    "name": "jump",
                    "hostname": "192.0.2.30",
                    "username": "admin",
                    "auth": "key",
                    "jump_hostname": "bastion",
                    "jump_port": 2222,
                    "jump_username": "jump",
                    "jump_auth": "key",
                },
                "nope",
                {
                    "name": "bad",
                    "hostname": "192.0.2.31",
                    "username": "root",
                    "auth": "cert",
                },
            ]
        }
    )
    rows, issues = parse_inventory("json", text)
    assert rows[0].jump_hostname == "bastion"
    assert rows[0].jump_port == 2222
    assert rows[0].jump_auth == "key"
    assert issues[0].detail == "host must be an object"
    assert issues[1].detail == "auth must be password or key"


def test_hosts_argument_and_document_errors() -> None:
    rows, issues = parse_inventory(
        "json",
        hosts=[{"name": "a", "hostname": "192.0.2.1", "username": "u", "port": 22}],
    )
    assert rows[0].name == "a"
    assert issues == []
    with pytest.raises(ValueError, match="not both"):
        parse_inventory("json", text="[]", hosts=[])
    with pytest.raises(ValueError, match="only valid when format is json"):
        parse_inventory("csv", hosts=[{"name": "a"}])
    with pytest.raises(ValueError, match="format must be csv or json"):
        parse_inventory("xlsx", text="[]")
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_inventory("json", text='{"password": "s3cret"')
    with pytest.raises(ValueError, match="list of hosts"):
        parse_inventory("json", text='{"name": "x"}')
    with pytest.raises(ValueError, match="no host rows"):
        parse_inventory("csv", text="name,hostname,username\n")
    with pytest.raises(ValueError, match="header row"):
        parse_inventory("csv", text=",,\n")
    with pytest.raises(ValueError, match=str(MAX_IMPORT_CHARS)):
        parse_inventory("csv", text="x" * (MAX_IMPORT_CHARS + 1))
    with pytest.raises(ValueError, match=str(MAX_IMPORT_ROWS)):
        parse_inventory(
            "json",
            hosts=[
                {"name": f"h{i}", "hostname": f"192.0.2.{i}", "username": "u"}
                for i in range(MAX_IMPORT_ROWS + 1)
            ],
        )


def test_field_rules_and_formula_round_trip() -> None:
    rows, issues = parse_inventory(
        "json",
        text=json.dumps(
            [
                {"name": "ok", "hostname": "bad host", "username": "root"},
                {"name": "ok", "hostname": "192.0.2.2", "username": "has space"},
                {"name": "x" * 129, "hostname": "192.0.2.3", "username": "root"},
                {"name": "ctl", "hostname": "192.0.2.4", "username": "ro\not"},
                {"name": True, "hostname": "192.0.2.5", "username": "root"},
                {
                    "name": "'=web",
                    "hostname": "192.0.2.6",
                    "username": "root",
                    "port": True,
                },
            ]
        ),
    )
    assert rows == []
    details = [issue.detail for issue in issues]
    assert "hostname cannot contain whitespace" in details[0]
    assert "username cannot contain whitespace" in details[1]
    assert "name must be 128 characters or fewer" in details[2]
    assert "username contains a control character" in details[3]
    assert details[4] == "name must be text"
    assert "port must be an integer from 1 to 65535" in details[5]
    assert details[5].startswith("name is required") is False
    # The formula prefix is stripped, then the name is kept.
    restored, restored_issues = parse_inventory(
        "csv",
        "name,hostname,username\n'=web,192.0.2.6,root\n",
    )
    assert restored_issues == []
    assert restored[0].name == "=web"
    exported = render_csv(
        [{"name": "=web", "hostname": "192.0.2.6", "username": "root", "port": 22}]
    )
    assert exported.splitlines()[1].startswith("'=web,192.0.2.6,22,root")
    bom, _bom_issues = parse_inventory(
        "csv", "\ufeffname,hostname,username\nweb,192.0.2.7,root\n"
    )
    assert bom[0].name == "web"
    rendered = render_json(
        [{"name": "web", "hostname": "192.0.2.7", "username": "root", "has_key": 1}]
    )
    assert rendered == [
        {
            "name": "web",
            "hostname": "192.0.2.7",
            "port": 22,
            "username": "root",
            "auth": "password",
            "jump_hostname": "",
            "jump_port": 22,
            "jump_username": "",
            "jump_auth": "password",
            "tags": [],
        }
    ]
    assert "has_key" not in rendered[0]


def test_plan_import_updates_one_match_and_refuses_ambiguous() -> None:
    rows, _issues = parse_inventory(
        "json",
        hosts=[
            {"name": "new", "hostname": "192.0.2.8", "username": "root"},
            {"name": "old", "hostname": "192.0.2.9", "username": "root"},
            {"name": "amb", "hostname": "192.0.2.10", "username": "root"},
        ],
    )
    planned, issues = plan_import(
        rows,
        [
            {"id": "h1", "hostname": "192.0.2.9", "username": "root"},
            {"id": "a", "hostname": "192.0.2.10", "username": "root"},
            {"id": "b", "hostname": "192.0.2.10", "username": "root"},
        ],
    )
    assert [(host_id, row.name) for host_id, row in planned] == [
        (None, "new"),
        ("h1", "old"),
    ]
    assert issues[0].detail.startswith("more than one saved host")


def test_import_export_api_round_trip(asgi_client) -> None:
    secret = "s3cret-password-value"
    body = (
        "name,hostname,username,port,auth,password\n"
        "zeta,192.0.2.50,root,22,key,\n"
        "alpha,192.0.2.40,admin,2222,password,\n"
        f"leak,192.0.2.41,root,22,password,{secret}\n"
        "alpha,192.0.2.40,admin,22,key,\n"
    )
    created = asgi_client.post(
        "/api/hosts/import", json={"format": "csv", "text": body}
    )
    assert created.status_code == 200, created.text
    payload = created.json()
    assert secret not in created.text
    assert [host["name"] for host in payload["created"]] == ["zeta", "alpha"]
    assert payload["updated"] == []
    assert [error["row"] for error in payload["errors"]] == [4, 5]
    assert "not imported" in payload["errors"][0]["detail"]
    assert "duplicate" in payload["errors"][1]["detail"]
    assert payload["created"][0]["auth"] == "key"
    assert payload["created"][1]["port"] == 2222

    again = asgi_client.post(
        "/api/hosts/import",
        json={
            "format": "json",
            "hosts": [
                {
                    "name": "=alpha",
                    "hostname": "192.0.2.40",
                    "username": "admin",
                    "port": 22,
                    "auth": "key",
                    "jump_hostname": "bastion",
                    "jump_port": 2222,
                    "jump_username": "jump",
                    "jump_auth": "key",
                }
            ],
        },
    )
    assert again.status_code == 200, again.text
    updated = again.json()
    assert updated["created"] == []
    assert updated["updated"][0]["id"] == payload["created"][1]["id"]
    assert updated["updated"][0]["name"] == "=alpha"
    assert updated["updated"][0]["jump_hostname"] == "bastion"
    assert updated["updated"][0]["has_key"] == 0

    exported = asgi_client.get("/api/hosts/export", params={"format": "csv"})
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "auditless-hosts.csv" in exported.headers["content-disposition"]
    lines = exported.text.splitlines()
    assert lines[0].startswith("name,hostname,port,username,auth")
    assert lines[1].startswith("'=alpha,192.0.2.40,22,admin,key,bastion,2222,jump,key")
    assert lines[2].startswith("zeta,192.0.2.50,22,root,key")
    assert secret not in exported.text
    assert "BEGIN" not in exported.text

    downloaded = asgi_client.get("/api/hosts/export", params={"format": "json"})
    assert downloaded.headers["content-type"].startswith("application/json")
    names = [row["name"] for row in downloaded.json()]
    assert names == ["=alpha", "zeta"]
    assert "has_key" not in downloaded.text

    audit = json.dumps(dashboard.get_store().list_audit(limit=20))
    assert secret not in audit
    assert "host.import" in audit


def test_import_document_errors_do_not_write_hosts(asgi_client) -> None:
    too_many = "name,hostname,username\n" + "".join(
        f"h{i},192.0.2.{i % 200},user\n" for i in range(MAX_IMPORT_ROWS + 1)
    )
    response = asgi_client.post(
        "/api/hosts/import", json={"format": "csv", "text": too_many}
    )
    assert response.status_code == 400
    assert response.headers["content-type"].startswith("application/problem+json")
    assert "500" in response.json()["detail"]
    assert asgi_client.get("/api/hosts").json() == []

    broken = asgi_client.post(
        "/api/hosts/import",
        json={"format": "json", "text": '{"password": "s3cret-password-value"'},
    )
    assert broken.status_code == 400
    assert broken.json()["detail"] == "inventory is not valid JSON"
    assert "s3cret-password-value" not in broken.text

    bad_format = asgi_client.get("/api/hosts/export", params={"format": "xml"})
    assert bad_format.status_code == 400
    assert bad_format.json()["detail"] == "format must be csv or json"
    empty = asgi_client.get("/api/hosts/export")
    assert empty.json() == []


def test_import_requires_token_and_refuses_ambiguous_hosts(
    asgi_client, monkeypatch
) -> None:
    first = asgi_client.post(
        "/api/hosts",
        json={"name": "one", "hostname": "192.0.2.70", "username": "root"},
    )
    second = asgi_client.post(
        "/api/hosts",
        json={"name": "two", "hostname": "192.0.2.70", "username": "root"},
    )
    assert first.status_code == second.status_code == 201
    ambiguous = asgi_client.post(
        "/api/hosts/import",
        json={
            "format": "json",
            "hosts": [{"name": "three", "hostname": "192.0.2.70", "username": "root"}],
        },
    )
    assert ambiguous.status_code == 200
    assert ambiguous.json()["created"] == []
    assert ambiguous.json()["updated"] == []
    assert "more than one" in ambiguous.json()["errors"][0]["detail"]
    assert len(asgi_client.get("/api/hosts").json()) == 2

    monkeypatch.setenv("AUDITLESS_TOKEN", "secret-token")
    denied = asgi_client.post(
        "/api/hosts/import",
        json={"format": "json", "text": "[]"},
    )
    assert denied.status_code == 401
    denied_export = asgi_client.get("/api/hosts/export")
    assert denied_export.status_code == 401
    allowed = asgi_client.get(
        "/api/hosts/export",
        headers={"Authorization": "Bearer secret-token"},
    )
    assert allowed.status_code == 200


def test_import_reports_store_rejection(asgi_client, monkeypatch) -> None:
    def _reject(_self: object, *_args: object, **_kwargs: object) -> None:
        raise ValueError("auth must be 'password' or 'key'")

    monkeypatch.setattr(dashboard.Store, "upsert_host", _reject)
    response = asgi_client.post(
        "/api/hosts/import",
        json={
            "format": "json",
            "hosts": [{"name": "a", "hostname": "192.0.2.80", "username": "root"}],
        },
    )
    assert response.status_code == 200
    assert response.json()["created"] == []
    assert response.json()["errors"][0]["detail"] == "auth must be 'password' or 'key'"


def test_dashboard_exposes_import_controls(asgi_client) -> None:
    html = asgi_client.get("/").text
    assert 'id="hostimp"' in html
    assert 'id="hostfmt"' in html
    assert "importHosts()" in html
    assert "exportHosts('csv')" in html
    assert "/api/hosts/import" in html
    assert "/api/hosts/export?format=" in html
    assert "esc(e.detail)" in html


def test_client_import_and_export_requests(monkeypatch) -> None:
    from auditless.client import ApiClient

    seen: dict[str, object] = {}

    class _Response:
        def __init__(self, body: bytes, content_type: str) -> None:
            self._body = body
            self.headers = {"Content-Type": content_type}

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc: object) -> bool:
            return False

    def fake_urlopen(request, timeout=None):
        seen["url"] = request.full_url
        seen["method"] = request.get_method()
        seen["body"] = request.data
        if request.get_method() == "GET":
            return _Response(b"name,hostname\n", "text/csv")
        return _Response(b'{"created":[],"updated":[],"errors":[]}', "application/json")

    monkeypatch.setattr("auditless.client.urllib.request.urlopen", fake_urlopen)
    api = ApiClient("http://example.test")
    imported = api.import_hosts(
        hosts=[{"name": "a", "hostname": "192.0.2.1", "username": "root"}]
    )
    assert imported["errors"] == []
    assert seen["method"] == "POST"
    assert seen["url"] == "http://example.test/api/hosts/import"
    assert b'"hosts"' in seen["body"]
    exported = api.export_hosts(format="csv")
    assert exported == "name,hostname\n"
    assert seen["method"] == "GET"
    assert seen["url"] == "http://example.test/api/hosts/export?format=csv"


@pytest.mark.parametrize(
    ("fmt", "text"),
    [
        ("json", ""),
        ("json", "[]"),
        ("csv", ""),
        ("csv", " \n"),
    ],
)
def test_empty_inventory_documents_are_rejected(fmt: str, text: str) -> None:
    with pytest.raises(ValueError, match="no host rows"):
        parse_inventory(fmt, text=text)


@pytest.mark.parametrize("payload", ["42", '"hosts"', "{}", '{"hosts": 42}'])
def test_json_inventory_requires_list_shape(payload: str) -> None:
    with pytest.raises(ValueError, match="list of hosts"):
        parse_inventory("json", text=payload)


def test_empty_hosts_list_is_rejected() -> None:
    with pytest.raises(ValueError, match="no host rows"):
        parse_inventory("json", hosts=[])


def test_csv_skips_blank_rows_and_keeps_row_numbers() -> None:
    rows, issues = parse_inventory(
        "csv", "name,hostname,username\n,,\nweb,192.0.2.1,root\n"
    )
    assert issues == []
    assert [(row.row, row.hostname) for row in rows] == [(3, "192.0.2.1")]


@pytest.mark.parametrize(
    ("port", "expected"),
    [("  ", 22), (" 2222 ", 2222), (1, 1), (65535, 65535)],
)
def test_port_accepts_integer_strings_and_blank_defaults(
    port: object, expected: int
) -> None:
    rows, issues = parse_inventory(
        "json",
        hosts=[{"name": "a", "hostname": "h", "username": "u", "port": port}],
    )
    assert issues == []
    assert rows[0].port == expected


@pytest.mark.parametrize("value", [True, 1.5, [], {}])
def test_auth_rejects_non_text_values(value: object) -> None:
    rows, issues = parse_inventory(
        "json",
        hosts=[
            {
                "name": "a",
                "hostname": "h",
                "username": "u",
                "auth": value,
                "jump_auth": value,
            }
        ],
    )
    assert rows == []
    assert issues[0].detail == "auth must be text; jump auth must be text"


@pytest.mark.parametrize("secret", [123, 1.5, ["x"]])
def test_non_text_secret_columns_are_still_rejected(secret: object) -> None:
    rows, issues = parse_inventory(
        "json",
        hosts=[{"name": "a", "hostname": "h", "username": "u", "token": secret}],
    )
    assert rows == []
    assert "not imported" in issues[0].detail


def test_non_string_keys_are_ignored() -> None:
    rows, issues = parse_inventory(
        "json",
        hosts=[{1: "ignored", "name": "a", "hostname": "h", "username": "u"}],
    )
    assert issues == []
    assert rows[0].name == "a"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2222", 2222),
        (" 2222 ", 2222),
        ("not-a-port", 22),
        ("", 22),
        (True, 22),
        (None, 22),
        (1.5, 22),
    ],
)
def test_export_port_normalizes_values(value: object, expected: int) -> None:
    record = export_record({"port": value, "jump_port": value})
    assert record["port"] == expected
    assert record["jump_port"] == expected

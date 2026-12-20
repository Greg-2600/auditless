"""Focused coverage for dashboard request helpers and error paths.

The dashboard is exercised in-process through the ASGI TestClient fixture
so no live uvicorn socket, SSH session, or model call is required.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from auditless import dashboard


def _report(index: int = 50) -> dict:
    return {
        "system": {
            "hostname": "h",
            "os": "Ubuntu 22.04",
            "kernel": "1",
            "uptime": "1d",
        },
        "summary": {"hardening_index": index, "total_checks": 0},
        "checks": [],
        "ports": {"open_ports": []},
    }


def _host(asgi_client, name: str = "h", auth: str = "password", **extra) -> dict:
    payload = {
        "name": name,
        "hostname": f"10.0.0.{len(name)}",
        "username": "u",
        "auth": auth,
        **extra,
    }
    response = asgi_client.post("/api/hosts", json=payload)
    assert response.status_code == 201
    return response.json()


def _fake_cli(seen: dict):
    def fake(argv):
        seen["argv"] = argv
        out = Path(argv[argv.index("--output") + 1])
        out.write_text(json.dumps(_report()), encoding="utf-8")
        return 0

    return fake


def test_parse_time_param_handles_non_finite_and_naive_values():
    with pytest.raises(HTTPException) as exc_info:
        dashboard._parse_time_param("nan", "since")
    assert exc_info.value.status_code == 400
    assert dashboard._parse_time_param("2026-01-01T00:00:00", "since") == 1767225600.0
    assert dashboard._parse_time_param("2026-01-01T00:00:00Z", "since") == 1767225600.0


def test_append_job_log_ignores_empty_text():
    job = dashboard.ScanJob(id="empty-log", hostname="h", username="u")
    dashboard._append_job_log(job, "")
    assert job.log == ""


def test_register_job_evicts_oldest_when_capacity_exceeded(asgi_client):
    for index in range(dashboard.MAX_JOBS + 1):
        job = dashboard.ScanJob(id=f"cap-{index}", hostname="h", username="u")
        dashboard._register_job(job)
    assert "cap-0" not in dashboard._jobs
    assert len(dashboard._jobs_order) == dashboard.MAX_JOBS


def test_save_report_copy_swallows_oserror(tmp_path, monkeypatch):
    (tmp_path / "reports").write_text("not a directory", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    dashboard._save_report_copy("host", _report())


def test_tee_writer_forwards_text_and_suppresses_callback_errors():
    seen: list[str] = []
    writer = dashboard._TeeWriter(seen.append)
    assert writer.write("hello") == 5
    assert writer.getvalue() == "hello"
    assert seen == ["hello"]

    def boom(_text: str) -> None:
        raise RuntimeError("callback failed")

    failing = dashboard._TeeWriter(boom)
    assert failing.write("x") == 1
    assert failing.getvalue() == "x"

    silent = dashboard._TeeWriter(None)
    assert silent.write("") == 0


def test_run_scan_builds_all_optional_cli_flags(monkeypatch):
    seen: dict = {}
    monkeypatch.setattr("auditless.cli.main", _fake_cli(seen))
    report = dashboard.run_scan(
        {
            "hostname": "h",
            "username": "u",
            "password": "pw",
            "key_path": "/tmp/key",
            "scan_ports": "22,80",
            "profile": "strict",
            "check_package_hygiene": True,
            "strict_host_key_checking": False,
            "jobs": 2,
            "no_cache": True,
            "only_tests": "FIRE-4512",
            "skip_tests": "STOR-6310",
            "reuse_session": False,
            "gateway": {
                "hostname": "bastion",
                "port": 2222,
                "username": "jump",
                "password": "jp",
                "key_path": "/tmp/jump-key",
            },
        }
    )
    argv = seen["argv"]
    assert report["summary"]["hardening_index"] == 50
    for flag in (
        "--key-file",
        "--scan-ports",
        "--profile",
        "--check-package-hygiene",
        "--no-strict-host-key-checking",
        "--jobs",
        "--no-cache",
        "--only-tests",
        "--skip-tests",
        "--jump-host",
        "--jump-password",
        "--jump-key-file",
    ):
        assert flag in argv
    assert "--reuse-session" not in argv


def test_run_scan_gateway_without_credentials(monkeypatch):
    seen: dict = {}
    monkeypatch.setattr("auditless.cli.main", _fake_cli(seen))
    dashboard.run_scan(
        {
            "hostname": "h",
            "username": "u",
            "password": "pw",
            "gateway": {"hostname": "bastion"},
        }
    )
    argv = seen["argv"]
    assert "--jump-host" in argv
    assert "--jump-password" not in argv
    assert "--jump-key-file" not in argv


def test_run_scan_reports_nonzero_exit_and_system_exit(monkeypatch):
    monkeypatch.setattr("auditless.cli.main", lambda _argv: 2)
    with pytest.raises(RuntimeError, match="exit 2"):
        dashboard.run_scan({"hostname": "h", "username": "u", "password": "pw"})

    def stop(_argv):
        raise SystemExit(5)

    monkeypatch.setattr("auditless.cli.main", stop)
    with pytest.raises(RuntimeError, match="exit 5"):
        dashboard.run_scan({"hostname": "h", "username": "u", "password": "pw"})


def test_run_job_logs_optional_settings_and_output(asgi_client, monkeypatch):
    def fake_run_scan(params, log_cb=None):
        log_cb("progress line\n\n")
        log_cb("\n\n")
        params["password"] = None
        return {
            "summary": {
                "hardening_index": 50,
                "passed": 1,
                "warned": 0,
                "failed": 0,
                "total_checks": 1,
            }
        }

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    monkeypatch.setattr(dashboard, "_save_report_copy", lambda *_args: None)
    job = dashboard.ScanJob(id="log-job", hostname="h", username="u")
    params = {
        "hostname": "h",
        "username": "u",
        "password": "pw",
        "port": 2222,
        "profile": "strict",
        "scan_ports": "22,80",
        "enable_rootkit_scan": True,
        "check_package_hygiene": True,
        "strict_host_key_checking": True,
    }
    dashboard._run_job(job, params, None, "tester")
    assert job.status == "done"
    assert "profile: strict" in job.log
    assert "port scan targets: 22,80" in job.log
    assert "rootkit scan enabled" in job.log
    assert "package hygiene checks enabled" in job.log
    assert "strict host-key checking: on" in job.log
    assert "progress line" in job.log


def test_persist_job_swallows_store_errors(monkeypatch):
    class Boom:
        def save_report(self, *_args, **_kwargs):
            raise RuntimeError("store down")

    monkeypatch.setattr(dashboard, "get_store", lambda: Boom())
    job = dashboard.ScanJob(id="persist", hostname="h", username="u")
    dashboard._persist_job(job, None)


def test_audit_swallows_store_errors(monkeypatch):
    class Boom:
        def audit(self, *_args, **_kwargs):
            raise RuntimeError("audit down")

    monkeypatch.setattr(dashboard, "get_store", lambda: Boom())
    dashboard._audit("actor", "action")


def test_status_title_falls_back_for_unknown_code():
    assert dashboard._status_title(999) == "HTTP error"


def test_problem_openapi_skips_non_method_path_keys(monkeypatch):
    monkeypatch.setattr(
        dashboard,
        "get_openapi",
        lambda **_kwargs: {"paths": {"/x": {"parameters": []}}},
    )
    monkeypatch.setattr(dashboard.app, "openapi_schema", None)
    schema = dashboard._problem_openapi()
    assert "/x" in schema["paths"]


def test_resolve_host_scan_requires_stored_jump_key(asgi_client):
    host = _host(asgi_client, "jumpkey", jump_hostname="bastion", jump_auth="key")
    with pytest.raises(ValueError, match="jump host uses key auth"):
        dashboard.resolve_host_scan(host["id"], {"password": "pw"})


def test_diff_reports_reports_new_and_changed_checks():
    before = {
        "summary": {"hardening_index": 50},
        "checks": [
            {"test_id": "A", "item": "a", "status": "pass", "details": "old"},
            {"test_id": "C", "item": "c", "status": "pass", "details": "gone"},
        ],
    }
    after = {
        "summary": {"hardening_index": 60},
        "checks": [
            {"test_id": "A", "item": "a", "status": "pass", "details": "new"},
            {"test_id": "B", "item": "b", "status": "warn", "details": "new"},
        ],
    }
    diff = dashboard.diff_reports(before, after)
    assert [row["test_id"] for row in diff["changed"]] == ["A"]
    assert [row["test_id"] for row in diff["new"]] == ["B"]
    assert [row["test_id"] for row in diff["gone"]] == ["C"]


def test_delete_job_handles_missing_order_entry(asgi_client):
    job = dashboard.ScanJob(id="orphan", hostname="h", username="u")
    dashboard._jobs[job.id] = job
    assert dashboard.delete_job(job.id) is True


def test_list_profiles_handles_import_error(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "auditless.config", None)
    assert dashboard.list_profiles() == []


def test_list_profiles_finds_default_profile(tmp_path, monkeypatch):
    from auditless import config

    profile = tmp_path / "custom.yaml"
    profile.write_text("rules: []\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "get_config_dirs", lambda: [])
    monkeypatch.setattr(config, "get_default_profile_paths", lambda: [profile, profile])
    found = dashboard.list_profiles()
    assert found == [{"name": "custom", "path": str(profile), "source": "auto"}]


def test_render_report_dict_json_round_trip():
    content, content_type = dashboard.render_report_dict({"a": 1}, "json")
    assert json.loads(content) == {"a": 1}
    assert content_type == "application/json"


def test_render_report_dict_html_and_pdf():
    """Stored reports can be re-rendered as self-contained HTML or PDF."""
    html, html_type = dashboard.render_report_dict(_report(), "html")
    assert isinstance(html, str)
    assert html.startswith("<!doctype html>")
    assert html_type.startswith("text/html")

    pdf, pdf_type = dashboard.render_report_dict(_report(), "pdf")
    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf_type == "application/pdf"


def test_scan_and_host_error_paths(asgi_client):
    assert asgi_client.get("/api/scans/missing/report").status_code == 404
    invalid_auth = {"name": "n", "hostname": "h", "username": "u", "auth": "bad"}
    assert asgi_client.post("/api/hosts", json=invalid_auth).status_code == 400
    invalid_jump = {
        "name": "n",
        "hostname": "h",
        "username": "u",
        "jump_auth": "bad",
    }
    assert asgi_client.post("/api/hosts", json=invalid_jump).status_code == 400
    assert asgi_client.delete("/api/hosts/missing").status_code == 404
    assert asgi_client.delete("/api/hosts/missing/key").status_code == 404


def test_update_host_error_paths(asgi_client):
    assert (
        asgi_client.patch("/api/hosts/missing", json={"name": "x"}).status_code == 404
    )
    host = _host(asgi_client, "update")
    assert (
        asgi_client.patch(f"/api/hosts/{host['id']}", json={"auth": "bad"}).status_code
        == 400
    )
    assert (
        asgi_client.patch(
            f"/api/hosts/{host['id']}", json={"jump_auth": "bad"}
        ).status_code
        == 400
    )


def test_create_host_maps_store_validation_error(asgi_client, monkeypatch):
    class Boom:
        def upsert_host(self, *_args, **_kwargs):
            raise ValueError("invalid host")

    monkeypatch.setattr(dashboard, "get_store", lambda: Boom())
    response = asgi_client.post(
        "/api/hosts",
        json={"name": "n", "hostname": "h", "username": "u", "auth": "password"},
    )
    assert response.status_code == 400


def test_stored_report_error_paths(asgi_client):
    assert asgi_client.get("/api/reports/missing").status_code == 404
    assert asgi_client.delete("/api/reports/missing").status_code == 404
    assert asgi_client.get("/api/reports/missing/report").status_code == 404
    store = dashboard.get_store()
    store.save_report("incomplete", "h", "u", "done", None, None, None, 1.0, 2.0)
    row = asgi_client.get("/api/reports/incomplete")
    assert row.status_code == 200
    assert "report" not in row.json()
    assert asgi_client.get("/api/reports/incomplete/report").status_code == 409
    diff = asgi_client.get(
        "/api/diff", params={"from_id": "incomplete", "to_id": "incomplete"}
    )
    assert diff.status_code == 409


def test_host_compliance_error_paths(asgi_client):
    assert asgi_client.get("/api/hosts/missing/compliance").status_code == 404
    bad_framework = asgi_client.get(
        "/api/hosts/x/compliance", params={"framework": "bogus"}
    )
    assert bad_framework.status_code == 400
    host = _host(asgi_client, "compliance")
    assert asgi_client.get(f"/api/hosts/{host['id']}/compliance").status_code == 409
    store = dashboard.get_store()
    store.save_report("failed", "h", "u", "error", None, "boom", host["id"], 1.0, 2.0)
    store.save_report("empty", "h", "u", "done", None, None, host["id"], 2.0, 3.0)
    assert asgi_client.get(f"/api/hosts/{host['id']}/compliance").status_code == 409


def test_host_key_store_error_paths(asgi_client, monkeypatch):
    host = _host(asgi_client, "keyerror")
    store = dashboard.get_store()

    def fail(*_args, **_kwargs):
        raise ValueError("bad key kind")

    monkeypatch.setattr(store, "set_host_key", fail)
    response = asgi_client.put(f"/api/hosts/{host['id']}/key", json={"key": "PEM"})
    assert response.status_code == 404

    monkeypatch.setattr(store, "has_host_key", fail)
    assert asgi_client.get(f"/api/hosts/{host['id']}/key").status_code == 404

    monkeypatch.setattr(store, "clear_host_key", fail)
    assert asgi_client.delete(f"/api/hosts/{host['id']}/key").status_code == 404


def test_schedule_error_paths(asgi_client):
    assert (
        asgi_client.patch("/api/schedules/missing", json={"name": "x"}).status_code
        == 404
    )
    assert asgi_client.delete("/api/schedules/missing").status_code == 404
    host = _host(asgi_client, "schedule")
    schedule = asgi_client.post(
        "/api/schedules",
        json={"host_id": host["id"], "name": "nightly", "cron": "0 3 * * *"},
    ).json()
    assert (
        asgi_client.patch(
            f"/api/schedules/{schedule['id']}", json={"cron": "not a cron"}
        ).status_code
        == 400
    )
    assert asgi_client.post(f"/api/schedules/{schedule['id']}/run").status_code == 400


def test_stored_report_render_and_format_error(asgi_client):
    store = dashboard.get_store()
    store.save_report("renderable", "h", "u", "done", _report(), None, None, 1.0, 2.0)
    assert asgi_client.get("/api/reports/renderable/report").status_code == 200
    html = asgi_client.get("/api/reports/renderable/report", params={"format": "html"})
    assert html.status_code == 200
    assert html.text.startswith("<!doctype html>")
    pdf = asgi_client.get("/api/reports/renderable/report", params={"format": "pdf"})
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF-1.4")
    bad_format = asgi_client.get(
        "/api/reports/renderable/report", params={"format": "bogus"}
    )
    assert bad_format.status_code == 400


def test_host_compliance_maps_scoring_error(asgi_client, monkeypatch):
    host = _host(asgi_client, "score")
    dashboard.get_store().save_report(
        "scored", "h", "u", "done", _report(), None, host["id"], 1.0, 2.0
    )

    def fail(*_args, **_kwargs):
        raise ValueError("unsupported report")

    monkeypatch.setattr("auditless.compliance.compliance_summary", fail)
    response = asgi_client.get(f"/api/hosts/{host['id']}/compliance")
    assert response.status_code == 400


def test_remediation_error_paths(asgi_client):
    assert asgi_client.post("/api/reports/missing/remediations").status_code == 404
    store = dashboard.get_store()
    store.save_report("incomplete-rem", "h", "u", "done", None, None, None, 1.0, 2.0)
    assert (
        asgi_client.post("/api/reports/incomplete-rem/remediations").status_code == 409
    )
    assert (
        asgi_client.post(
            "/api/remediations/missing/apply", json={"host_id": "h"}
        ).status_code
        == 404
    )
    dashboard._proposals["proposal-missing-host"] = {
        "script": [],
        "remediation_id": "r",
    }
    dashboard._proposals["proposal-no-password"] = {
        "script": [],
        "remediation_id": "r",
    }
    try:
        response = asgi_client.post(
            "/api/remediations/proposal-missing-host/apply",
            json={"host_id": "missing"},
        )
        assert response.status_code == 404
        host = _host(asgi_client, "apply")
        response = asgi_client.post(
            "/api/remediations/proposal-no-password/apply",
            json={"host_id": host["id"]},
        )
        assert response.status_code == 400
    finally:
        dashboard._proposals.pop("proposal-missing-host", None)
        dashboard._proposals.pop("proposal-no-password", None)


def test_apply_remediation_maps_ssh_failure(asgi_client, monkeypatch):
    class BrokenSession:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            raise RuntimeError("ssh unavailable")

        def __exit__(self, *_exc):
            return False

    host = _host(asgi_client, "applyfail")
    dashboard._proposals["proposal-ssh"] = {"script": [], "remediation_id": "r"}
    monkeypatch.setattr("auditless.ssh_client.SSHSession", BrokenSession)
    try:
        response = asgi_client.post(
            "/api/remediations/proposal-ssh/apply",
            json={"host_id": host["id"], "password": "pw"},
        )
    finally:
        dashboard._proposals.pop("proposal-ssh", None)
    assert response.status_code == 502


def test_range_scan_maps_start_scan_validation_error(asgi_client, monkeypatch):
    monkeypatch.setattr(dashboard, "parse_network", lambda *_args: ["10.0.0.1"])
    monkeypatch.setattr(
        dashboard, "probe_hosts", lambda *_args, **_kwargs: ["10.0.0.1"]
    )

    def reject(_params):
        raise ValueError("bad scan")

    monkeypatch.setattr(dashboard, "start_scan", reject)
    response = asgi_client.post(
        "/api/scans/range",
        json={"network": "10.0.0.0/24", "username": "u", "password": "pw"},
    )
    assert response.status_code == 400


def test_scan_host_now_returns_completed_report(asgi_client, monkeypatch):
    def fake_run_scan(params):
        params["password"] = None
        return _report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    monkeypatch.setattr(dashboard, "_save_report_copy", lambda *_args: None)
    host = _host(asgi_client, "now")
    job, report = dashboard.scan_host_now(host["id"], {"password": "pw"}, "tester")
    assert job.status == "done"
    assert report is not None
    assert report["summary"]["hardening_index"] == 50


def test_fleet_heatmap_skips_missing_and_non_dict_reports(asgi_client, monkeypatch):
    host = _host(asgi_client, "heatmap")
    store = dashboard.get_store()
    store.save_report("no-payload", "h", "u", "done", None, None, host["id"], 1.0, 2.0)
    response = asgi_client.get("/api/fleet/heatmap")
    assert response.status_code == 200
    monkeypatch.setattr(store, "get_report", lambda _rid: {"report_json": "[1, 2]"})
    response = asgi_client.get("/api/fleet/heatmap")
    assert response.status_code == 200


def test_token_and_rotate_error_paths(asgi_client):
    assert asgi_client.get("/api/tokens").status_code == 200
    assert asgi_client.post("/api/tokens", json={"name": "   "}).status_code == 400
    assert asgi_client.delete("/api/tokens/missing").status_code == 404
    rotate = asgi_client.post(
        "/api/maintenance/rotate-key",
        json={"current_key": "not-a-key", "new_key": "not-a-key"},
    )
    assert rotate.status_code == 400


def test_serve_forever_stops_cleanly_without_scheduler(monkeypatch):
    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("auditless.secrets.require_master_key", lambda: None)
    monkeypatch.setattr("uvicorn.run", interrupt)
    dashboard.serve_forever("127.0.0.1", 8080, scheduler=False)

"""Tests for the Auditless FastAPI dashboard + documented API.

The suite talks to the app through the first-party ApiClient (real HTTP
against uvicorn), so every assertion exercises the public API surface
exactly as users see it. Transport-sensitive path guards use an in-process
TestClient so an unread request body cannot reset a Windows socket.
"""

import asyncio
import json
import socket
import time
from pathlib import Path

import pytest

from auditless import dashboard
from auditless.client import ApiClient, ApiError
from auditless.dashboard import get_job, list_jobs

SENTINEL_PASSWORD = "s3cr3t-pw-SENTINEL-9z9z"


def canned_report():
    """Minimal report shaped like render_report_json output."""
    return {
        "scan_info": {"scanner": "test"},
        "system": {
            "hostname": "web-01",
            "os": "TestOS",
            "kernel": "1.0",
            "uptime": "1d",
        },
        "summary": {
            "total_checks": 2,
            "passed": 1,
            "warned": 0,
            "failed": 1,
            "hardening_index": 50,
            "hardening_level": "POOR",
        },
        "hardening_by_category": {
            "Network": {
                "index": 50,
                "level": "POOR",
                "passed": 1,
                "warned": 0,
                "failed": 1,
                "total": 2,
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
            },
            {
                "test_id": "STOR-6310",
                "category": "Storage",
                "item": "Disk",
                "status": "pass",
                "details": "fine",
                "recommendation": "none",
            },
        ],
        "ports": {"scanned": 1, "open": 1, "open_ports": [{"port": 22}]},
    }


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _raw_error(client, method: str, path: str, payload=None):
    import urllib.error
    import urllib.request

    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        client.base_url + path, data=data, headers=headers, method=method
    )
    try:
        urllib.request.urlopen(request, timeout=10)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode()
        finally:
            exc.close()
    raise AssertionError("expected HTTP error")


def test_healthz(client):
    from auditless import __version__

    health = client.health()
    assert health["status"] == "ok"
    assert health["version"] == __version__
    assert isinstance(health["uptime_seconds"], (int, float))
    assert health["uptime_seconds"] >= 0
    assert health["queue_depth"] == 0


def test_healthz_queue_depth_counts_queued_and_running(client):
    from auditless.dashboard import ScanJob, _jobs, _jobs_lock

    jobs = [
        ScanJob(id="health-q", hostname="a", username="u", status="queued"),
        ScanJob(id="health-r", hostname="b", username="u", status="running"),
        ScanJob(id="health-d", hostname="c", username="u", status="done"),
    ]
    with _jobs_lock:
        for job in jobs:
            _jobs[job.id] = job
            dashboard._jobs_order.append(job.id)
    try:
        assert client.health()["queue_depth"] == 2
    finally:
        with _jobs_lock:
            for job in jobs:
                _jobs.pop(job.id, None)
                dashboard._jobs_order.remove(job.id)


def test_metrics_exposes_aggregate_gauges(client):
    """Prometheus output covers reports, scores and durations without payloads."""
    store = dashboard.get_store()
    store.save_report(
        "m1",
        "sensitive-host",
        "root",
        "done",
        canned_report(),
        None,
        None,
        100.0,
        108.0,
    )
    store.save_report(
        "m2",
        "sensitive-host",
        "root",
        "error",
        None,
        "secret-error",
        None,
        200.0,
        204.0,
    )
    body = client.metrics()
    assert body.startswith("# HELP ")
    assert "# TYPE auditless_reports_total gauge" in body
    assert "auditless_reports_total 2\n" in body
    assert 'auditless_reports_by_status{status="done"} 1\n' in body
    assert 'auditless_reports_by_status{status="error"} 1\n' in body
    assert 'auditless_hardening_index{aggregation="average"} 50\n' in body
    assert 'auditless_hardening_index{aggregation="min"} 50\n' in body
    assert 'auditless_hardening_index{aggregation="max"} 50\n' in body
    assert 'auditless_scan_duration_seconds{aggregation="average"} 6\n' in body
    assert 'auditless_scan_duration_seconds{aggregation="max"} 8\n' in body
    assert 'auditless_scan_duration_seconds{aggregation="total"} 12\n' in body
    assert body.endswith("auditless_scan_queue_depth 0\n")
    assert "sensitive-host" not in body
    assert "secret-error" not in body


def test_metrics_empty_store_omits_aggregates_and_escapes_labels(client):
    """No scores or durations means no series; status labels are escaped."""
    body = client.metrics()
    assert "auditless_reports_total 0\n" in body
    assert "auditless_hardening_index{aggregation=" not in body
    assert "auditless_scan_duration_seconds{aggregation=" not in body

    status = 'quote"back\\slash\nline'
    dashboard.get_store().save_report(
        "m3", "h", "u", status, None, None, None, 1.0, 2.0
    )
    body = client.metrics()
    assert 'status="quote\\"back\\\\slash\\nline"} 1\n' in body


def test_metrics_respects_token_auth(client, monkeypatch):
    """The metrics route is guarded when an env token is configured."""
    monkeypatch.setenv("AUDITLESS_TOKEN", "metrics-token")
    with pytest.raises(ApiError) as exc:
        client.metrics()
    assert exc.value.status == 401
    authed = ApiClient(client.base_url, token="metrics-token")
    assert "auditless_reports_total 0\n" in authed.metrics()


def test_scheduler_status_endpoint(client):
    host = client.create_host("h", "h.example", "u")
    sched = client.create_schedule(host["id"], "nightly", "0 3 * * *")
    status = client.scheduler_status()
    assert status["enabled_schedules"] == 1
    assert [row["schedule_id"] for row in status["next_runs"]] == [sched["id"]]
    assert status["next_runs"][0]["next_run"] is not None
    assert status["lag_seconds"] == 0
    assert status["failures"] == 0
    assert status["active_runs"] == []
    assert status["worker_saturation"] == 0.0


def test_compliance_trend_endpoint_scores_history(client):
    """Host trend scores newest reports oldest-first and diffs sections."""
    from auditless import dashboard

    host = client.create_host("ctrend", "10.44.0.1", "u")

    def score_report(status: str) -> dict:
        return {"checks": [{"test_id": "BOOT-5122", "status": status}]}

    store = dashboard.get_store()
    store.save_report(
        "ct-old",
        "ctrend",
        "u",
        "done",
        score_report("fail"),
        None,
        host["id"],
        100.0,
        101.0,
    )
    store.save_report(
        "ct-new",
        "ctrend",
        "u",
        "done",
        score_report("pass"),
        None,
        host["id"],
        200.0,
        201.0,
    )
    trend = client.compliance_v1_host_trend(host["id"], framework="cis-ubuntu22")
    assert trend["api_version"] == "v1"
    assert trend["host_id"] == host["id"]
    assert [point["report_id"] for point in trend["points"]] == ["ct-old", "ct-new"]
    assert [point["overall_score"] for point in trend["points"]] == [0, 100]
    assert trend["delta"]["overall"] == 100
    assert trend["delta"]["sections"] == {"1": 100}
    assert trend["section_titles"]["1"] == "Initial Setup"
    limited = client.compliance_v1_host_trend(
        host["id"], framework="cis-ubuntu22", limit=1
    )
    assert [point["report_id"] for point in limited["points"]] == ["ct-new"]
    legacy = client.host_compliance_trend(host["id"], framework="cis-ubuntu22")
    assert legacy["points"] == trend["points"]
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_trend(host["id"], framework="not-a-framework")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_trend("missing")
    assert exc_info.value.status == 404
    empty_host = client.create_host("empty-trend", "10.44.0.2", "u")
    with pytest.raises(ApiError) as exc_info:
        client.compliance_v1_host_trend(empty_host["id"])
    assert exc_info.value.status == 409


def test_index_compliance_trend_card(client):
    """The dashboard renders a per-host score trend with section deltas."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in ("cthost", "ctfw", "ctsum", "ctdelta", "ctpoints"):
        assert f'id="{control}"' in html
    assert '"/trend?framework="' in html
    assert "loadComplianceTrend();" in html
    assert "loadTrendHosts();" in html


def test_index_serves_spa(client):
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert "Auditless" in html
    assert "/docs" in html


def test_index_empty_states_explain_next_action(client):
    """Every card with an empty collection tells the operator what to do."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    hints = (
        "type a hostname, test ID or CVE to search saved data",
        "start one with the New scan form above",
        "create one above for API or CI access",
        "scans, host changes and token actions will appear here",
        "add one under Saved hosts below or run a manual scan",
        "propose a fix from a saved report to start tracking MTTR and success rate",
        "add one under Saved hosts below to track compliance over time",
        "run a scan to start the trend",
        "add a saved host and scan it to populate the heatmap",
        "pick a saved host above and add a cron to run scans automatically",
        "run a scan to create two runs to compare",
        "run a scan or adjust the filters to find one",
        "add one above or import a CSV/JSON inventory",
        "try a hostname, test ID or CVE prefix",
    )
    missing = [hint for hint in hints if hint not in html]
    assert missing == []


def test_index_compare_reports_controls(client):
    """Any two stored reports are selectable and diffed through /api/diff."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in ("cmpHost", "cmpA", "cmpB", "cmpGo", "cmpout"):
        assert f'id="{control}"' in html
    assert 'api("/api/diff?from_id="' in html
    assert "esc(from.hostname" in html
    assert "esc(to.hostname" in html
    assert "esc(x.test_id" in html


def test_index_compliance_controls_link_to_propose_approve(client):
    """Failed control rows open the report's propose/approve fix flow."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert "showComp('${x.host_id}','${x.id}')" in html
    assert "x.remediations" in html
    assert "proposeFixes('${esc(rid)}','${esc(r.id)}')" in html
    assert "no matching fix in catalog" in html
    assert "<th>Fixes</th>" in html


def test_index_compliance_waivers_card(client):
    """The dashboard can list, create and revoke waiver records."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in (
        "wvhost",
        "wvfw",
        "wvcontrol",
        "wvapprover",
        "wvreason",
        "wvstatus",
        "wvexpires",
        "wvlist",
    ):
        assert f'id="{control}"' in html
    assert "/api/compliance/v1/hosts/" in html
    assert "/waivers" in html
    assert "createWaiver()" in html
    assert "revokeWaiver(" in html
    assert "loadWaiverHosts();" in html
    assert "x.waived" in html


def test_compliance_waiver_workflow(client):
    """Create, score-exclude, audit, list, revoke and restore a waiver."""
    from auditless import dashboard

    host = client.create_host("waiver-host", "10.5.6.1", "u")
    report = {
        "system": {"hostname": "waiver-host"},
        "checks": [
            {
                "test_id": "BOOT-5122",
                "item": "Bootloader password",
                "status": "pass",
                "details": "",
            },
            {
                "test_id": "SSH-7408",
                "item": "SSH password authentication",
                "status": "fail",
                "details": "password login enabled",
            },
        ],
    }
    dashboard.get_store().save_report(
        "waiver-report", "waiver-host", "u", "done", report, None, host["id"], 1.0, 2.0
    )
    baseline = client.compliance_v1_host(host["id"], framework="cis-ubuntu22")
    assert baseline["overall_score"] == 50

    expires = time.time() + 3600
    waiver = client.create_compliance_waiver(
        host["id"],
        "cis-ubuntu22@v2.0.0",
        "5.2",
        "Compensating control in place",
        "security-lead",
        expires,
    )
    assert waiver["framework"] == "cis-ubuntu22"
    assert waiver["control"] == "5.2"
    assert waiver["approver"] == "security-lead"
    assert waiver["created_by"] == "anonymous"
    assert waiver["expires_at"] == expires
    assert waiver["status"] == "active"
    assert waiver["revoked_at"] is None

    listed = client.list_compliance_waivers(host["id"], framework="cis-ubuntu22@v2.0.0")
    assert [row["id"] for row in listed] == [waiver["id"]]
    assert client.list_compliance_waivers(host["id"], framework="pci-dss4") == []
    active = client.list_compliance_waivers(host["id"], active_only=True)
    assert [row["id"] for row in active] == [waiver["id"]]

    comp = client.compliance_v1_host(host["id"], framework="cis-ubuntu22")
    assert comp["overall_score"] == 100
    by_control = {c["control"]: c for c in comp["controls"]}
    assert by_control["5.2"]["waived"] is True
    assert by_control["5.2"]["status"] == "fail"
    assert by_control["5.2"]["waiver"]["approver"] == "security-lead"
    assert comp["waivers_applied"][0]["control"] == "5.2"

    evidence = client.compliance_v1_host_evidence(host["id"], framework="cis-ubuntu22")
    assert evidence["overall_score"] == 100
    assert evidence["waivers_applied"][0]["id"] == waiver["id"]
    ev_control = {c["control"]: c for c in evidence["controls"]}
    assert ev_control["5.2"]["waived"] is True

    trend = client.compliance_v1_host_trend(host["id"], framework="cis-ubuntu22")
    assert trend["points"][0]["overall_score"] == 100

    audit = client.list_audit(limit=20)
    created_record = next(
        row for row in audit if row["action"] == "compliance.waiver.create"
    )
    assert created_record["actor"] == "anonymous"
    assert created_record["target_type"] == "host"
    assert created_record["target_id"] == host["id"]
    detail = json.loads(created_record["detail"])
    assert detail["waiver_id"] == waiver["id"]
    assert detail["approver"] == "security-lead"
    assert detail["expires_at"] == expires
    assert detail["control"] == "5.2"

    revoked = client.revoke_compliance_waiver(waiver["id"])
    assert revoked["status"] == "revoked"
    assert revoked["revoked_by"] == "anonymous"
    assert (
        client.compliance_v1_host(host["id"], framework="cis-ubuntu22")["overall_score"]
        == 50
    )
    assert client.list_compliance_waivers(host["id"], active_only=True) == []
    after = client.list_compliance_waivers(host["id"])
    assert after[0]["status"] == "revoked"
    revoke_record = next(
        row
        for row in client.list_audit(limit=20)
        if row["action"] == "compliance.waiver.revoke"
    )
    assert json.loads(revoke_record["detail"])["waiver_id"] == waiver["id"]
    assert client.verify_audit()["ok"] is True

    with pytest.raises(ApiError) as exc_info:
        client.revoke_compliance_waiver(waiver["id"])
    assert exc_info.value.status == 409


def test_compliance_waiver_validation_and_expiry(client):
    """Reject bad waivers, duplicate active controls and expired listings."""
    from auditless import dashboard

    future = time.time() + 3600
    with pytest.raises(ApiError) as exc_info:
        client.list_compliance_waivers("missing")
    assert exc_info.value.status == 404
    host = client.create_host("waiver-errors", "10.5.6.2", "u")
    for framework in ("auto", "bogus"):
        with pytest.raises(ApiError) as exc_info:
            client.create_compliance_waiver(
                host["id"], framework, "5.2", "reason", "approver", future
            )
        assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "9.9", "reason", "approver", future
        )
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "5.2", "   ", "approver", future
        )
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "5.2", "reason", "   ", future
        )
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "5.2", "reason", "approver", time.time() - 1
        )
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "5.2", "reason", "approver", float("inf")
        )
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.list_compliance_waivers(host["id"], framework="auto")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.list_compliance_waivers(host["id"], framework="bogus")
    assert exc_info.value.status == 400

    active = client.create_compliance_waiver(
        host["id"], "cis-ubuntu22", "5.2", "reason", "approver", future
    )
    with pytest.raises(ApiError) as exc_info:
        client.create_compliance_waiver(
            host["id"], "cis-ubuntu22", "5.2", "again", "approver", future
        )
    assert exc_info.value.status == 409
    store = dashboard.get_store()
    expired = store.create_compliance_waiver(
        host["id"],
        "pci-dss4",
        "2.2",
        "old acceptance",
        "ciso",
        time.time() - 10,
    )
    rows = {row["id"]: row for row in client.list_compliance_waivers(host["id"])}
    assert rows[expired["id"]]["status"] == "expired"
    assert rows[active["id"]]["status"] == "active"
    active_only = client.list_compliance_waivers(host["id"], active_only=True)
    assert [row["id"] for row in active_only] == [active["id"]]
    with pytest.raises(ApiError) as exc_info:
        client.revoke_compliance_waiver("missing")
    assert exc_info.value.status == 404


def test_index_remediation_history_card(client):
    """The dashboard shows per-host remediation outcomes with index deltas."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in ("rhhost", "remhist"):
        assert f'id="{control}"' in html
    assert "/remediation-history?limit=50" in html
    assert "loadRemediationHistoryHosts();" in html
    assert "x.before_index" in html and "x.after_index" in html
    assert "no remediation history for this host" in html


def test_index_compliance_coverage_surfaces_unmapped(client):
    """The UI lists mapped counts and every extended check per framework."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in ("covfw", "covsum", "covunmapped"):
        assert f'id="{control}"' in html
    assert 'api("/api/compliance/controls?framework="' in html
    assert "Object.entries(c.unmapped" in html
    assert "Why it is unmapped" in html
    assert "loadCoverage();" in html
    assert "c.coverage_statement" in html


def test_index_offers_debian13_compliance_framework(client):
    """All four compliance selectors expose the Debian 13 benchmark."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert html.count('<option value="cis-debian13">CIS Debian 13</option>') == 4


def test_index_offers_ubuntu24_compliance_framework(client):
    """All four compliance selectors expose the Ubuntu 24.04 benchmark."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert html.count('<option value="cis-ubuntu24">CIS Ubuntu 24.04</option>') == 4


def test_index_offers_rocky_and_alma_compliance_frameworks(client):
    """All four selectors expose the RHEL-family reuse benchmarks."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for option in (
        '<option value="cis-rocky9">CIS Rocky 9</option>',
        '<option value="cis-almalinux9">CIS AlmaLinux 9</option>',
    ):
        assert html.count(option) == 4


def test_index_offers_iso27001_compliance_framework(client):
    """Three selectors expose the ISO/IEC 27001:2022 Annex A overlay."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert html.count('<option value="iso27001">ISO/IEC 27001:2022</option>') == 3


def test_index_offers_hipaa_compliance_framework(client):
    """All four selectors expose the HIPAA technical-safeguards overlay."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    option = '<option value="hipaa">HIPAA Technical Safeguards</option>'
    assert html.count(option) == 4


def test_index_saved_report_views_are_shareable(client):
    """Saved-report filters sync to the URL so a view can be shared."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    for control in ("repq", "repstatus", "repsince", "repuntil"):
        assert f'id="{control}"' in html
    assert "reportFilterQuery()" in html
    assert "new URLSearchParams(location.search)" in html
    assert 'history.replaceState(null,"",location.pathname' in html
    assert 'api("/api/reports?limit=30"+(q?"&"+q:"")' in html
    assert "copyReportView()" in html
    assert "restoreReportFilters();" in html


def test_index_supports_light_dark_and_report_printing(client):
    """The UI offers a persisted theme toggle and a print-ready report."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert ':root[data-theme="light"]' in html
    assert 'id="themeBtn"' in html
    assert 'onclick="toggleTheme()"' in html
    assert "localStorage.getItem(THEME_KEY)" in html
    assert "localStorage.setItem(THEME_KEY,next)" in html
    assert 'window.matchMedia("(prefers-color-scheme: light)")' in html
    assert "initTheme();" in html
    assert "@media print" in html
    assert "body>.wrap>*:not(#result)" in html
    assert "#result button,#result .toolbar" in html
    assert 'onclick="printReport()"' in html
    assert "window.print()" in html


def test_index_streams_live_scan_progress(client):
    """The UI prefers EventSource for live progress and keeps poll fallback."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert 'new EventSource("/api/scans/"+cur+"/events"+q)' in html
    assert 'addEventListener("status"' in html
    assert 'addEventListener("done"' in html
    assert "encodeURIComponent(TOK)" in html
    assert "function pollFallback()" in html
    assert 'const j=await api("/api/scans/"+cur);' in html


def test_index_host_trend_points_open_reports(client):
    """Trend points and timeline rows drill down to the stored report."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert "Open report ${rid(i)} with index ${vals[i]}" in html
    assert "onkeydown=\"if(event.key==='Enter'||event.key===' ')" in html
    assert "t.slice().reverse().map(x=>" in html
    assert "viewReport('${esc(x.report_id||\"\")}');return false" in html
    assert 'index <b>${x.hardening_index??"&ndash;"}</b>' in html


def test_swagger_ui_available(client):
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/docs", timeout=10) as resp:
        assert "swagger" in resp.read().decode().lower()


def test_post_requires_credentials(client):
    with pytest.raises(ApiError) as exc_info:
        client._request("POST", "/api/scans", {"hostname": "h", "username": "u"})
    assert exc_info.value.status == 400  # no password and no saved key


def test_post_rejects_non_object(client):
    import urllib.request

    import urllib.error

    req = urllib.request.Request(
        client.base_url + "/api/scans",
        data=b"[1, 2]",
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as exc:
        assert exc.code == 422
        exc.close()
        return
    raise AssertionError("expected HTTP error")


def test_unknown_scan_id_404(client):
    with pytest.raises(ApiError) as exc_info:
        client.get_scan("nope123")
    assert exc_info.value.status == 404


def test_scan_events_stream_status_and_done(client):
    """The SSE endpoint streams sanitized status frames, never the report."""
    dashboard._register_job(
        dashboard.ScanJob(
            id="sse-done",
            hostname="web-01",
            username="root",
            status="done",
            progress="complete",
            log="scan complete\n",
        )
    )
    try:
        events = client.scan_events("sse-done")
    finally:
        dashboard.delete_job("sse-done")

    assert events.startswith("event: status\n")
    assert '"status":"done"' in events
    assert "event: done" in events
    assert '"report"' not in events
    assert events.count("data:") >= 2


def test_scan_events_unknown_id_404(client):
    with pytest.raises(ApiError) as exc_info:
        client.scan_events("missing-scan")
    assert exc_info.value.status == 404


def test_scan_event_stream_emits_progress_changes():
    """Status frames follow the live job until it reaches a terminal state."""
    dashboard._register_job(
        dashboard.ScanJob(
            id="sse-live",
            hostname="db-01",
            username="root",
            status="running",
            progress="connecting",
        )
    )
    try:
        stream = dashboard._scan_event_stream(
            "sse-live", poll_seconds=0.0, max_seconds=5.0
        )
        first = next(stream)
        assert '"status":"running"' in first
        assert '"progress":"connecting"' in first
        job = get_job("sse-live")
        assert job is not None
        job.status = "done"
        job.progress = "complete"
        job.report = canned_report()
        job.finished_at = time.time()
        rest = list(stream)
    finally:
        dashboard.delete_job("sse-live")

    assert any("event: status" in frame for frame in rest)
    assert any("event: done" in frame for frame in rest)
    assert any('"hardening_index":50' in frame for frame in rest)


def test_full_scan_flow_hides_password(client, monkeypatch):
    """Mocked run: report returned, sentinel password appears nowhere."""
    from auditless.dashboard import _run_job

    def fake_run_scan(params):
        params["password"] = None  # mirror run_scan scrubbing
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    monkeypatch.setattr(dashboard, "_run_job", _run_job)  # keep real runner
    job = client.start_scan(
        hostname="web-01", username="root", password=SENTINEL_PASSWORD
    )
    # Instant mocks may already be done; the wait below is authoritative.
    assert job["status"] in ("queued", "running", "done")
    assert SENTINEL_PASSWORD not in json.dumps(job)

    done = client.wait_for(job["id"])
    assert done["status"] == "done"
    assert done["report"]["summary"]["hardening_index"] == 50
    assert "connecting over SSH" in done.get("log", "")
    assert "scan complete" in done.get("log", "")

    listing = json.dumps(client.list_scans())
    detail = json.dumps(client.get_scan(job["id"]))
    assert SENTINEL_PASSWORD not in listing
    assert SENTINEL_PASSWORD not in detail

    stored = get_job(job["id"])
    assert stored is not None
    assert "password" not in stored.summary()
    assert any(j["id"] == job["id"] for j in list_jobs())


def test_scan_error_path(client, monkeypatch):
    """Failing run surfaces an error status without credentials."""

    def boom(params):
        params["password"] = None
        raise RuntimeError("ssh unreachable (test)")

    monkeypatch.setattr(dashboard, "run_scan", boom)
    job = client.start_scan(hostname="gone", username="u", password=SENTINEL_PASSWORD)
    done = client.wait_for(job["id"])
    assert done["status"] == "error"
    assert "unreachable" in (done["error"] or "")
    assert "scan failed" in done.get("log", "")
    assert SENTINEL_PASSWORD not in json.dumps(done)


def test_run_scan_builds_cli_argv(monkeypatch):
    """run_scan delegates to the shared CLI pipeline (no logic fork)."""
    seen = {}

    def fake_main(argv):
        seen["argv"] = argv
        out = argv[argv.index("--output") + 1]
        import pathlib

        pathlib.Path(out).write_text(json.dumps(canned_report()))
        return 0

    monkeypatch.setattr("auditless.cli.main", fake_main)
    report = dashboard.run_scan(
        {
            "hostname": "h",
            "username": "u",
            "password": "pw",
            "strict_host_key_checking": True,
            "enable_rootkit_scan": True,
        }
    )
    assert report["summary"]["hardening_index"] == 50
    assert "--strict-host-key-checking" in seen["argv"]
    assert "--enable-rootkit-scan" in seen["argv"]
    assert "--format" in seen["argv"] and "json" in seen["argv"]


def test_run_scan_preserves_custom_port(monkeypatch):
    """Regression: API port must reach the CLI (dropped once by refactor)."""
    seen = {}

    def fake_main(argv):
        seen["argv"] = argv
        out = argv[argv.index("--output") + 1]
        import pathlib

        pathlib.Path(out).write_text(json.dumps(canned_report()))
        return 0

    monkeypatch.setattr("auditless.cli.main", fake_main)
    dashboard.run_scan(
        {"hostname": "h", "username": "u", "password": "pw", "port": 2222}
    )
    assert seen["argv"][seen["argv"].index("--port") + 1] == "2222"


def test_run_scan_requires_password():
    with pytest.raises(RuntimeError, match="password is required"):
        dashboard.run_scan({"hostname": "h", "username": "u", "password": ""})


def test_version_endpoint(client):
    info = client.version()
    from auditless import __version__

    assert info["version"] == __version__
    assert info["scanner"] == "Auditless"
    assert info["api_version"] == "1.0"
    assert "ssh-scan" in info["features"]


def test_openapi_spec_is_complete(client):
    spec = client.openapi_spec()
    assert spec["openapi"].startswith("3.")
    for path in (
        "/healthz",
        "/api/version",
        "/api/scans",
        "/api/scans/range",
        "/api/scans/{job_id}",
        "/api/scans/{job_id}/report",
        "/api/scans/{job_id}/events",
        "/api/profiles",
        "/api/hosts",
        "/api/hosts/export",
        "/api/hosts/import",
        "/api/hosts/{host_id}",
        "/api/hosts/{host_id}/key",
        "/api/reports",
        "/api/reports/{report_id}",
        "/api/diff",
        "/api/schedules",
        "/api/schedules/{schedule_id}",
        "/api/schedules/{schedule_id}/run",
        "/api/hosts/{host_id}/trend",
        "/api/hosts/{host_id}/remediation-history",
        "/api/fleet",
        "/api/fleet/health",
        "/api/fleet/heatmap",
        "/api/compliance/controls",
        "/api/compliance/v1/frameworks",
        "/api/compliance/v1/controls",
        "/api/compliance/v1/hosts/{host_id}",
        "/api/compliance/v1/hosts/{host_id}/trend",
        "/api/compliance/v1/hosts/{host_id}/evidence",
        "/api/hosts/{host_id}/compliance",
        "/api/hosts/{host_id}/compliance/trend",
        "/api/remediations",
        "/api/remediation/metrics",
        "/api/reports/{report_id}/remediations",
        "/api/remediations/{proposal_id}/preview",
        "/api/remediations/{proposal_id}/apply",
        "/api/remediations/{proposal_id}/rollback",
        "/api/tokens",
        "/api/tokens/{token_id}",
        "/api/audit",
        "/api/audit/verify",
        "/api/scheduler/status",
        "/api/search",
        "/api/maintenance/backup",
        "/api/maintenance/migrate-secrets",
        "/api/maintenance/rotate-key",
    ):
        assert path in spec["paths"], path
    props = spec["components"]["schemas"]["ScanRequest"]["properties"]
    pw_schema = props["password"]
    branches = pw_schema.get("anyOf", [pw_schema])
    assert any(b.get("writeOnly") is True for b in branches)
    for field in (
        "hostname",
        "username",
        "password",
        "port",
        "profile",
        "strict_host_key_checking",
        "enable_rootkit_scan",
    ):
        assert field in props, field


def test_http_errors_use_problem_json(client):
    status, content_type, body = _raw_error(client, "GET", "/api/scans/nope")
    assert status == 404
    assert content_type == "application/problem+json"
    problem = json.loads(body)
    assert problem["type"] == "about:blank"
    assert problem["title"] == "Not Found"
    assert problem["status"] == 404
    assert problem["detail"] == "unknown scan id"
    assert problem["instance"] == "/api/scans/nope"


def test_other_http_errors_use_problem_json(client):
    status, content_type, body = _raw_error(
        client, "GET", "/api/reports?since=not-a-time"
    )
    assert status == 400
    assert content_type == "application/problem+json"
    problem = json.loads(body)
    assert problem["title"] == "Bad Request"
    assert problem["detail"] == "since must be epoch seconds or ISO-8601"
    assert problem["instance"] == "/api/reports"

    status, content_type, body = _raw_error(client, "DELETE", "/healthz")
    assert status == 405
    assert content_type == "application/problem+json"
    assert json.loads(body)["status"] == 405


def test_validation_errors_use_problem_json(client):
    status, content_type, body = _raw_error(client, "POST", "/api/scans", [1, 2])
    assert status == 422
    assert content_type == "application/problem+json"
    problem = json.loads(body)
    assert problem["title"].startswith("Unprocessable")
    assert problem["status"] == 422
    assert problem["detail"] == "Request validation failed"
    assert problem["errors"]


def test_unhandled_exception_uses_problem_json():
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/boom",
        "headers": [],
        "query_string": b"",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": ("testclient", 1),
        "root_path": "",
        "http_version": "1.1",
    }
    response = asyncio.run(
        dashboard._unhandled_exception_problem(Request(scope), RuntimeError("secret"))
    )
    assert response.status_code == 500
    assert response.media_type == "application/problem+json"
    body = json.loads(response.body)
    assert body["status"] == 500
    assert body["title"] == "Internal Server Error"
    assert "secret" not in response.body.decode()


def test_openapi_documents_problem_errors(client):
    spec = client.openapi_spec()
    problem = spec["components"]["schemas"]["Problem"]
    assert problem["required"] == ["type", "title", "status", "detail"]
    assert problem["example"]["status"] == 404
    methods = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    for path, path_item in spec["paths"].items():
        for method, operation in path_item.items():
            if method not in methods:
                continue
            responses = operation["responses"]
            assert "4XX" in responses, (method, path)
            assert "5XX" in responses, (method, path)
            client_example = responses["4XX"]["content"]["application/problem+json"]
            server_example = responses["5XX"]["content"]["application/problem+json"]
            assert client_example["example"]["status"] == 404
            assert server_example["example"]["status"] == 500
            for code, response in responses.items():
                if code[:1] not in {"4", "5"}:
                    continue
                media = response.get("content", {}).get("application/problem+json")
                assert media is not None, (method, path, code)
                assert media["schema"] == {"$ref": "#/components/schemas/Problem"}


def test_profiles_endpoint_returns_list(client):
    assert isinstance(client.list_profiles(), list)


def _done_job_id(client, monkeypatch):
    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    job = client.start_scan(
        hostname="web-01", username="root", password=SENTINEL_PASSWORD
    )
    done = client.wait_for(job["id"])
    assert done["status"] == "done"
    return job["id"]


def test_report_formats(client, monkeypatch):
    job_id = _done_job_id(client, monkeypatch)
    md = client.get_report(job_id, format="md")
    assert isinstance(md, str) and "Firewall" in md
    text = client.get_report(job_id, format="text")
    assert isinstance(text, str) and "Firewall" in text
    with pytest.raises(ApiError) as exc_info:
        client.get_report(job_id, format="xml")
    assert exc_info.value.status == 400


def test_report_pending_returns_409(client, monkeypatch):
    import threading as _threading

    release = _threading.Event()

    def slow(params):
        params["password"] = None
        release.wait(15)
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", slow)
    job = client.start_scan(hostname="h", username="u", password=SENTINEL_PASSWORD)
    try:
        with pytest.raises(ApiError) as exc_info:
            client.get_report(job["id"])
        assert exc_info.value.status == 409
    finally:
        release.set()
    assert client.wait_for(job["id"])["status"] == "done"


def test_delete_job(client, monkeypatch):
    job_id = _done_job_id(client, monkeypatch)
    assert client.delete_scan(job_id) == {"deleted": job_id}
    with pytest.raises(ApiError) as exc_info:
        client.get_scan(job_id)
    assert exc_info.value.status == 404
    assert job_id not in json.dumps(client.list_scans())
    with pytest.raises(ApiError) as exc_info:
        client.delete_scan("nope")
    assert exc_info.value.status == 404


def test_backup_endpoint(client):
    result = client.backup()
    assert result["path"].endswith(".db")
    assert result["bytes"] > 0


def test_wait_for_times_out(client, monkeypatch):
    import threading as _threading

    release = _threading.Event()

    def slow(params):
        params["password"] = None
        release.wait(15)
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", slow)
    job = client.start_scan(hostname="h", username="u", password=SENTINEL_PASSWORD)
    try:
        with pytest.raises(TimeoutError):
            client.wait_for(job["id"], deadline=0.3, interval=0.05)
    finally:
        release.set()
    # Drain the worker before the fixture resets the store. After release the
    # scan persists its report and audit row; letting that finish here stops a
    # slow Windows thread from writing into the next test's data directory.
    deadline = time.time() + 15
    while time.time() < deadline:
        if any(
            row.get("action") == "scan.completed" and row.get("target_id") == job["id"]
            for row in client.list_audit(limit=100)
        ):
            break
        time.sleep(0.05)
    else:
        raise AssertionError("scan worker did not persist its audit row")


def test_client_refuses_non_http_scheme():
    from auditless.client import ApiClient, ApiError

    with pytest.raises(ApiError, match="non-HTTP"):
        ApiClient("ftp://example.com").health()


def test_hostile_ids_never_touch_disk(asgi_client, tmp_path):
    """Traversal ids 404 without creating files (path-injection guard)."""
    data_dir = tmp_path / "data"
    dashboard.get_store()  # create the database + keys dir up front
    before = {path for path in data_dir.rglob("*")}
    for hostile in ("..%2Fescape", "..", "%2E%2E", "a/b"):
        put = asgi_client.put(f"/api/hosts/{hostile}/key", json={"key": "x"})
        assert put.status_code == 404
        get = asgi_client.get(f"/api/hosts/{hostile}/key")
        assert get.status_code == 404
    assert {path for path in data_dir.rglob("*")} == before
    assert not (tmp_path / "escape").exists()


def test_jump_key_lifecycle(client):
    """Jump keys store apart, never readable, delete cleanly."""
    host = client.create_host(
        "via",
        "inner",
        "u",
        jump_hostname="bastion",
        jump_username="b",
        jump_auth="key",
    )
    assert host["has_jump_key"] == 0
    assert client.put_host_key(host["id"], "JUMP-PEM", kind="jump")["has_key"] is True
    assert client.get_host_key(host["id"], kind="jump")["has_key"] is True
    assert "JUMP-PEM" not in json.dumps(client.get_host(host["id"]))
    assert client.delete_host_key(host["id"], kind="jump")["has_key"] is False
    # Host key surface untouched by jump operations.
    assert client.get_host_key(host["id"])["has_key"] is False


def test_resolve_assembles_gateway(client):
    """Saved jump config becomes session gateway params with temp keys."""
    from auditless import dashboard

    host = client.create_host(
        "via2",
        "inner",
        "u",
        auth="password",
        jump_hostname="bastion",
        jump_port=2222,
        jump_username="b",
        jump_auth="key",
    )
    client.put_host_key(host["id"], "JUMP-PEM-2", kind="jump")
    base, run_params = dashboard.resolve_host_scan(host["id"], {"password": "pw"})
    gw = base["gateway"]
    assert gw["hostname"] == "bastion"
    assert gw["port"] == 2222
    assert gw["username"] == "b"
    assert gw["key_path"].endswith(".jump") or "auditless-key-" in gw["key_path"]
    assert Path(gw["key_path"]).exists()
    dashboard._scrub_temp_key(run_params)
    assert not Path(gw["key_path"]).exists()


def test_resolve_jump_password_required(client):
    """Password jump hosts demand a jump password per scan."""
    from auditless import dashboard

    host = client.create_host(
        "via3",
        "inner",
        "u",
        auth="password",
        jump_hostname="bastion",
        jump_username="b",
        jump_auth="password",
    )
    with pytest.raises(ValueError, match="jump password"):
        dashboard.resolve_host_scan(host["id"], {"password": "pw"})
    base, _ = dashboard.resolve_host_scan(
        host["id"], {"password": "pw", "jump_password": "jp"}
    )
    assert base["gateway"]["password"] == "jp"


def test_fleet_scan_runs_bounded_and_parallel(client, monkeypatch):
    """Fleet endpoint launches per-host scans with capped concurrency."""
    import threading as _threading

    from auditless import dashboard

    hosts = [
        client.create_host(f"f{i}", f"10.9.9.{i}", "u", auth="password")
        for i in range(3)
    ]
    gate = _threading.Barrier(3, timeout=15)
    peak, lock, current = [0], _threading.Lock(), [0]

    def fake_run_job(job, params, host_id=None, actor="unknown"):
        with lock:
            current[0] += 1
            peak[0] = max(peak[0], current[0])
        try:
            gate.wait(timeout=15)  # all three must overlap to proceed
        finally:
            with lock:
                current[0] -= 1
        job.status = "done"

    monkeypatch.setattr(dashboard, "_run_job", fake_run_job)
    result = client.fleet_scan(
        host_ids=[h["id"] for h in hosts], password="pw", max_concurrent=3
    )
    assert sorted(j["host_id"] for j in result["jobs"]) == sorted(
        h["id"] for h in hosts
    )
    assert peak[0] == 3  # genuinely parallel, not sequential

    with pytest.raises(ApiError) as exc_info:
        client.fleet_scan(host_ids=["missing"], password="pw")
    assert exc_info.value.status == 404
    with pytest.raises(ApiError) as exc_info:
        client.fleet_scan(host_ids=[hosts[0]["id"]])
    assert exc_info.value.status == 400


def test_cli_jump_flags():
    from auditless.cli import build_parser

    args = build_parser().parse_args(
        [
            "h",
            "u",
            "pw",
            "--jump-host",
            "b",
            "--jump-user",
            "bu",
            "--jump-port",
            "2222",
            "--jump-key-file",
            "/k",
        ]
    )
    assert args.jump_host == "b"
    assert args.jump_port == 2222
    assert args.jump_key_file == "/k"


def test_schedules_crud_and_validation(client):
    host = client.create_host("sched", "10.9.9.9", "u")
    with pytest.raises(ApiError) as exc_info:
        client.create_schedule(host["id"], "bad", "not a cron")
    assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.create_schedule("missing", "x", "* * * * *")
    assert exc_info.value.status == 404
    with pytest.raises(ApiError) as exc_info:
        client.create_schedule(
            host["id"], "bad-tz", "* * * * *", timezone="Mars/Olympus"
        )
    assert exc_info.value.status == 400
    sched = client.create_schedule(
        host["id"],
        "nightly",
        "0 3 * * *",
        timezone="America/New_York",
        webhook_url="https://hooks/x/SECRET",
        notify_on="always",
    )
    assert sched["next_run"] is not None
    assert sched["timezone"] == "America/New_York"
    # Webhook URL stored server-side, never listed.
    assert "SECRET" not in json.dumps(client.list_schedules())
    assert "SECRET" not in json.dumps(client.get_schedule(sched["id"]))
    updated = client.update_schedule(sched["id"], cron="0 4 * * *")
    assert updated["cron"] == "0 4 * * *"
    retimed = client.update_schedule(sched["id"], timezone="Europe/Berlin")
    assert retimed["timezone"] == "Europe/Berlin"
    assert client.delete_schedule(sched["id"])["deleted"] == sched["id"]
    with pytest.raises(ApiError) as exc_info:
        client.get_schedule(sched["id"])
    assert exc_info.value.status == 404


def test_run_schedule_now_triggers_scan(client, monkeypatch):
    from auditless import dashboard

    seen = {}

    def fake_scan_host(host_id, overrides, actor="scheduler"):
        seen.update(host_id=host_id, overrides=overrides)
        job = dashboard.ScanJob(id="manual1", hostname="h", username="u", status="done")
        job.report = canned_report()
        return job, job.report

    monkeypatch.setattr(dashboard, "scan_host_now", fake_scan_host)
    host = client.create_host("trig", "10.8.8.8", "u", auth="password")
    sched = client.create_schedule(host["id"], "n", "0 3 * * *")
    job = client.run_schedule_now(sched["id"])
    assert seen["host_id"] == host["id"]
    assert job["report"]["summary"]["hardening_index"] == 50
    with pytest.raises(ApiError) as exc_info:
        client.run_schedule_now("missing")
    assert exc_info.value.status == 404


def test_trend_and_fleet(client, monkeypatch):
    from auditless import dashboard

    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("trend", "10.7.7.7", "u", auth="password")
    assert client.host_trend(host["id"]) == []
    for _ in range(2):
        done = client.wait_for(
            client.start_scan(host_id=host["id"], password="x")["id"]
        )
        assert done["status"] == "done"
    trend = client.host_trend(host["id"])
    assert len(trend) == 2
    assert [t["hardening_index"] for t in trend] == [50, 50]
    assert trend[0]["created_at"] <= trend[1]["created_at"]
    for point in trend:
        stored = client.get_stored_report(point["report_id"])
        assert stored["report"]["summary"]["hardening_index"] == 50
    fleet = client.fleet()
    entry = next(f for f in fleet if f["host_id"] == host["id"])
    assert entry["latest_index"] == 50
    assert entry["total_reports"] == 2
    assert entry["latest_report_id"] == trend[1]["report_id"]
    with pytest.raises(ApiError) as exc_info:
        client.host_trend("missing")
    assert exc_info.value.status == 404


def test_global_search_finds_hosts_reports_cves_and_checks(client):
    """Search returns safe metadata only, never raw report evidence."""
    from auditless import dashboard

    host = client.create_host("web-prod", "10.9.9.9", "deploy")
    report = canned_report()
    report["checks"][0]["details"] = "OpenSSL advisory CVE-2024-1234"
    dashboard.get_store().save_report(
        "search-report",
        "web-prod",
        "deploy",
        "done",
        report,
        None,
        host["id"],
        100.0,
        101.0,
    )

    by_host = client.search("10.9.9.9")
    assert any(item["id"] == host["id"] for item in by_host["hosts"])

    by_cve = client.search("CVE-2024-1234")
    hit = next(item for item in by_cve["reports"] if item["id"] == "search-report")
    assert hit["checks"] == [
        {"test_id": "FIRE-4512", "item": "Firewall", "status": "fail"}
    ]
    assert "OpenSSL advisory" not in json.dumps(by_cve)

    by_test_id = client.search("fire-4512")
    assert any(item["test_id"] == "FIRE-4512" for item in by_test_id["checks"])

    by_name = client.search("check_firewall")
    assert by_name["checks"] == [{"test_id": "FIRE-4512", "name": "check_firewall"}]

    with pytest.raises(ApiError) as exc_info:
        client.search(" ")
    assert exc_info.value.status == 400


def test_index_has_global_search_and_keyboard_shortcut(client):
    """The UI exposes global search and focuses it with Ctrl/Cmd+K."""
    import urllib.request

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert 'id="searchq"' in html
    assert 'oninput="runSearch()"' in html
    assert "async function doSearch()" in html
    assert '"/api/search?q="' in html
    assert 'e.key.toLowerCase()==="k"' in html


def test_fleet_health_probes_and_caches(client, monkeypatch):
    """Health probes stay bounded per port and reuse fresh cached results."""
    from auditless import dashboard

    calls: list[dict] = []

    def fake_probe(hosts, port=22, timeout=1.0, max_concurrent=32):
        calls.append(
            {
                "hosts": list(hosts),
                "port": port,
                "timeout": timeout,
                "max_concurrent": max_concurrent,
            }
        )
        return [host for host in hosts if host == "10.7.7.7"]

    monkeypatch.setattr(dashboard, "probe_hosts", fake_probe)
    online = client.create_host("health-on", "10.7.7.7", "u", auth="password")
    offline = client.create_host("health-off", "10.7.7.8", "u", auth="password")

    first = {row["host_id"]: row for row in client.fleet_health()}
    assert first[online["id"]]["status"] == "online"
    assert first[offline["id"]]["status"] == "offline"
    assert first[online["id"]]["cached"] is False
    assert first[online["id"]]["last_seen"] is None
    assert len(calls) == 1
    assert calls[0]["port"] == 22
    assert calls[0]["hosts"] == ["10.7.7.7", "10.7.7.8"]
    assert calls[0]["timeout"] == dashboard.HEALTH_PROBE_TIMEOUT
    assert calls[0]["max_concurrent"] == dashboard.HEALTH_PROBE_CONCURRENCY

    cached = {row["host_id"]: row for row in client.fleet_health()}
    assert cached[online["id"]]["status"] == "online"
    assert cached[online["id"]]["cached"] is True
    assert len(calls) == 1

    refreshed = {row["host_id"]: row for row in client.fleet_health(refresh=True)}
    assert refreshed[online["id"]]["cached"] is False
    assert len(calls) == 2


def test_fleet_health_reports_last_seen(client, monkeypatch):
    """The newest stored report supplies last-seen and its report id."""
    from auditless import dashboard

    def fake_probe(hosts, **_kwargs):
        return hosts

    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "probe_hosts", fake_probe)
    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("health-seen", "10.9.9.9", "u", auth="password")
    assert client.fleet_health()[0]["last_seen"] is None
    done = client.wait_for(client.start_scan(host_id=host["id"], password="x")["id"])
    assert done["status"] == "done"
    trend = client.host_trend(host["id"])
    entry = client.fleet_health()[0]
    assert entry["last_seen"] == trend[-1]["created_at"]
    assert entry["latest_report_id"] == trend[-1]["report_id"]


def test_range_scan_discovers_and_launches(client, monkeypatch):
    from auditless import dashboard

    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    seen: dict = {}

    def fake_probe(hosts, **kwargs):
        seen["hosts"] = hosts
        seen["kwargs"] = kwargs
        return hosts[:2]

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    monkeypatch.setattr(dashboard, "probe_hosts", fake_probe)

    result = client.range_scan(
        "192.168.1.0/29", "admin", "PW-SENTINEL-9z9z", port=2222, probe_timeout=0.5
    )
    assert result["network"] == "192.168.1.0/29"
    assert result["candidates"] == 6
    assert result["discovered"] == 2
    assert [job["host"] for job in result["jobs"]] == [
        "192.168.1.1",
        "192.168.1.2",
    ]
    assert seen["hosts"][0] == "192.168.1.1"
    assert seen["kwargs"]["port"] == 2222
    assert seen["kwargs"]["timeout"] == 0.5

    done = client.wait_for(result["jobs"][0]["job_id"])
    assert done["status"] == "done"
    assert done["report"]["summary"]["hardening_index"] == 50
    assert "PW-SENTINEL-9z9z" not in str(result)
    assert "PW-SENTINEL-9z9z" not in str(done)


def test_range_scan_rejects_invalid_input(client, monkeypatch):
    from auditless import dashboard

    monkeypatch.setattr(dashboard, "probe_hosts", lambda hosts, **kw: hosts)
    cases = [
        ("not-a-range", "u", "p"),
        ("10.0.0.0/8", "u", "p"),
        ("192.168.1.0/30", "", "p"),
        ("192.168.1.0/30", "u", ""),
    ]
    for network, username, password in cases:
        with pytest.raises(ApiError) as exc_info:
            client.range_scan(network, username, password)
        assert exc_info.value.status == 400


def test_range_scan_with_no_reachable_hosts(client, monkeypatch):
    from auditless import dashboard

    monkeypatch.setattr(dashboard, "probe_hosts", lambda hosts, **kw: [])
    result = client.range_scan("192.168.1.0/30", "u", "p")
    assert result["candidates"] == 2
    assert result["discovered"] == 0
    assert result["jobs"] == []


def test_fleet_heatmap_host_and_issue_modes(client, monkeypatch):
    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("hm", "192.168.5.9", "u", auth="password")
    empty = client.heatmap("host")
    assert empty["total_hosts"] == 1
    assert empty["groups"][0]["tiles"][0]["sublabel"] == "not scanned"

    done = client.wait_for(client.start_scan(host_id=host["id"], password="x")["id"])
    assert done["status"] == "done"

    host_map = client.heatmap("host")
    assert host_map["mode"] == "host"
    assert host_map["total_hosts"] == 1
    group = host_map["groups"][0]
    assert group["name"] == "192.168.5.0/24"
    tile = group["tiles"][0]
    assert tile["label"] == "hm"
    assert tile["sublabel"] == "50/100"
    assert tile["meta"]["host_id"] == host["id"]

    issue_map = client.heatmap("issue")
    assert issue_map["mode"] == "issue"
    assert issue_map["total_tiles"] == 1
    issue = issue_map["groups"][0]["tiles"][0]
    assert issue["id"] == "FIRE-4512"
    assert issue["meta"]["worst"] == "fail"
    assert "off" not in str(issue)  # raw check details never leave the endpoint


def test_fleet_heatmap_rejects_unknown_mode(client):
    with pytest.raises(ApiError) as exc_info:
        client.heatmap("bogus")
    assert exc_info.value.status == 400


def test_json_report_carries_package_version():
    from auditless import __version__
    from auditless.checks import SystemInfo
    from auditless.report import render_report_json

    payload = json.loads(
        render_report_json(SystemInfo("h", "os", "k", "u", "u"), [], [])
    )
    assert payload["scan_info"]["version"] == __version__


def test_token_auth_flow(client, monkeypatch):
    """With AUDITLESS_TOKEN set: 401s, header/query acceptance, open pages."""
    import urllib.request

    from auditless.client import ApiClient, ApiError

    monkeypatch.setenv("AUDITLESS_TOKEN", "TEST-TOKEN-9z9z")
    base = client.base_url

    with pytest.raises(ApiError) as exc_info:
        client.list_scans()
    assert exc_info.value.status == 401

    authed = ApiClient(base, token="TEST-TOKEN-9z9z")
    assert authed.list_scans() == []
    host = authed.create_host("tok", "h", "u")
    assert host["name"] == "tok"

    with pytest.raises(ApiError) as exc_info:
        ApiClient(base, token="wrong").list_scans()
    assert exc_info.value.status == 401

    with urllib.request.urlopen(
        base + "/api/scans?token=TEST-TOKEN-9z9z", timeout=10
    ) as resp:
        assert resp.status == 200

    # Liveness, UI shell, and docs stay public.
    assert client.health()["status"] == "ok"
    with urllib.request.urlopen(base + "/", timeout=10) as resp:
        html = resp.read().decode()
        assert "tokbar" in html and "sessionStorage" in html
    with urllib.request.urlopen(base + "/docs", timeout=10) as resp:
        assert resp.status == 200


def test_cli_serve_flags():
    from auditless.cli import build_parser

    args = build_parser().parse_args(["--serve"])
    assert args.serve is True
    assert args.serve_host == "127.0.0.1"
    assert args.serve_port == 8080


def test_cli_serve_bind_env_config(monkeypatch):
    """Bind address/port come from env, CLI flags win."""
    from auditless.cli import build_parser

    monkeypatch.setenv("AUDITLESS_HOST", "0.0.0.0")
    monkeypatch.setenv("AUDITLESS_PORT", "9000")
    args = build_parser().parse_args(["--serve"])
    assert args.serve_host == "0.0.0.0"
    assert args.serve_port == 9000
    args = build_parser().parse_args(
        ["--serve", "--serve-host", "127.0.0.1", "--serve-port", "9001"]
    )
    assert (args.serve_host, args.serve_port) == ("127.0.0.1", 9001)


def test_serve_warns_on_non_loopback(monkeypatch, capsys):
    """Binding off loopback prints a loud warning (then serves)."""
    from auditless import dashboard

    monkeypatch.setattr("uvicorn.run", lambda *a, **k: None)
    dashboard.serve_forever("0.0.0.0", 8080)
    assert "exposes the unauthenticated dashboard" in capsys.readouterr().err
    dashboard.serve_forever("127.0.0.1", 8080)
    assert "exposes" not in capsys.readouterr().err


def test_cli_serve_dispatch(monkeypatch):
    from auditless import cli

    called = {}
    monkeypatch.setattr(
        "auditless.dashboard.serve_forever",
        lambda host, port, scheduler=True: called.update(
            host=host, port=port, scheduler=scheduler
        ),
    )
    assert cli.main(["--serve", "--serve-port", "9001"]) == 0
    assert called == {"host": "127.0.0.1", "port": 9001, "scheduler": True}
    assert cli.main(["--serve", "--no-scheduler"]) == 0
    assert called["scheduler"] is False


def test_cli_missing_positionals_errors(capsys):
    from auditless.cli import main

    with pytest.raises(SystemExit):
        main([])
    assert "hostname" in capsys.readouterr().err


def test_hosts_crud(client):
    with pytest.raises(ApiError) as exc_info:
        client.get_host("missing")
    assert exc_info.value.status == 404
    host = client.create_host("web", "10.0.0.9", "admin", port=2222, auth="key")
    assert host["has_key"] == 0
    assert "BEGIN" not in json.dumps(host)
    assert client.get_host(host["id"])["hostname"] == "10.0.0.9"
    assert any(h["id"] == host["id"] for h in client.list_hosts())
    updated = client.update_host(host["id"], port=22)
    assert updated["port"] == 22
    assert client.delete_host(host["id"])["deleted"] == host["id"]
    assert client.list_hosts() == []


def test_host_key_lifecycle_never_readable(client, tmp_path):
    host = client.create_host("k", "h", "u", auth="key")
    assert client.get_host_key(host["id"]) == {"host_id": host["id"], "has_key": False}
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nSENTINEL-KEY-9z9z\n"
    assert client.put_host_key(host["id"], secret)["has_key"] is True
    assert client.get_host_key(host["id"])["has_key"] is True
    # Key bytes must not surface anywhere in the API.
    dump = json.dumps(client.get_host(host["id"])) + json.dumps(client.list_hosts())
    assert "SENTINEL-KEY-9z9z" not in dump
    assert client.delete_host_key(host["id"])["has_key"] is False
    assert client.get_host_key(host["id"])["has_key"] is False
    with pytest.raises(ApiError) as exc_info:
        client.put_host_key(host["id"], "   ")
    assert exc_info.value.status == 400


def test_key_file_permissions(client):
    import os
    import stat

    from auditless.dashboard import get_store

    host = client.create_host("k", "h", "u", auth="key")
    client.put_host_key(host["id"], "SENTINEL-PERM-KEY")
    if os.name != "nt":  # Windows has no POSIX permission bits
        mode = stat.S_IMODE(os.stat(get_store().key_path(host["id"])).st_mode)
        assert mode == 0o600, oct(mode)
    else:
        assert get_store().has_host_key(host["id"]) is True


def test_scan_saved_password_host(client, monkeypatch):
    seen = {}

    def fake_run_scan(params):
        seen.update(params)
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("pw", "10.1.1.1", "root", auth="password")
    job = client.start_scan(host_id=host["id"], password=SENTINEL_PASSWORD)
    done = client.wait_for(job["id"])
    assert done["status"] == "done"
    assert seen["hostname"] == "10.1.1.1"
    assert "key_path" not in seen or not seen["key_path"]
    assert SENTINEL_PASSWORD not in json.dumps(done)


def test_scan_saved_key_host_uses_stored_key(client, monkeypatch):
    seen = {}

    def fake_run_scan(params):
        seen.update(params)
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("kk", "10.2.2.2", "root", auth="key")
    client.put_host_key(host["id"], "SENTINEL-STORED-KEY")
    job = client.start_scan(host_id=host["id"])  # no password needed
    done = client.wait_for(job["id"])
    assert done["status"] == "done"
    # Key materializes to a 0600 temp file for the run, then is unlinked.
    assert "auditless-key-" in seen["key_path"]
    assert not Path(seen["key_path"]).exists()
    assert SENTINEL_PASSWORD not in json.dumps(done)


def test_scan_host_errors(client):
    with pytest.raises(ApiError) as exc_info:
        client.start_scan(host_id="missing", password="x")
    assert exc_info.value.status == 404
    host = client.create_host("nokey", "h", "u", auth="key")
    with pytest.raises(ApiError) as exc_info:
        client.start_scan(host_id=host["id"])
    assert exc_info.value.status == 400
    pw = client.create_host("nopw", "h", "u", auth="password")
    with pytest.raises(ApiError) as exc_info:
        client.start_scan(host_id=pw["id"])
    assert exc_info.value.status == 400


def test_reports_persisted_and_diffed(client, monkeypatch):
    def fake_run_scan(params):
        params["password"] = None
        return canned_report()

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan)
    host = client.create_host("hist", "10.3.3.3", "u", auth="password")
    first = client.wait_for(client.start_scan(host_id=host["id"], password="x")["id"])
    assert first["status"] == "done"
    stored = client.list_reports(host_id=host["id"])
    assert len(stored) == 1 and stored[0]["hardening_index"] == 50
    full = client.get_stored_report(stored[0]["id"])
    assert full["report"]["summary"]["hardening_index"] == 50

    # Second report with one fix and one regression.
    improved = canned_report()
    improved["checks"][0]["status"] = "pass"  # Firewall fixed
    improved["checks"][1]["status"] = "fail"  # Disk regressed
    improved["summary"]["hardening_index"] = 55

    def fake_run_scan2(params):
        params["password"] = None
        return improved

    monkeypatch.setattr(dashboard, "run_scan", fake_run_scan2)
    second = client.wait_for(client.start_scan(host_id=host["id"], password="x")["id"])
    assert second["status"] == "done"
    ids = [r["id"] for r in client.list_reports(host_id=host["id"])]
    assert len(ids) == 2
    diff = client.diff_reports(ids[1], ids[0])
    assert diff["hardening_delta"] == 5
    assert [f["test_id"] for f in diff["fixed"]] == ["FIRE-4512"]
    assert [r["test_id"] for r in diff["regressed"]] == ["STOR-6310"]
    assert client.delete_stored_report(ids[0])["deleted"] == ids[0]
    with pytest.raises(ApiError) as exc_info:
        client.diff_reports(ids[1], ids[0])
    assert exc_info.value.status == 404


def test_list_reports_filters_and_pagination(client):
    """Reports support status/host/time filters and bounded paging."""
    store = dashboard.get_store()
    store.save_report("r1", "alpha", "u", "done", None, None, "h1", 100.0, 101.0)
    store.save_report("r2", "beta", "u", "error", None, "boom", "h2", 200.0, 201.0)
    store.save_report("r3", "alpha", "u", "done", None, None, "h1", 300.0, 301.0)

    assert [r["id"] for r in client.list_reports()] == ["r3", "r2", "r1"]
    assert [r["id"] for r in client.list_reports(limit=2)] == ["r3", "r2"]
    assert [r["id"] for r in client.list_reports(limit=1, offset=1)] == ["r2"]
    assert [r["id"] for r in client.list_reports(status="error")] == ["r2"]
    assert [r["id"] for r in client.list_reports(host_id="h1")] == ["r3", "r1"]
    assert [r["id"] for r in client.list_reports(host="alpha")] == ["r3", "r1"]
    assert [r["id"] for r in client.list_reports(since=150, until=250)] == ["r2"]
    assert [
        r["id"]
        for r in client.list_reports(
            since="1970-01-01T00:02:30Z", until="1970-01-01T00:04:10Z"
        )
    ] == ["r2"]

    for bad in (
        {"status": "bogus"},
        {"since": "not-a-date"},
        {"until": "not-a-date"},
        {"since": 300, "until": 100},
    ):
        with pytest.raises(ApiError) as exc_info:
            client.list_reports(**bad)
        assert exc_info.value.status == 400
    for bad in ({"limit": 0}, {"limit": 9999}, {"offset": -1}):
        with pytest.raises(ApiError) as exc_info:
            client.list_reports(**bad)
        assert exc_info.value.status == 422


def test_list_hosts_filters_and_pagination(client):
    """Hosts keep the all-hosts default while offering filters and paging."""
    first = client.create_host("web-a", "10.0.0.1", "u")
    second = client.create_host("db-b", "10.0.0.2", "u")

    all_hosts = client.list_hosts()
    assert {h["id"] for h in all_hosts} == {first["id"], second["id"]}
    assert [h["id"] for h in client.list_hosts(limit=1)] == [all_hosts[0]["id"]]
    assert [h["id"] for h in client.list_hosts(limit=1, offset=1)] == [
        all_hosts[1]["id"]
    ]
    assert [h["id"] for h in client.list_hosts(host="web")] == [first["id"]]
    assert [h["id"] for h in client.list_hosts(host="10.0.0.2")] == [second["id"]]
    now = time.time()
    assert {h["id"] for h in client.list_hosts(since=now - 60, until=now + 60)} == {
        first["id"],
        second["id"],
    }
    assert client.list_hosts(since=now + 60) == []

    for bad in ({"since": "not-a-date"}, {"until": "not-a-date"}):
        with pytest.raises(ApiError) as exc_info:
            client.list_hosts(**bad)
        assert exc_info.value.status == 400
    with pytest.raises(ApiError) as exc_info:
        client.list_hosts(since=now, until=now - 60)
    assert exc_info.value.status == 400
    for bad in ({"limit": 0}, {"limit": 9999}, {"offset": -1}):
        with pytest.raises(ApiError) as exc_info:
            client.list_hosts(**bad)
        assert exc_info.value.status == 422


def test_list_scans_filters_and_pagination(client):
    """Scan history supports host/status/time filters and bounded paging."""
    for job_id, hostname, status, created in (
        ("s1", "web-01", "done", 100.0),
        ("s2", "db-01", "error", 200.0),
        ("s3", "web-02", "done", 300.0),
    ):
        dashboard._register_job(
            dashboard.ScanJob(
                id=job_id,
                hostname=hostname,
                username="u",
                status=status,
                created_at=created,
            )
        )

    assert [j["id"] for j in client.list_scans()] == ["s3", "s2", "s1"]
    assert [j["id"] for j in client.list_scans(limit=2)] == ["s3", "s2"]
    assert [j["id"] for j in client.list_scans(limit=1, offset=1)] == ["s2"]
    assert [j["id"] for j in client.list_scans(status="done")] == ["s3", "s1"]
    assert [j["id"] for j in client.list_scans(host="web")] == ["s3", "s1"]
    assert [j["id"] for j in client.list_scans(since=150, until=250)] == ["s2"]

    for bad in (
        {"status": "bogus"},
        {"since": "not-a-date"},
        {"until": "not-a-date"},
        {"since": 300, "until": 100},
    ):
        with pytest.raises(ApiError) as exc_info:
            client.list_scans(**bad)
        assert exc_info.value.status == 400
    for bad in ({"limit": 0}, {"limit": 9999}, {"offset": -1}):
        with pytest.raises(ApiError) as exc_info:
            client.list_scans(**bad)
        assert exc_info.value.status == 422


def test_ssh_key_auth_wiring(monkeypatch):
    """SSHSession passes key_filename through to paramiko."""
    from unittest.mock import MagicMock, patch

    from auditless.ssh_client import SSHSession

    with patch("auditless.ssh_client.paramiko.SSHClient") as cls:
        mock_client = MagicMock()
        cls.return_value = mock_client
        session = SSHSession("h", "u", "", key_path="/keys/abc")
        session.connect()
        _, kwargs = mock_client.connect.call_args
        assert kwargs["key_filename"] == "/keys/abc"
        assert kwargs["password"] is None


def test_cli_key_file_flag():
    from auditless.cli import build_parser

    args = build_parser().parse_args(["h", "u", "--key-file", "/keys/abc"])
    assert args.key_file == "/keys/abc"

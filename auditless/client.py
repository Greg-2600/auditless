"""First-party HTTP client for the Auditless API.

Thin stdlib wrapper (urllib, no extra dependencies) over every documented
endpoint. The test suite talks to the app exclusively through this client
so the public API surface stays honest: if the client cannot do it, users
cannot do it either.

Example:
    >>> client = ApiClient("http://127.0.0.1:8080")
    >>> client.health()
    {'status': 'ok'}
    >>> job = client.start_scan(hostname="web-01", username="root",
    ...                         password="s3cr3t")
    >>> done = client.wait_for(job["id"])
    >>> done["report"]["summary"]["hardening_index"]
    82
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class ApiError(Exception):
    """HTTP error from the Auditless API (carries status code and body)."""

    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"API error {status}: {body[:300]}")
        self.status = status
        self.body = body


class ApiClient:
    """Typed client for every Auditless API endpoint."""

    def __init__(
        self, base_url: str, timeout: float = 10.0, token: str | None = None
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token = token

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        params: dict[str, str] | None = None,
    ) -> Any:
        url = self.base_url + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise ApiError(0, f"refusing non-HTTP(S) URL scheme: {scheme!r}")
        data: bytes | None = None
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
                content_type = response.headers.get("Content-Type", "")
                if "application/json" in content_type:
                    return json.loads(body)
                return body
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", "replace")
            finally:
                exc.close()
            raise ApiError(exc.code, body) from exc

    def health(self) -> dict[str, Any]:
        """Liveness and status probe (GET /healthz)."""
        result: dict[str, Any] = self._request("GET", "/healthz")
        return result

    def metrics(self) -> str:
        """Prometheus text exposition of aggregate metrics (GET /metrics)."""
        result: str = self._request("GET", "/metrics")
        return result

    def version(self) -> dict[str, Any]:
        """Scanner + API version metadata (GET /api/version)."""
        result: dict[str, Any] = self._request("GET", "/api/version")
        return result

    def openapi_spec(self) -> dict[str, Any]:
        """Machine-readable schema (GET /openapi.json)."""
        result: dict[str, Any] = self._request("GET", "/openapi.json")
        return result

    def list_scans(
        self,
        host: str | None = None,
        status: str | None = None,
        since: str | float | None = None,
        until: str | float | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Recent scan jobs, newest first (GET /api/scans).

        Optional host substring, status, created-at range and paging.
        """
        params: dict[str, str] = {}
        if host:
            params["host"] = host
        if status:
            params["status"] = status
        if since is not None:
            params["since"] = str(since)
        if until is not None:
            params["until"] = str(until)
        if limit is not None:
            params["limit"] = str(limit)
        if offset:
            params["offset"] = str(offset)
        result: list[dict[str, Any]] = self._request(
            "GET", "/api/scans", params=params or None
        )
        return result

    def start_scan(
        self,
        hostname: str = "",
        username: str = "",
        password: str = "",
        host_id: str | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        """Start a scan; returns the job record (HTTP 201).

        Either hostname/username/password or host_id (saved host; password
        still per-request unless the host uses stored key auth).

        Raises:
            ApiError: 400/404/422 for bad requests.
        """
        payload: dict[str, Any] = {
            "hostname": hostname,
            "username": username,
            "password": password,
            **options,
        }
        if host_id:
            payload["host_id"] = host_id
        result: dict[str, Any] = self._request("POST", "/api/scans", payload)
        return result

    def range_scan(
        self, network: str, username: str, password: str = "", **options: Any
    ) -> dict[str, Any]:
        """Probe a network range and start one scan per reachable SSH host.

        Returns a discovery summary plus ``jobs`` (host + job_id pairs).
        Poll each job with :meth:`get_scan` / :meth:`wait_for`.
        """
        payload: dict[str, Any] = {
            "network": network,
            "username": username,
            "password": password,
            **options,
        }
        result: dict[str, Any] = self._request("POST", "/api/scans/range", payload)
        return result

    def get_scan(self, job_id: str) -> dict[str, Any]:
        """Job status; includes the full report once done."""
        result: dict[str, Any] = self._request("GET", f"/api/scans/{job_id}")
        return result

    def scan_events(self, job_id: str) -> str:
        """Live scan progress as Server-Sent Events (GET /api/scans/{id}/events).

        Reads the stream to completion, so this is best for finished or
        short scans. Browser callers should use ``EventSource`` for
        incremental frames; the response is always ``text/event-stream``.
        """
        result: str = self._request("GET", f"/api/scans/{job_id}/events")
        return result

    def delete_scan(self, job_id: str) -> dict[str, Any]:
        """Forget a job record."""
        result: dict[str, Any] = self._request("DELETE", f"/api/scans/{job_id}")
        return result

    def get_report(
        self, job_id: str, format: str = "json"  # pylint: disable=redefined-builtin
    ) -> Any:
        """Finished report as dict (json) or string (md/text).

        Raises:
            ApiError: 400 for unknown formats, 409 while the scan runs.
        """
        return self._request(
            "GET", f"/api/scans/{job_id}/report", params={"format": format}
        )

    def list_profiles(self) -> list[dict[str, Any]]:
        """Scan profiles discovered on the server (GET /api/profiles)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/profiles")
        return result

    def create_host(
        self,
        name: str,
        hostname: str,
        username: str,
        port: int = 22,
        auth: str = "password",
        **options: Any,
    ) -> dict[str, Any]:
        """Register a host (POST /api/hosts). Jump options accepted."""
        result: dict[str, Any] = self._request(
            "POST",
            "/api/hosts",
            {
                "name": name,
                "hostname": hostname,
                "username": username,
                "port": port,
                "auth": auth,
                **options,
            },
        )
        return result

    def list_hosts(
        self,
        host: str | None = None,
        since: str | float | None = None,
        until: str | float | None = None,
        limit: int | None = None,
        offset: int = 0,
        tag: str | None = None,
    ) -> list[dict[str, Any]]:
        """Saved hosts, metadata only (GET /api/hosts).

        Optional host substring, tag group, created-at range and paging.
        """
        params: dict[str, str] = {}
        if host:
            params["host"] = host
        if tag:
            params["tag"] = tag
        if since is not None:
            params["since"] = str(since)
        if until is not None:
            params["until"] = str(until)
        if limit is not None:
            params["limit"] = str(limit)
        if offset:
            params["offset"] = str(offset)
        result: list[dict[str, Any]] = self._request(
            "GET", "/api/hosts", params=params or None
        )
        return result

    def get_host(self, host_id: str) -> dict[str, Any]:
        """Fetch one host (GET /api/hosts/{id})."""
        result: dict[str, Any] = self._request("GET", f"/api/hosts/{host_id}")
        return result

    def update_host(self, host_id: str, **fields: Any) -> dict[str, Any]:
        """Partial host update (PATCH /api/hosts/{id})."""
        result: dict[str, Any] = self._request("PATCH", f"/api/hosts/{host_id}", fields)
        return result

    def delete_host(self, host_id: str) -> dict[str, Any]:
        """Delete a host and its key (DELETE /api/hosts/{id})."""
        result: dict[str, Any] = self._request("DELETE", f"/api/hosts/{host_id}")
        return result

    def import_hosts(
        self,
        text: str = "",
        format: str = "json",  # pylint: disable=redefined-builtin
        hosts: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Import CSV or JSON hosts (POST /api/hosts/import).

        Returns created hosts, updated hosts, and per-row errors. Passwords
        and private keys are rejected and are not stored.
        """
        payload: dict[str, Any] = {"format": format, "text": text}
        if hosts is not None:
            payload["hosts"] = hosts
        result: dict[str, Any] = self._request("POST", "/api/hosts/import", payload)
        return result

    def export_hosts(
        self,
        format: str = "json",  # pylint: disable=redefined-builtin
    ) -> Any:
        """Export saved hosts (GET /api/hosts/export).

        ``json`` returns a list of inventory objects. ``csv`` returns text.
        """
        return self._request("GET", "/api/hosts/export", params={"format": format})

    def put_host_key(
        self, host_id: str, key_text: str, kind: str = "host"
    ) -> dict[str, Any]:
        """Store key bytes (write-only; kind host|jump)."""
        result: dict[str, Any] = self._request(
            "PUT",
            f"/api/hosts/{host_id}/key",
            {"key": key_text},
            params={"kind": kind},
        )
        return result

    def get_host_key(self, host_id: str, kind: str = "host") -> dict[str, Any]:
        """Key presence only; the key itself is never returned."""
        result: dict[str, Any] = self._request(
            "GET", f"/api/hosts/{host_id}/key", params={"kind": kind}
        )
        return result

    def delete_host_key(self, host_id: str, kind: str = "host") -> dict[str, Any]:
        """Remove stored key bytes (DELETE /api/hosts/{id}/key)."""
        result: dict[str, Any] = self._request(
            "DELETE", f"/api/hosts/{host_id}/key", params={"kind": kind}
        )
        return result

    def list_reports(
        self,
        host_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        host: str | None = None,
        since: str | float | None = None,
        until: str | float | None = None,
    ) -> list[dict[str, Any]]:
        """Persisted reports, newest first (GET /api/reports).

        Optional host_id/host, status, created-at range and paging.
        """
        params: dict[str, str] = {"limit": str(limit)}
        if offset:
            params["offset"] = str(offset)
        if host_id:
            params["host_id"] = host_id
        if host:
            params["host"] = host
        if status:
            params["status"] = status
        if since is not None:
            params["since"] = str(since)
        if until is not None:
            params["until"] = str(until)
        result: list[dict[str, Any]] = self._request(
            "GET", "/api/reports", params=params
        )
        return result

    def get_stored_report(self, report_id: str) -> dict[str, Any]:
        """Full persisted report (GET /api/reports/{id})."""
        result: dict[str, Any] = self._request("GET", f"/api/reports/{report_id}")
        return result

    def get_stored_report_rendered(
        self,
        report_id: str,
        format: str = "json",  # pylint: disable=redefined-builtin
    ) -> Any:
        """Persisted report re-rendered as json, md, text, html or pdf."""
        return self._request(
            "GET",
            f"/api/reports/{report_id}/report",
            params={"format": format},
        )

    def delete_stored_report(self, report_id: str) -> dict[str, Any]:
        """Forget a persisted report (DELETE /api/reports/{id})."""
        result: dict[str, Any] = self._request("DELETE", f"/api/reports/{report_id}")
        return result

    def diff_reports(self, from_id: str, to_id: str) -> dict[str, Any]:
        """Check-by-check progress between two reports (GET /api/diff)."""
        result: dict[str, Any] = self._request(
            "GET", "/api/diff", params={"from_id": from_id, "to_id": to_id}
        )
        return result

    def create_schedule(
        self, host_id: str, name: str, cron: str, **options: Any
    ) -> dict[str, Any]:
        """Create an unattended scan schedule (POST /api/schedules)."""
        payload: dict[str, Any] = {
            "host_id": host_id,
            "name": name,
            "cron": cron,
            **options,
        }
        result: dict[str, Any] = self._request("POST", "/api/schedules", payload)
        return result

    def list_schedules(self) -> list[dict[str, Any]]:
        """Scan schedules, webhook URLs never included (GET /api/schedules)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/schedules")
        return result

    def get_schedule(self, schedule_id: str) -> dict[str, Any]:
        """Fetch one schedule (GET /api/schedules/{id})."""
        result: dict[str, Any] = self._request("GET", f"/api/schedules/{schedule_id}")
        return result

    def update_schedule(self, schedule_id: str, **fields: Any) -> dict[str, Any]:
        """Partial schedule update (PATCH /api/schedules/{id})."""
        result: dict[str, Any] = self._request(
            "PATCH", f"/api/schedules/{schedule_id}", fields
        )
        return result

    def delete_schedule(self, schedule_id: str) -> dict[str, Any]:
        """Remove a schedule (DELETE /api/schedules/{id})."""
        result: dict[str, Any] = self._request(
            "DELETE", f"/api/schedules/{schedule_id}"
        )
        return result

    def run_schedule_now(self, schedule_id: str) -> dict[str, Any]:
        """Trigger a scheduled scan immediately (POST .../run)."""
        result: dict[str, Any] = self._request(
            "POST", f"/api/schedules/{schedule_id}/run"
        )
        return result

    def host_trend(self, host_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Hardening-index history for charting (GET /api/hosts/{id}/trend)."""
        result: list[dict[str, Any]] = self._request(
            "GET", f"/api/hosts/{host_id}/trend", params={"limit": str(limit)}
        )
        return result

    def host_remediation_history(
        self, host_id: str, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Per-host remediation history (GET .../remediation-history)."""
        result: list[dict[str, Any]] = self._request(
            "GET",
            f"/api/hosts/{host_id}/remediation-history",
            params={"limit": str(limit)},
        )
        return result

    def search(self, query: str, limit: int = 20) -> dict[str, Any]:
        """Search hosts, reports and check IDs (GET /api/search)."""
        result: dict[str, Any] = self._request(
            "GET", "/api/search", params={"q": query, "limit": str(limit)}
        )
        return result

    def fleet(self, tag: str | None = None) -> list[dict[str, Any]]:
        """Latest score per saved host (GET /api/fleet), optionally by tag."""
        params = {"tag": tag} if tag else None
        result: list[dict[str, Any]] = self._request("GET", "/api/fleet", params=params)
        return result

    def fleet_groups(self) -> list[dict[str, Any]]:
        """Latest-index rollups grouped by host tag (GET /api/fleet/groups)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/fleet/groups")
        return result

    def fleet_health(self, refresh: bool = False) -> list[dict[str, Any]]:
        """SSH reachability and last seen per host (GET /api/fleet/health)."""
        params = {"refresh": "true"} if refresh else None
        result: list[dict[str, Any]] = self._request(
            "GET", "/api/fleet/health", params=params
        )
        return result

    def heatmap(self, mode: str = "host") -> dict[str, Any]:
        """Treemap data for hosts or fleet-wide issues (GET /api/fleet/heatmap)."""
        result: dict[str, Any] = self._request(
            "GET", "/api/fleet/heatmap", params={"mode": mode}
        )
        return result

    def fleet_scan(
        self,
        host_ids: list[str] | None = None,
        password: str = "",
        max_concurrent: int = 4,
        priority: int = 0,
        host_priorities: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        """Scan many hosts in parallel (POST /api/fleet/scan).

        Jobs queue when ``max_concurrent`` slots are busy; higher ``priority``
        (or per-host ``host_priorities``) runs first. Cancel queued/running
        jobs with :meth:`cancel_scan`.
        """
        payload: dict[str, Any] = {
            "max_concurrent": max_concurrent,
            "priority": priority,
        }
        if host_ids is not None:
            payload["host_ids"] = host_ids
        if password:
            payload["password"] = password
        if host_priorities is not None:
            payload["host_priorities"] = host_priorities
        result: dict[str, Any] = self._request("POST", "/api/fleet/scan", payload)
        return result

    def fleet_queue(self) -> list[dict[str, Any]]:
        """Active running/queued scans ordered by priority (GET /api/fleet/queue)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/fleet/queue")
        return result

    def cancel_scan(self, job_id: str) -> dict[str, Any]:
        """Cancel a queued or running scan (POST /api/scans/{id}/cancel)."""
        result: dict[str, Any] = self._request("POST", f"/api/scans/{job_id}/cancel")
        return result

    def backup(self) -> dict[str, Any]:
        """Snapshot the database (POST /api/maintenance/backup)."""
        result: dict[str, Any] = self._request("POST", "/api/maintenance/backup")
        return result

    def create_token(self, name: str) -> dict[str, Any]:
        """Mint a named token (plaintext returned exactly once)."""
        result: dict[str, Any] = self._request("POST", "/api/tokens", {"name": name})
        return result

    def list_tokens(self) -> list[dict[str, Any]]:
        """Token metadata (GET /api/tokens)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/tokens")
        return result

    def delete_token(self, token_id: str) -> dict[str, Any]:
        """Revoke a token (DELETE /api/tokens/{id})."""
        result: dict[str, Any] = self._request("DELETE", f"/api/tokens/{token_id}")
        return result

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        """Operator audit trail (GET /api/audit)."""
        result: list[dict[str, Any]] = self._request(
            "GET", "/api/audit", params={"limit": str(limit)}
        )
        return result

    def verify_audit(self) -> dict[str, Any]:
        """Verify the audit hash chain (GET /api/audit/verify)."""
        result: dict[str, Any] = self._request("GET", "/api/audit/verify")
        return result

    def scheduler_status(self) -> dict[str, Any]:
        """Scheduler queue health (GET /api/scheduler/status)."""
        result: dict[str, Any] = self._request("GET", "/api/scheduler/status")
        return result

    def migrate_secrets(self) -> dict[str, Any]:
        """Encrypt plaintext secrets in place (POST .../migrate-secrets)."""
        result: dict[str, Any] = self._request(
            "POST", "/api/maintenance/migrate-secrets"
        )
        return result

    def rotate_key(self, current_key: str, new_key: str) -> dict[str, Any]:
        """Re-encrypt all secrets (POST .../rotate-key; restart after)."""
        result: dict[str, Any] = self._request(
            "POST",
            "/api/maintenance/rotate-key",
            {"current_key": current_key, "new_key": new_key},
        )
        return result

    def list_remediations(self) -> list[dict[str, Any]]:
        """Remediation catalog with dry-run scripts (GET /api/remediations)."""
        result: list[dict[str, Any]] = self._request("GET", "/api/remediations")
        return result

    def remediation_metrics(self) -> dict[str, Any]:
        """Remediation MTTR and success rate (GET /api/remediation/metrics)."""
        result: dict[str, Any] = self._request("GET", "/api/remediation/metrics")
        return result

    def propose_remediations(self, report_id: str) -> list[dict[str, Any]]:
        """Dry-run fix proposals for a report (POST .../remediations)."""
        result: list[dict[str, Any]] = self._request(
            "POST", f"/api/reports/{report_id}/remediations"
        )
        return result

    def preview_remediation(
        self,
        proposal_id: str,
        host_id: str,
        password: str = "",
    ) -> dict[str, Any]:
        """Read-only unified diff preview (POST .../preview).

        Fetches the target files over SSH and returns the unified diff the
        fix would produce; no fix command or preflight runs.
        """
        payload: dict[str, Any] = {"host_id": host_id}
        if password:
            payload["password"] = password
        result: dict[str, Any] = self._request(
            "POST", f"/api/remediations/{proposal_id}/preview", payload
        )
        return result

    def apply_remediation(
        self,
        proposal_id: str,
        host_id: str,
        password: str = "",
        confirmation: str = "",
    ) -> dict[str, Any]:
        """Approve + execute a fix, then verify (POST .../apply).

        Dangerous fixes additionally require ``confirmation`` set to the
        exact remediation id returned by the proposal.
        """
        payload: dict[str, Any] = {"host_id": host_id}
        if password:
            payload["password"] = password
        if confirmation:
            payload["confirmation"] = confirmation
        result: dict[str, Any] = self._request(
            "POST", f"/api/remediations/{proposal_id}/apply", payload
        )
        return result

    def rollback_remediation(
        self,
        proposal_id: str,
        host_id: str,
        password: str = "",
    ) -> dict[str, Any]:
        """Restore the pre-apply snapshot, then verify (POST .../rollback)."""
        payload: dict[str, Any] = {"host_id": host_id}
        if password:
            payload["password"] = password
        result: dict[str, Any] = self._request(
            "POST", f"/api/remediations/{proposal_id}/rollback", payload
        )
        return result

    def host_compliance(self, host_id: str, framework: str = "auto") -> dict[str, Any]:
        """Compliance of the host's latest report (GET .../compliance)."""
        result: dict[str, Any] = self._request(
            "GET", f"/api/hosts/{host_id}/compliance", params={"framework": framework}
        )
        return result

    def compliance_controls(self, framework: str = "cis-ubuntu22") -> dict[str, Any]:
        """Control catalog (GET /api/compliance/controls)."""
        result: dict[str, Any] = self._request(
            "GET", "/api/compliance/controls", params={"framework": framework}
        )
        return result

    def compliance_v1_frameworks(self) -> list[dict[str, Any]]:
        """Pinned benchmark catalog (GET /api/compliance/v1/frameworks)."""
        result: dict[str, Any] = self._request("GET", "/api/compliance/v1/frameworks")
        frameworks: list[dict[str, Any]] = result["frameworks"]
        return frameworks

    def compliance_v1_controls(self, framework: str = "cis-ubuntu22") -> dict[str, Any]:
        """Versioned control catalog (GET /api/compliance/v1/controls)."""
        result: dict[str, Any] = self._request(
            "GET", "/api/compliance/v1/controls", params={"framework": framework}
        )
        return result

    def compliance_v1_host(
        self, host_id: str, framework: str = "auto"
    ) -> dict[str, Any]:
        """Versioned host compliance score (GET /api/compliance/v1/hosts/{id})."""
        result: dict[str, Any] = self._request(
            "GET",
            f"/api/compliance/v1/hosts/{host_id}",
            params={"framework": framework},
        )
        return result

    def compliance_v1_host_evidence(
        self,
        host_id: str,
        framework: str = "auto",
        redact: str = "",
    ) -> dict[str, Any]:
        """Per-control evidence (GET /api/compliance/v1/hosts/{id}/evidence)."""
        params = {"framework": framework}
        if redact:
            params["redact"] = redact
        result: dict[str, Any] = self._request(
            "GET",
            f"/api/compliance/v1/hosts/{host_id}/evidence",
            params=params,
        )
        return result

    def compliance_v1_host_trend(
        self, host_id: str, framework: str = "auto", limit: int = 20
    ) -> dict[str, Any]:
        """Compliance score trend (GET /api/compliance/v1/hosts/{id}/trend)."""
        result: dict[str, Any] = self._request(
            "GET",
            f"/api/compliance/v1/hosts/{host_id}/trend",
            params={"framework": framework, "limit": str(limit)},
        )
        return result

    def host_compliance_trend(
        self, host_id: str, framework: str = "auto", limit: int = 20
    ) -> dict[str, Any]:
        """Legacy compliance trend (GET /api/hosts/{id}/compliance/trend)."""
        result: dict[str, Any] = self._request(
            "GET",
            f"/api/hosts/{host_id}/compliance/trend",
            params={"framework": framework, "limit": str(limit)},
        )
        return result

    def list_compliance_waivers(
        self,
        host_id: str,
        framework: str = "",
        active_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Compliance waivers for a host (GET .../compliance/v1/hosts/{id}/waivers)."""
        params: dict[str, str] = {}
        if framework:
            params["framework"] = framework
        if active_only:
            params["active_only"] = "true"
        result: dict[str, Any] = self._request(
            "GET",
            f"/api/compliance/v1/hosts/{host_id}/waivers",
            params=params or None,
        )
        waivers: list[dict[str, Any]] = result["waivers"]
        return waivers

    def create_compliance_waiver(
        self,
        host_id: str,
        framework: str,
        control: str,
        reason: str,
        approver: str,
        expires_at: float,
    ) -> dict[str, Any]:
        """Risk-accept one control until expiry (POST .../waivers)."""
        payload: dict[str, Any] = {
            "framework": framework,
            "control": control,
            "reason": reason,
            "approver": approver,
            "expires_at": expires_at,
        }
        result: dict[str, Any] = self._request(
            "POST",
            f"/api/compliance/v1/hosts/{host_id}/waivers",
            payload,
        )
        waiver: dict[str, Any] = result["waiver"]
        return waiver

    def revoke_compliance_waiver(self, waiver_id: str) -> dict[str, Any]:
        """Revoke a compliance waiver (DELETE /api/compliance/v1/waivers/{id})."""
        result: dict[str, Any] = self._request(
            "DELETE", f"/api/compliance/v1/waivers/{waiver_id}"
        )
        waiver: dict[str, Any] = result["waiver"]
        return waiver

    def wait_for(
        self, job_id: str, deadline: float = 30.0, interval: float = 0.3
    ) -> dict[str, Any]:
        """Poll until a job reaches done/error/canceled.

        Raises:
            TimeoutError: If the deadline passes first.
        """
        end = time.time() + deadline
        while time.time() < end:
            job = self.get_scan(job_id)
            if job["status"] in ("done", "error", "canceled"):
                return job
            time.sleep(interval)
        raise TimeoutError(f"scan {job_id} did not finish within {deadline}s")

"""Local web dashboard + API for Auditless.

FastAPI app serving a single-page UI, a documented JSON API, and
interactive Swagger UI at /docs (ReDoc at /redoc, schema at
/openapi.json). Scan execution reuses the shared CLI pipeline, so results
cannot drift from the command line.

Security model:
    - Binds to loopback (127.0.0.1) by default; do not expose to untrusted
      networks without a reverse proxy providing authentication + TLS.
    - The SSH password is write-only: accepted on POST /api/scans, kept in
      server memory for the duration of the run, then scrubbed. It is never
      written to disk, never stored in job history, and never serialized
      into any response (Pydantic SecretStr + explicit response models).
    - Completed JSON reports are saved to ./reports/ (best effort) without
      credentials.

Usage:
    python -m auditless HOST USER PASS --serve
    python -m auditless --serve --serve-port 8080
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import contextlib
import dataclasses
import heapq
import io
import json
import os
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from pathlib import Path
from typing import Any

from fastapi import Depends, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, SecretStr, field_validator
from starlette.middleware.base import RequestResponseEndpoint
from starlette.exceptions import HTTPException as StarletteHTTPException

from .discovery import parse_network, probe_hosts
from .fastapi_app import build_fastapi
from .heatmap import build_heatmap
from .host_import import (
    RowIssue,
    parse_inventory,
    plan_import,
    render_csv,
    render_json,
)
from .scanner import MAX_PORT, MIN_PORT, parse_port
from .store import Store, decode_tags, normalize_tags

MAX_JOBS = 50
MAX_REPORT_PAGE = 200
MAX_HOST_PAGE = 500
MAX_AUDIT_PAGE = 1000
SCAN_STATUSES = {"queued", "running", "done", "error", "canceled"}
TERMINAL_JOB_STATUSES = {"done", "error", "canceled"}
REPORT_STATUSES = {"done", "error"}
HEALTH_CACHE_TTL = 60.0
HEALTH_PROBE_TIMEOUT = 1.0
HEALTH_PROBE_CONCURRENCY = 16
SCAN_EVENT_POLL_SECONDS = 0.5
SCAN_EVENT_MAX_SECONDS = 60 * 60

_auth_scheme = HTTPBearer(auto_error=False)


def _parse_time_param(value: str | None, name: str) -> float | None:
    """Parse an epoch-seconds or ISO-8601 query timestamp (UTC if naive)."""
    if value is None or value == "":
        return None
    import math
    from datetime import datetime, timezone

    try:
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError(value)
        return parsed
    except ValueError:
        pass
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be epoch seconds or ISO-8601",
        ) from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp()


def _time_range(
    since: str | None, until: str | None
) -> tuple[float | None, float | None]:
    """Parse a since/until pair and reject inverted ranges."""
    start = _parse_time_param(since, "since")
    end = _parse_time_param(until, "until")
    if start is not None and end is not None and start > end:
        raise HTTPException(status_code=400, detail="since must not be after until")
    return start, end


def _status_filter(status: str | None, allowed: set[str]) -> str | None:
    """Validate a status filter (empty means no filter)."""
    if status is None or status == "":
        return None
    if status not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"status must be one of: {', '.join(sorted(allowed))}",
        )
    return status


def require_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_auth_scheme),
) -> str:
    """Enforce bearer auth on API routes; returns the actor name.

    Accepts the AUDITLESS_TOKEN fallback (actor "env-token") or a named
    API token from the store (actor "token:<name>"). Unset env token and
    no stored tokens preserves the historical behavior (loopback-only,
    no auth, actor "anonymous").
    """
    import hmac

    provided = credentials.credentials if credentials else ""
    if not provided:
        provided = request.query_params.get("token", "")
    if not provided:
        if os.environ.get("AUDITLESS_TOKEN", ""):
            raise HTTPException(
                status_code=401,
                detail="missing or invalid API token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return "anonymous"
    expected = os.environ.get("AUDITLESS_TOKEN", "")
    if expected and hmac.compare_digest(provided, expected):
        return "env-token"
    row = get_store().verify_token(provided)
    if row is not None:
        return f"token:{row['name']}"
    raise HTTPException(
        status_code=401,
        detail="missing or invalid API token",
        headers={"WWW-Authenticate": "Bearer"},
    )


_guarded = [Depends(require_token)]

_jobs: dict[str, "ScanJob"] = {}
_jobs_order: list[str] = []
_jobs_lock = threading.Lock()
_STARTED_AT = time.time()

# Process-local SSH reachability cache: (hostname, port) -> (checked_at, online).
_health_cache: dict[tuple[str, int], tuple[float, bool]] = {}
_health_lock = threading.Lock()

_proposals: dict[str, dict] = {}
_proposals_lock = threading.Lock()

_STORE: Store | None = None


def get_store() -> Store:
    """Process-wide persistence handle (override via reset in tests)."""
    global _STORE
    if _STORE is None:
        _STORE = Store()
    return _STORE


def reset_store() -> None:
    """Drop the cached store and health cache (tests isolate them)."""
    global _STORE
    _STORE = None
    with _health_lock:
        _health_cache.clear()


MAX_JOB_LOG_CHARS = 65536


@dataclass
class ScanJob:
    """In-memory record of a single scan run (never holds credentials)."""

    id: str
    hostname: str
    username: str
    status: str = "queued"  # queued | running | done | error | canceled
    progress: str = "queued"
    priority: int = 0
    cancel_requested: bool = False
    created_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    report: dict | None = None
    error: str | None = None
    log: str = ""
    _cancel_event: threading.Event = field(
        default_factory=threading.Event, repr=False, compare=False
    )

    def summary(self) -> dict:
        """Public summary safe for API responses."""
        hardening = (self.report or {}).get("summary", {}).get("hardening_index")
        return {
            "id": self.id,
            "hostname": self.hostname,
            "username": self.username,
            "status": self.status,
            "progress": self.progress,
            "priority": self.priority,
            "cancel_requested": self.cancel_requested,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "hardening_index": hardening,
            "error": self.error,
            "log": self.log,
        }


class _BoundedPorts(BaseModel):
    """Reject booleans before int coercion so ``True`` is not port 1."""

    @field_validator("port", "jump_port", mode="before", check_fields=False)
    @classmethod
    def _reject_bool_port(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("port must be an integer from 1 to 65535")
        return value


def _validated_port_list(value: str) -> str:
    """Reject a scan-port list that contains anything outside 1..65535."""
    if not value or not value.strip():
        return value
    for part in value.split(","):
        token = part.strip()
        if token and parse_port(token) is None:
            raise ValueError(
                f"Invalid port: {token} (must be an integer from 1 to 65535)"
            )
    return value


def _append_job_log(job: ScanJob, text: str) -> None:
    """Append timestamped text to a job log, capped to a fixed tail size."""
    if not text:
        return
    stamp = time.strftime("%H:%M:%S")
    chunk = "".join(
        f"[{stamp}] {line}\n" if line.strip() else "\n" for line in text.splitlines()
    )
    if not chunk:
        return
    with _jobs_lock:
        job.log = (job.log + chunk)[-MAX_JOB_LOG_CHARS:]


class ScanRequest(_BoundedPorts):
    """Parameters for starting a scan. Password is write-only."""

    hostname: str = Field(default="", examples=["192.168.1.100"])
    username: str = Field(default="", examples=["admin"])
    password: SecretStr | None = Field(
        default=None,
        description="SSH password. Memory-only for the run; never stored or returned.",
    )
    jump_password: SecretStr | None = Field(
        default=None,
        description="Bastion password for jump hosts (memory-only).",
    )
    host_id: str | None = Field(
        default=None,
        description="Saved host to scan (alternative to hostname/username).",
    )
    port: int = Field(default=22, ge=MIN_PORT, le=MAX_PORT)
    timeout: float = 5.0
    command_timeout: float = 60.0
    scan_ports: str = Field(
        default="",
        description="Comma-separated ports in 1-65535; default uses common ports.",
    )
    profile: str = Field(
        default="", description="Profile name or path (see GET /api/profiles)."
    )
    enable_rootkit_scan: bool = False
    check_package_hygiene: bool = False
    strict_host_key_checking: bool = Field(
        default=False, description="Reject unknown host keys (MITM protection)."
    )
    priority: int = Field(
        default=0, ge=0, le=10, description="Queue priority; higher runs first."
    )

    @field_validator("scan_ports")
    @classmethod
    def _scan_ports_in_range(cls, value: str) -> str:
        return _validated_port_list(value)


class RangeScanRequest(_BoundedPorts):
    """Probe a network range for SSH and scan each reachable host.

    Credentials follow the same write-only rule as ``ScanRequest``: the
    password lives in server memory for the duration of the batch only.
    """

    network: str = Field(
        examples=["192.168.1.0/24", "192.168.1.10-20"],
        description="CIDR, hyphen range or single IP (bounded to max_hosts).",
    )
    username: str = Field(default="", examples=["admin"])
    password: SecretStr | None = Field(
        default=None, description="SSH password. Memory-only; never stored or returned."
    )
    port: int = Field(default=22, ge=MIN_PORT, le=MAX_PORT)
    max_hosts: int = Field(
        default=256, ge=1, le=1024, description="Cap on addresses in the range."
    )
    probe_timeout: float = Field(
        default=1.0, ge=0.1, le=10.0, description="Seconds per SSH port probe."
    )
    probe_concurrency: int = Field(
        default=32, ge=1, le=64, description="Parallel TCP probes."
    )
    max_concurrent: int = Field(
        default=4, ge=1, le=8, description="Cap simultaneous scan jobs."
    )
    timeout: float = 5.0
    command_timeout: float = 60.0
    scan_ports: str = ""
    profile: str = ""
    enable_rootkit_scan: bool = False
    check_package_hygiene: bool = False
    strict_host_key_checking: bool = Field(
        default=False, description="Reject unknown host keys."
    )

    @field_validator("scan_ports")
    @classmethod
    def _scan_ports_in_range(cls, value: str) -> str:
        return _validated_port_list(value)


class RangeJob(BaseModel):
    """One launched job, paired with the host it targets."""

    host: str
    job_id: str


class RangeScanResponse(BaseModel):
    """Discovery summary plus the launched jobs (never credentials)."""

    network: str
    candidates: int
    discovered: int
    jobs: list[RangeJob]


class HostCreate(_BoundedPorts):
    """Register a host for saved key auth and report history."""

    name: str = Field(examples=["prod-web-01"])
    hostname: str = Field(examples=["192.168.1.100"])
    username: str = Field(examples=["admin"])
    port: int = Field(default=22, ge=MIN_PORT, le=MAX_PORT)
    auth: str = Field(
        default="password",
        description="'password' (prompted per scan) or 'key' (stored server-side).",
    )
    jump_hostname: str = Field(
        default="", description="Bastion host (empty = direct connection)."
    )
    jump_port: int = Field(default=22, ge=MIN_PORT, le=MAX_PORT)
    jump_username: str = ""
    jump_auth: str = Field(default="password", description="'password' or 'key'.")
    tags: list[str] = Field(
        default_factory=list,
        description="Group labels such as prod, staging or team:payments.",
    )


class HostUpdate(_BoundedPorts):
    """Partial host update (all fields optional)."""

    name: str | None = None
    hostname: str | None = None
    username: str | None = None
    port: int | None = Field(default=None, ge=MIN_PORT, le=MAX_PORT)
    auth: str | None = None
    jump_hostname: str | None = None
    jump_port: int | None = Field(default=None, ge=MIN_PORT, le=MAX_PORT)
    jump_username: str | None = None
    jump_auth: str | None = None
    tags: list[str] | None = None


class HostPublic(BaseModel):
    """Host metadata (key bytes are never exposed)."""

    id: str
    name: str
    hostname: str
    port: int
    username: str
    auth: str
    has_key: int
    jump_hostname: str = ""
    jump_port: int = 22
    jump_username: str = ""
    jump_auth: str = "password"
    has_jump_key: int = 0
    tags: list[str] = Field(default_factory=list)
    created_at: float
    updated_at: float


class HostImportRequest(BaseModel):
    """CSV text, JSON text, or a JSON list of host objects."""

    format: str = Field(
        default="json",
        description="csv or json. A hosts list is only accepted for json.",
        examples=["csv"],
    )
    text: str = Field(
        default="",
        description="Raw CSV/TSV (header required) or JSON (a list, or {hosts: [...]}).",
    )
    hosts: list[dict[str, Any]] | None = Field(
        default=None,
        description="Host objects. Mutually exclusive with text.",
    )


class HostImportError(BaseModel):
    """One inventory row that was skipped."""

    row: int = Field(description="1-based record number. CSV row 1 is the header.")
    detail: str


class HostImportResult(BaseModel):
    """Hosts written plus the rows that were skipped."""

    created: list[HostPublic]
    updated: list[HostPublic]
    errors: list[HostImportError]


class KeyUpload(BaseModel):
    """Private key material (write-only; stored 0600, never readable back)."""

    key: str = Field(description="PEM/OpenSSH private key text.")


class ComplianceWaiverCreate(BaseModel):
    """Time-boxed risk acceptance for one host compliance control."""

    framework: str = Field(examples=["cis-ubuntu22"])
    control: str = Field(min_length=1, examples=["5.2"])
    reason: str = Field(min_length=1, examples=["Compensating control in place"])
    approver: str = Field(min_length=1, examples=["security-lead"])
    expires_at: float = Field(
        description="Expiry as epoch seconds; must be in the future."
    )


class ScheduleCreate(BaseModel):
    """Create an unattended scan schedule."""

    host_id: str
    name: str = Field(examples=["nightly prod-web"])
    cron: str = Field(
        examples=["0 3 * * *"],
        description="5-field cron (minute hour day month weekday).",
    )
    profile: str = ""
    webhook_url: str = Field(
        default="",
        description="Notification endpoint (write-only; never returned).",
    )
    notify_on: str = Field(
        default="regression",
        description="One of regression, threshold, always, never, digest.",
    )
    min_index: int | None = Field(
        default=None, description="Breach threshold for threshold policy."
    )
    enabled: bool = True


class ScheduleUpdate(BaseModel):
    """Partial schedule update (all fields optional)."""

    name: str | None = None
    cron: str | None = None
    profile: str | None = None
    webhook_url: str | None = None
    notify_on: str | None = None
    min_index: int | None = None
    enabled: bool | None = None


class SchedulePublic(BaseModel):
    """Schedule metadata (webhook URL never exposed)."""

    id: str
    host_id: str
    name: str
    cron: str
    profile: str
    has_webhook: bool
    notify_on: str
    min_index: int | None = None
    enabled: int
    last_run: float | None = None
    next_run: float | None = None
    created_at: float
    updated_at: float


class ScanJobPublic(BaseModel):
    """Job record safe for responses (no credentials, no report by default)."""

    id: str
    hostname: str
    username: str
    status: str
    progress: str
    priority: int = 0
    cancel_requested: bool = False
    created_at: float
    finished_at: float | None = None
    hardening_index: int | None = None
    error: str | None = None
    report: dict | None = None
    log: str = ""


class HeatmapTile(BaseModel):
    """A single treemap tile (labels + counts only, no raw check details)."""

    id: str
    label: str
    sublabel: str = ""
    value: int
    color: str
    hosts: list[dict] = Field(default_factory=list)
    meta: dict = Field(default_factory=dict)


class HeatmapGroup(BaseModel):
    """A labelled group of tiles (TradingView-sector equivalent)."""

    name: str
    value: int
    tiles: list[HeatmapTile]


class HeatmapResponse(BaseModel):
    """Grouped treemap data plus small summary counters."""

    mode: str
    groups: list[HeatmapGroup]
    total_hosts: int
    total_tiles: int
    generated_at: float


class FleetGroupHost(BaseModel):
    """One host's latest fleet metrics inside a tag group."""

    host_id: str
    name: str
    hostname: str
    tags: list[str] = Field(default_factory=list)
    latest_index: int | None = None
    latest_report_id: str | None = None
    latest_at: float | None = None
    total_reports: int = 0


class FleetGroup(BaseModel):
    """Rollup of hosts sharing one tag."""

    tag: str
    host_count: int
    scanned_hosts: int
    average_index: float | None = None
    min_index: int | None = None
    max_index: int | None = None
    latest_at: float | None = None
    hosts: list[FleetGroupHost]


def _register_job(job: ScanJob) -> None:
    with _jobs_lock:
        _jobs[job.id] = job
        _jobs_order.append(job.id)
        while len(_jobs_order) > MAX_JOBS:
            _jobs.pop(_jobs_order.pop(0), None)


def _save_report_copy(hostname: str, payload: dict) -> None:
    """Persist a copy of a finished report (best effort, no credentials)."""
    try:
        reports = Path("reports")
        reports.mkdir(exist_ok=True)
        ts = time.strftime("%Y%m%d-%H%M%S")
        safe_host = "".join(c if c.isalnum() or c in "-_." else "_" for c in hostname)
        (reports / f"auditless-{safe_host}-{ts}.json").write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
    except OSError:
        pass  # Report persistence must never fail a scan


class _TeeWriter(io.TextIOBase):
    """File-like wrapper that buffers CLI output and forwards it to a callback."""

    def __init__(self, callback: Callable[[str], None] | None) -> None:
        self._buffer = io.StringIO()
        self._callback = callback

    def write(self, text: str) -> int:
        self._buffer.write(text)
        if self._callback and text:
            try:
                self._callback(text)
            except Exception:
                pass
        return len(text)

    def flush(self) -> None:
        return None

    def getvalue(self) -> str:
        return self._buffer.getvalue()


def run_scan(params: dict, log_cb: Callable[[str], None] | None = None) -> dict:
    """Execute one scan via the shared CLI pipeline and return the report.

    Args:
        params: Scan parameters (hostname, username, password, port,
            timeout, command_timeout, scan_ports, profile, key_path,
            enable_rootkit_scan, check_package_hygiene,
            strict_host_key_checking).
        log_cb: Optional callable receiving text chunks of CLI stdout/stderr.

    Returns:
        Parsed JSON report dict.

    Raises:
        RuntimeError: If the scan fails (SSH/auth/network). The message
            never contains the password.
    """
    from .cli import main as cli_main

    password = params.get("password") or ""
    key_path = params.get("key_path") or ""
    argv = [
        params.get("hostname") or "",
        params.get("username") or "",
        password,
        "--port",
        str(params.get("port", 22)),
        "--timeout",
        str(params.get("timeout", 5.0)),
        "--command-timeout",
        str(params.get("command_timeout", 60.0)),
        "--format",
        "json",
    ]
    if key_path:
        argv += ["--key-file", str(key_path)]
    if params.get("scan_ports"):
        argv += ["--scan-ports", str(params["scan_ports"])]
    if params.get("profile"):
        argv += ["--profile", str(params["profile"])]
    if params.get("enable_rootkit_scan"):
        argv.append("--enable-rootkit-scan")
    if params.get("check_package_hygiene"):
        argv.append("--check-package-hygiene")
    if params.get("strict_host_key_checking", True):
        argv.append("--strict-host-key-checking")
    else:
        argv.append("--no-strict-host-key-checking")
    if params.get("jobs") is not None:
        argv += ["--jobs", str(params["jobs"])]
    if params.get("check_timeout") is not None:
        argv += ["--check-timeout", str(params["check_timeout"])]
    if params.get("deadline") is not None:
        argv += ["--deadline", str(params["deadline"])]
    if params.get("retries") is not None:
        argv += ["--retries", str(params["retries"])]
    if params.get("no_cache"):
        argv.append("--no-cache")
    if params.get("max_output_bytes") is not None:
        argv += ["--max-output-bytes", str(params["max_output_bytes"])]
    if params.get("only_tests") is not None:
        argv += ["--only-tests", str(params["only_tests"])]
    if params.get("skip_tests") is not None:
        argv += ["--skip-tests", str(params["skip_tests"])]
    if params.get("reuse_session", True):
        argv.append("--reuse-session")
    gateway = params.get("gateway") or {}
    if gateway.get("hostname"):
        argv += [
            "--jump-host",
            str(gateway["hostname"]),
            "--jump-port",
            str(gateway.get("port") or 22),
            "--jump-user",
            str(gateway.get("username") or ""),
        ]
        if gateway.get("password"):
            argv += ["--jump-password", str(gateway["password"])]
        if gateway.get("key_path"):
            argv += ["--jump-key-file", str(gateway["key_path"])]

    out_path = Path(tempfile.mkdtemp(prefix="auditless-")) / "report.json"
    argv += ["--output", str(out_path)]
    buf = _TeeWriter(log_cb)
    try:
        if not password and not key_path:
            raise RuntimeError("password is required to start a scan")
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = cli_main(argv)
        if code != 0 or not out_path.exists():
            raise RuntimeError(f"scan failed (exit {code}): {buf.getvalue()[-500:]}")
        payload: dict = json.loads(out_path.read_text(encoding="utf-8"))
        return payload
    except SystemExit as exc:
        raise RuntimeError(
            f"scan failed (exit {exc.code}): {buf.getvalue()[-500:]}"
        ) from exc
    finally:
        params["password"] = None
        with contextlib.suppress(OSError):
            out_path.unlink()


def _persist_job(job: ScanJob, host_id: str | None, status: str | None = None) -> None:
    """Best-effort persistence (must never break status reporting)."""
    try:
        get_store().save_report(
            job.id,
            job.hostname,
            job.username,
            status or job.status,
            job.report,
            job.error,
            host_id,
            job.created_at,
            job.finished_at,
        )
    except Exception:
        pass


def _job_canceled(job: ScanJob) -> bool:
    """Whether cancellation was requested before a job reached a terminal state."""
    return job.cancel_requested or job._cancel_event.is_set()


def _mark_job_canceled(job: ScanJob) -> None:
    """Move a running job to the terminal canceled state (discard report)."""
    with _jobs_lock:
        job.report = None
        job.status = "canceled"
        job.progress = "canceled"
        job.finished_at = time.time()
        job.error = "canceled"


def _run_job(
    job: ScanJob, params: dict, host_id: str | None = None, actor: str = "unknown"
) -> None:
    # NOTE: the stored row is written with its terminal status BEFORE the
    # in-memory flag flips, so pollers that observe done/error are
    # guaranteed a matching stored row (no save race).
    with _jobs_lock:
        if _job_canceled(job) or job.status == "canceled":
            return
        job.status = "running"
    target = job.hostname
    if params.get("port") not in (None, "", 22, "22"):
        target = f"{job.hostname}:{params['port']}"
    job.progress = f"connecting to {target} over SSH"
    _append_job_log(job, f"starting scan of {target} as {job.username}")
    if params.get("profile"):
        _append_job_log(job, f"profile: {params['profile']}")
    if params.get("scan_ports"):
        _append_job_log(job, f"port scan targets: {params['scan_ports']}")
    if params.get("enable_rootkit_scan"):
        _append_job_log(job, "rootkit scan enabled (rkhunter)")
    if params.get("check_package_hygiene"):
        _append_job_log(job, "package hygiene checks enabled")
    if params.get("strict_host_key_checking", True):
        _append_job_log(job, "strict host-key checking: on")
    else:
        _append_job_log(job, "strict host-key checking: off (lab mode)")
    _append_job_log(job, "connecting over SSH and gathering system/check data")

    def _on_output(text: str) -> None:
        if _job_canceled(job):
            return
        clean = text.rstrip()
        if clean:
            _append_job_log(job, clean)

    try:
        if _job_canceled(job):
            _mark_job_canceled(job)
            return
        try:
            job.report = run_scan(params, log_cb=_on_output)
        except TypeError:
            job.report = run_scan(params)
        if _job_canceled(job):
            _mark_job_canceled(job)
            return
        summary = (job.report or {}).get("summary", {})
        hardening_index = summary.get("hardening_index")
        passed = summary.get("passed")
        warned = summary.get("warned")
        failed = summary.get("failed")
        total = summary.get("total_checks")
        job.progress = "complete"
        _append_job_log(
            job,
            "scan complete"
            + (
                f" — hardening index {hardening_index}/100"
                if hardening_index is not None
                else ""
            )
            + (
                f" ({total} checks: {passed} passed, {warned} warned, {failed} failed)"
                if total is not None
                else ""
            ),
        )
        _save_report_copy(job.hostname, job.report)
        job.finished_at = time.time()
        _scrub_temp_key(params)
        _persist_job(job, host_id, status="done")
        with _jobs_lock:
            if _job_canceled(job):
                # Cancellation arrived while the report was being persisted:
                # drop the stored copy and surface only the canceled state.
                with contextlib.suppress(Exception):
                    get_store().delete_report(job.id)
                job.report = None
                job.status = "canceled"
                job.progress = "canceled"
                job.finished_at = time.time()
                job.error = "canceled"
                return
            job.status = "done"
        _audit(
            actor,
            "scan.completed",
            "scan",
            job.id,
            f"index={hardening_index}",
        )
    except Exception as exc:  # keep the job record, report the failure
        if _job_canceled(job):
            _mark_job_canceled(job)
            return
        job.progress = "failed"
        job.error = str(exc)[:1000]
        _append_job_log(job, f"scan failed: {job.error}")
        job.finished_at = time.time()
        _persist_job(job, host_id, status="error")
        job.status = "error"
        _audit(actor, "scan.failed", "scan", job.id, job.error[:200])
    finally:
        _scrub_temp_key(params)


def _scrub_temp_key(params: dict) -> None:
    """Unlink materialized key bytes (idempotent backstop)."""
    for temp_key in params.get("_temp_keys") or []:
        with contextlib.suppress(OSError):
            Path(temp_key).unlink()


def start_scan(params: dict, priority: int = 0) -> ScanJob:
    """Validate params, register a job, and return it (caller runs it).

    ``priority`` orders queued fleet work (0–10, higher runs first); the
    scanner receives ``params`` unchanged so credentials never enter the job.
    """
    hostname = (params.get("hostname") or "").strip()
    username = (params.get("username") or "").strip()
    password = params.get("password") or ""
    key_path = params.get("key_path") or ""
    if not hostname or not username or (not password and not key_path):
        raise ValueError("hostname, username and password (or key) are required")
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise ValueError("priority must be an integer between 0 and 10")
    if not 0 <= priority <= 10:
        raise ValueError("priority must be between 0 and 10")
    job = ScanJob(
        id=uuid.uuid4().hex[:12],
        hostname=hostname,
        username=username,
        priority=priority,
    )
    _register_job(job)
    return job


def resolve_host_scan(host_id: str, overrides: dict) -> tuple[dict, dict]:
    """Build (job_params, run_params) for a saved host.

    Passwords are never stored: password hosts require a per-scan password,
    key hosts use the stored key file (optional password = sudo only).

    Raises:
        KeyError: Unknown host. ValueError: Missing credential.
    """
    host = get_store().get_host(host_id)
    if host is None:
        raise KeyError(f"unknown host {host_id}")
    password = overrides.get("password") or ""
    key_path = ""
    temp_keys: list[str] = []

    def _materialize(kind: str) -> str:
        # Decrypted key bytes go to a 0600 temp file; _temp_keys lets
        # _run_job unlink every copy afterwards.
        fd, path = tempfile.mkstemp(prefix="auditless-key-")
        os.chmod(path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(get_store().read_host_key(host_id, kind=kind))
        temp_keys.append(path)
        return path

    if host["auth"] == "key":
        if not get_store().has_host_key(host_id):
            raise ValueError("host uses key auth but no key is stored")
        key_path = _materialize("host")
    elif not password:
        raise ValueError("password is required for this host")
    gateway: dict = {}
    if host.get("jump_hostname"):
        if host.get("jump_auth", "password") == "key":
            if not get_store().has_host_key(host_id, kind="jump"):
                raise ValueError("jump host uses key auth but no key is stored")
            gateway = {
                "hostname": host["jump_hostname"],
                "port": host.get("jump_port") or 22,
                "username": host.get("jump_username") or "",
                "password": "",
                "key_path": _materialize("jump"),
            }
        else:
            jump_password = overrides.get("jump_password") or ""
            if not jump_password:
                raise ValueError("jump password is required for this host")
            gateway = {
                "hostname": host["jump_hostname"],
                "port": host.get("jump_port") or 22,
                "username": host.get("jump_username") or "",
                "password": jump_password,
                "key_path": "",
            }
    base = {
        "hostname": host["hostname"],
        "username": host["username"],
        "port": host["port"],
        "key_path": key_path,
        "timeout": overrides.get("timeout", 5.0),
        "command_timeout": overrides.get("command_timeout", 60.0),
        "scan_ports": overrides.get("scan_ports", ""),
        "profile": overrides.get("profile", ""),
        "enable_rootkit_scan": bool(overrides.get("enable_rootkit_scan")),
        "check_package_hygiene": bool(overrides.get("check_package_hygiene")),
        "strict_host_key_checking": bool(overrides.get("strict_host_key_checking")),
        "gateway": gateway,
        "_temp_keys": temp_keys,
    }
    return base, {**base, "password": password}


def diff_reports(before: dict, after: dict) -> dict:
    """Compare two stored reports check-by-check.

    Checks are keyed by (test_id, item). Returns fixed / regressed /
    new / gone lists plus the hardening-index delta.
    """

    def key(check: dict) -> str:
        return f"{check.get('test_id', '')}::{check.get('item', '')}"

    def rank(status: str) -> int:
        return {"pass": 2, "warn": 1, "fail": 0, "unknown": 1}.get(status, -1)

    old = {key(c): c for c in before.get("checks", [])}
    new = {key(c): c for c in after.get("checks", [])}
    fixed, regressed, changed = [], [], []
    for ident, new_check in new.items():
        if ident not in old:
            continue
        old_status, new_status = old[ident].get("status"), new_check.get("status")
        entry = {
            "test_id": new_check.get("test_id", ""),
            "item": new_check.get("item", ""),
            "category": new_check.get("category", ""),
            "from": old_status,
            "to": new_status,
            "recommendation": new_check.get("recommendation", ""),
        }
        if rank(new_status) > rank(old_status):
            fixed.append(entry)
        elif rank(new_status) < rank(old_status):
            regressed.append(entry)
        elif old[ident].get("details") != new_check.get("details"):
            changed.append(entry)
    return {
        "hardening_before": (before.get("summary") or {}).get("hardening_index"),
        "hardening_after": (after.get("summary") or {}).get("hardening_index"),
        "hardening_delta": (
            ((after.get("summary") or {}).get("hardening_index") or 0)
            - ((before.get("summary") or {}).get("hardening_index") or 0)
        ),
        "fixed": fixed,
        "regressed": regressed,
        "changed": changed,
        "new": [
            {
                "test_id": c.get("test_id", ""),
                "item": c.get("item", ""),
                "category": c.get("category", ""),
                "to": c.get("status", ""),
            }
            for ident, c in new.items()
            if ident not in old
        ],
        "gone": [
            {
                "test_id": c.get("test_id", ""),
                "item": c.get("item", ""),
                "category": c.get("category", ""),
                "from": c.get("status", ""),
            }
            for ident, c in old.items()
            if ident not in new
        ],
    }


def get_job(job_id: str) -> ScanJob | None:
    """Fetch a job by id (None when unknown)."""
    with _jobs_lock:
        return _jobs.get(job_id)


def list_jobs() -> list[dict]:
    """Newest-first summaries of recent jobs."""
    with _jobs_lock:
        jobs = [_jobs[jid] for jid in reversed(_jobs_order) if jid in _jobs]
    return [job.summary() for job in jobs]


def delete_job(job_id: str) -> bool:
    """Forget a job record. Returns True when a record was removed."""
    with _jobs_lock:
        if job_id not in _jobs:
            return False
        del _jobs[job_id]
        if job_id in _jobs_order:
            _jobs_order.remove(job_id)
        return True


def _queue_depth() -> int:
    """Count scan jobs waiting or running (in-memory queue depth)."""
    with _jobs_lock:
        return sum(
            1
            for job_id in _jobs_order
            if job_id in _jobs and _jobs[job_id].status in {"queued", "running"}
        )


def _sse_event(event: str, payload: dict) -> str:
    """Render one Server-Sent Events frame with a JSON data line."""
    return f"event: {event}\ndata: " f"{json.dumps(payload, separators=(',', ':'))}\n\n"


def _scan_event_stream(
    job_id: str,
    poll_seconds: float = SCAN_EVENT_POLL_SECONDS,
    max_seconds: float = SCAN_EVENT_MAX_SECONDS,
) -> Iterator[str]:
    """Yield SSE status frames for a scan until it reaches a terminal state.

    Emits a ``status`` frame whenever the public job summary changes and a
    final ``done`` (or ``timeout``) frame before closing. The payload is the
    same sanitized summary as ``GET /api/scans/{id}``; the full report is
    never streamed, so callers fetch it once the scan is done.
    """
    deadline = time.time() + max_seconds
    last: tuple[str, str, int] | None = None
    while True:
        job = get_job(job_id)
        if job is None:
            yield _sse_event("error", {"id": job_id, "error": "unknown scan id"})
            return
        summary = job.summary()
        current = (summary["status"], summary["progress"], len(summary["log"]))
        if current != last:
            yield _sse_event("status", summary)
            last = current
        if job.status in TERMINAL_JOB_STATUSES:
            # The job may have advanced while the previous frame was being
            # written, so take a fresh terminal snapshot for the last frames.
            final = job.summary()
            final_key = (final["status"], final["progress"], len(final["log"]))
            if final_key != last:
                yield _sse_event("status", final)
            yield _sse_event(
                "done",
                {
                    "id": job_id,
                    "status": final["status"],
                    "hardening_index": final["hardening_index"],
                    "error": final["error"],
                },
            )
            return
        if time.time() >= deadline:
            yield _sse_event("timeout", {"id": job_id})
            return
        time.sleep(max(0.0, poll_seconds))


def _prom_number(value: float) -> str:
    """Render a finite number in Prometheus text format without noise."""
    rendered = f"{float(value):.6f}".rstrip("0").rstrip(".")
    return rendered or "0"


def _prom_label(value: str) -> str:
    """Escape a Prometheus label value (backslash, quote, newline)."""
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def get_version_info() -> dict:
    """Scanner + API version metadata."""
    import platform

    from . import __version__

    return {
        "scanner": "Auditless",
        "version": __version__,
        "api_version": "1.0",
        "python": platform.python_version(),
        "features": [
            "ssh-scan",
            "port-scan",
            "profiles",
            "hardening-index",
            "formats-json-md-text",
            "rootkit-scan",
            "package-hygiene",
            "strict-host-key-checking",
        ],
    }


def list_profiles() -> list[dict]:
    """Discover scan profiles from conventional locations (names only)."""
    found: list[dict] = []
    seen: set[str] = set()

    def add(name: str, path: Path, source: str) -> None:
        key = str(path)
        if key not in seen:
            seen.add(key)
            found.append({"name": name, "path": key, "source": source})

    try:
        from .config import get_config_dirs, get_default_profile_paths
    except ImportError:
        return found

    for profiles_dir in [Path.cwd() / "profiles"] + [
        config_dir / "profiles" for config_dir in get_config_dirs()
    ]:
        if profiles_dir.is_dir():
            for candidate in sorted(profiles_dir.glob("*.yaml")) + sorted(
                profiles_dir.glob("*.yml")
            ):
                add(candidate.stem, candidate, "profiles-dir")
    for candidate in get_default_profile_paths():
        if candidate.exists():
            add(candidate.stem, candidate, "auto")
    return found


def render_report_dict(report: dict, fmt: str) -> tuple[str | bytes, str]:
    """Re-render a stored report dict in json/md/text/html/pdf (no job needed)."""
    if fmt not in ("json", "md", "text", "html", "pdf"):
        raise ValueError(f"unknown format {fmt!r}: use json, md, text, html or pdf")
    if fmt == "json":
        return json.dumps(report, indent=2), "application/json"
    if fmt == "html":
        from .html_report import render_html_report

        return render_html_report(report), "text/html; charset=utf-8"
    if fmt == "pdf":
        from .pdf_report import render_pdf_report

        return render_pdf_report(report), "application/pdf"

    from .checks import CheckResult, DetailedSecurityInfo, SystemInfo
    from .report import render_report, render_report_text
    from .scanner import PortStatus

    system = report.get("system", {})
    info = SystemInfo(
        hostname=system.get("hostname", ""),
        os=system.get("os", ""),
        kernel=system.get("kernel", ""),
        uptime=system.get("uptime", ""),
        users=system.get("logged_in_users", ""),
    )
    checks = [
        CheckResult(
            category=c.get("category", ""),
            item=c.get("item", ""),
            status=c.get("status", ""),
            details=c.get("details", ""),
            recommendation=c.get("recommendation", ""),
            test_id=c.get("test_id", ""),
        )
        for c in report.get("checks", [])
    ]
    ports = [
        PortStatus(
            port=p.get("port", 0),
            open=True,
            reason=p.get("reason", ""),
            banner=p.get("banner"),
            service=p.get("service"),
            version=p.get("version"),
        )
        for p in report.get("ports", {}).get("open_ports", [])
    ]
    findings = report.get("detailed_findings") or {}
    detailed = DetailedSecurityInfo(
        **{
            f.name: findings.get(f.name, "")
            for f in dataclasses.fields(DetailedSecurityInfo)
            if f.name not in ("rootkit_scan", "unused_packages")
        },
        rootkit_scan=findings.get("rootkit_scan"),
        unused_packages=findings.get("unused_packages"),
    )
    if fmt == "md":
        return (
            render_report(info, checks, ports, detailed),
            "text/markdown; charset=utf-8",
        )
    return (
        render_report_text(info, checks, ports, detailed),
        "text/plain; charset=utf-8",
    )


def render_saved_report(job: ScanJob, fmt: str) -> tuple[str | bytes, str]:
    """Re-render a finished in-memory job in json/md/text/html/pdf.

    Raises:
        ValueError: If the format is unknown.
        RuntimeError: If the scan is not finished successfully.
    """
    if job.status != "done" or not job.report:
        raise RuntimeError("scan is not complete")
    return render_report_dict(job.report, fmt)


INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auditless &mdash; Linux Security Scanner</title>
<link rel="icon" href="data:,">
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--txt:#e6edf3;--dim:#8b949e;
--grn:#3fb950;--yel:#d29922;--red:#f85149;--acc:#58a6ff;
--surface:#0d1117;--heat:#11161d}
:root[data-theme="light"]{--bg:#f6f8fa;--panel:#fff;--line:#d0d7de;--txt:#1f2328;
--dim:#57606a;--grn:#1a7f37;--yel:#9a6700;--red:#cf222e;--acc:#0969da;
--surface:#fff;--heat:#f6f8fa}
*{box-sizing:border-box}body{background:var(--bg);color:var(--txt);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0;padding:24px}
.wrap{max-width:1080px;margin:0 auto}h1{font-size:22px;margin:0 0 4px}
.sub{color:var(--dim);font-size:13px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;
padding:16px;margin-bottom:16px}
label{font-size:12px;color:var(--dim);display:block;margin:8px 0 4px}
input,select{background:var(--surface);border:1px solid var(--line);color:var(--txt);
border-radius:6px;padding:8px;width:100%}
.row{display:grid;grid-template-columns:1fr 1fr 1fr 120px;gap:12px}
.opts{display:flex;gap:16px;margin-top:10px;font-size:13px;color:var(--dim)}
.opts label{display:inline;margin:0}.opts input{width:auto}
button{background:#1f6feb;border:0;color:#fff;border-radius:6px;padding:10px 18px;
font-size:14px;cursor:pointer;margin-top:12px}
button:disabled{opacity:.5;cursor:default}
.score{font-size:44px;font-weight:700}.chips{display:flex;gap:10px;flex-wrap:wrap}
.chip{border:1px solid var(--line);border-radius:6px;padding:6px 12px;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600}.pass{color:var(--grn)}.warn{color:var(--yel)}
.fail{color:var(--red)}.toolbar{display:flex;gap:10px;margin:10px 0}
.toolbar input,.toolbar select{width:auto;flex:1}
.hist{font-size:13px;color:var(--dim)}.hist a{color:var(--acc);cursor:pointer}
.err{color:var(--red)}.note{font-size:12px;color:var(--dim);margin-top:8px}
.logbox{margin-top:8px}
.logbox summary{cursor:pointer;color:var(--dim);font-size:12px}
.logbox pre{margin:6px 0 0;background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:8px;max-height:280px;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:12px;color:var(--txt)}
.heatmap{position:relative;height:420px;background:var(--surface);border:1px solid var(--line);
border-radius:6px;overflow:hidden}
.hmgroup{position:absolute;border:1px solid var(--line);border-radius:4px;
background:var(--heat);overflow:hidden}
.hmname{position:absolute;top:0;left:0;right:0;height:18px;font-size:11px;
color:var(--dim);padding:2px 6px;background:var(--panel);white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.hmtile{position:absolute;border:1px solid var(--surface);border-radius:3px;cursor:pointer;
overflow:hidden;padding:3px;color:#fff;font-size:11px;line-height:1.15}
.hmtile:hover{filter:brightness(1.3);z-index:2}
.hmlabel{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.hmsub{color:rgba(255,255,255,.78);font-size:10px;white-space:nowrap;
overflow:hidden;text-overflow:ellipsis}
.hmempty{position:absolute;inset:0;display:flex;align-items:center;
justify-content:center;color:var(--dim)}
.skip{position:absolute;left:-9999px;top:0;z-index:100;background:var(--acc);
color:#fff;padding:8px 12px;border-radius:0 0 6px 0;text-decoration:none}
.skip:focus{left:0}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;
overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible,
textarea:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--acc);
outline-offset:2px}
@media (max-width:720px){
 body{padding:12px}
 .row{grid-template-columns:1fr!important}
 .card{overflow-x:auto}
 .toolbar{flex-wrap:wrap}
 .toolbar input,.toolbar select{min-width:0;flex:1 1 100%}
 .toolbar button{flex:1 1 auto}
 button{min-height:44px}
 input,select,textarea{font-size:16px}
 .score{font-size:36px}
 .heatmap{height:320px}
}
@media print{
 body{background:#fff;color:#000;padding:0}
 .skip{display:none!important}
 body>.wrap>*:not(#result){display:none!important}
 .wrap{max-width:none;margin:0}
 #result .card{background:#fff;border-color:#bbb;break-inside:avoid}
 #result button,#result .toolbar,#result input,#result select{display:none!important}
 th,td{color:#000;border-bottom:1px solid #bbb}
 thead{display:table-header-group}tr{break-inside:avoid}
 a{color:#000;text-decoration:none}
}
</style>
</head>
<body>
<a class="skip" href="#main">Skip to main content</a>
<main id="main" class="wrap" tabindex="-1">
<header>
<h1>Auditless</h1>
<div class="sub">Agentless Linux security scanner &mdash; hardening index, checks &amp; remediation &mdash; <a style="color:var(--acc)" href="/docs">API reference (Swagger)</a>
<button id="themeBtn" style="margin:0;padding:4px 10px;font-size:12px" onclick="toggleTheme()" aria-label="Switch to light theme">Light mode</button></div>
</header>
<div class="card" id="tokbar" style="display:none;border-color:var(--yel)">
<h3 style="margin-top:0">API token required</h3>
<div class="toolbar"><input id="tokinput" type="password" placeholder="paste bearer token" aria-label="API token"></div>
<div class="toolbar"><button style="margin:0" onclick="saveTok()">Save for this tab</button>
<button style="margin:0" onclick="clearTok()">Clear</button></div>
<div class="note">Set <code>AUDITLESS_TOKEN</code> on the server. The token lives in
session storage only &mdash; never persisted.</div>
</div>
<div class="card">
<h3 style="margin-top:0">Search <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; hosts, reports, check IDs &amp; CVEs (Ctrl+K)</span></h3>
<div class="toolbar"><input id="searchq" placeholder="web-01, FIRE-4512, CVE-2024-&hellip;" oninput="runSearch()" aria-label="Search hosts, reports, checks and CVEs"></div>
<div id="searchres" class="hist" aria-live="polite">type a hostname, test ID or CVE to search saved data</div>
</div>
<div class="card">
<h3 style="margin-top:0">New scan</h3>
<div style="margin-bottom:8px"><label for="hostsel">Saved host (optional &mdash; overrides manual fields)</label><select id="hostsel" onchange="hostPick()"><option value="">manual entry</option></select></div>
<div class="row">
<div><label for="host">Hostname / IP</label><input id="host" placeholder="192.168.1.100"></div>
<div><label for="user">SSH username</label><input id="user" placeholder="admin"></div>
<div><label for="pass">SSH password</label><input id="pass" type="password" placeholder="required"></div>
<div><label for="port">SSH port</label><input id="port" value="22"></div>
</div>
<div style="margin-bottom:8px"><label for="net">Network range (optional &mdash; scans every host with the port above open)</label>
<input id="net" placeholder="192.168.1.0/24 or 192.168.1.10-20" style="max-width:420px"></div>
<div class="opts">
<label><input type="checkbox" id="strict"> strict host-key checking</label>
<label><input type="checkbox" id="rootkit"> rkhunter scan</label>
<label><input type="checkbox" id="hygiene"> package hygiene</label>
</div>
<button id="go" onclick="startScan()">Run scan</button>
<div class="note">A range probes each address for open SSH first, then scans only responsive hosts
(up to 256 addresses; CIDR, hyphen range or single IP). Password stays in server memory for the
run only &mdash; never stored or logged. Binds to localhost; do not expose without auth + TLS.</div>
<div id="status" style="margin-top:10px" role="status" aria-live="polite"></div>
</div>
<div class="card"><h3 style="margin-top:0">Recent scans (this session)</h3><div id="hist" class="hist">loading&hellip;</div></div>
<div class="card"><h3 style="margin-top:0">API tokens</h3>
<div class="toolbar"><input id="tokname" placeholder="token name (e.g. ci-pipe)" aria-label="Token name"></div>
<button style="margin:0" onclick="addToken()">Create token</button>
<div id="tokout" class="hist" style="margin-top:8px"></div>
<div id="toks" class="hist" style="margin-top:8px">loading&hellip;</div></div>
<div class="card"><h3 style="margin-top:0">Audit trail</h3>
<div class="toolbar"><button style="margin:0" onclick="loadAudit()">Refresh</button>
<button style="margin:0" onclick="verifyAudit()">Verify chain</button></div>
<div id="audstat" class="hist"></div><div id="audit" class="hist">loading&hellip;</div></div>
<div class="card"><h3 style="margin-top:0">Fleet overview</h3>
<div class="toolbar"><button style="margin:0" onclick="loadFleet()">Refresh</button>
<button style="margin:0" onclick="loadFleet(true)">Check health</button>
<button style="margin:0" onclick="scanFleet()">Scan all (parallel)</button></div>
<div id="fleet" class="hist">loading&hellip;</div>
<div id="trend"></div>
<div class="toolbar"><select id="compfw" aria-label="Fleet compliance framework"><option value="auto">framework: auto</option><option value="cis-ubuntu22">CIS Ubuntu 22.04</option><option value="cis-ubuntu24">CIS Ubuntu 24.04</option><option value="cis-debian12">CIS Debian 12</option><option value="cis-debian13">CIS Debian 13</option><option value="cis-rhel9">CIS RHEL 9</option><option value="cis-rocky9">CIS Rocky 9</option><option value="cis-almalinux9">CIS AlmaLinux 9</option><option value="pci-dss4">PCI-DSS 4.0</option><option value="iso27001">ISO/IEC 27001:2022</option><option value="hipaa">HIPAA Technical Safeguards</option></select></div>
</div>
<div class="card"><h3 style="margin-top:0">Remediation metrics <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; MTTR &amp; fix success rate</span></h3>
<div class="toolbar"><button style="margin:0" onclick="loadRemediationMetrics()">Refresh</button></div>
<div id="remmetrics" class="hist">loading&hellip;</div>
</div>
<div class="card"><h3 style="margin-top:0">Remediation history <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; per host, before/after index</span></h3>
<div class="toolbar"><select id="rhhost" onchange="loadRemediationHistory()" aria-label="Remediation history host"></select>
<button style="margin:0" onclick="loadRemediationHistory()">Refresh</button></div>
<div id="remhist" class="hist">select a host to see remediation history</div>
</div>
<div class="card"><h3 style="margin-top:0">Compliance coverage <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; mapped vs extended checks</span></h3>
<div class="toolbar"><select id="covfw" onchange="loadCoverage()" aria-label="Compliance coverage framework"><option value="cis-ubuntu22">CIS Ubuntu 22.04</option><option value="cis-ubuntu24">CIS Ubuntu 24.04</option><option value="cis-debian12">CIS Debian 12</option><option value="cis-debian13">CIS Debian 13</option><option value="cis-rhel9">CIS RHEL 9</option><option value="cis-rocky9">CIS Rocky 9</option><option value="cis-almalinux9">CIS AlmaLinux 9</option><option value="pci-dss4">PCI-DSS 4.0</option><option value="iso27001">ISO/IEC 27001:2022</option><option value="hipaa">HIPAA Technical Safeguards</option></select>
<button style="margin:0" onclick="loadCoverage()">Refresh</button></div>
<div id="covsum" class="hist">loading&hellip;</div>
<div id="covunmapped" class="hist"></div>
</div>
<div class="card"><h3 style="margin-top:0">Compliance trend <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; score over time, section deltas</span></h3>
<div class="toolbar"><select id="cthost" onchange="loadComplianceTrend()" aria-label="Compliance trend host"></select>
<select id="ctfw" onchange="loadComplianceTrend()" aria-label="Compliance trend framework"><option value="auto">framework: auto</option><option value="cis-ubuntu22">CIS Ubuntu 22.04</option><option value="cis-ubuntu24">CIS Ubuntu 24.04</option><option value="cis-debian12">CIS Debian 12</option><option value="cis-debian13">CIS Debian 13</option><option value="cis-rhel9">CIS RHEL 9</option><option value="cis-rocky9">CIS Rocky 9</option><option value="cis-almalinux9">CIS AlmaLinux 9</option><option value="pci-dss4">PCI-DSS 4.0</option><option value="hipaa">HIPAA Technical Safeguards</option></select>
<button style="margin:0" onclick="loadComplianceTrend()">Refresh</button></div>
<div id="ctsum" class="hist">select a host &mdash; add one under Saved hosts below to track compliance over time</div>
<div id="ctdelta" class="hist"></div>
<div id="ctpoints" class="hist"></div>
</div>
<div class="card"><h3 style="margin-top:0">Compliance waivers <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; risk-accepted controls with expiry &amp; approver</span></h3>
<div class="row" style="grid-template-columns:1fr 1fr 1fr 1fr">
<div><label for="wvhost">Host</label><select id="wvhost" onchange="loadWaivers()"></select></div>
<div><label for="wvfw">Framework</label><select id="wvfw" onchange="loadWaivers()"><option value="cis-ubuntu22">CIS Ubuntu 22.04</option><option value="cis-ubuntu24">CIS Ubuntu 24.04</option><option value="cis-debian12">CIS Debian 12</option><option value="cis-debian13">CIS Debian 13</option><option value="cis-rhel9">CIS RHEL 9</option><option value="cis-rocky9">CIS Rocky 9</option><option value="cis-almalinux9">CIS AlmaLinux 9</option><option value="pci-dss4">PCI-DSS 4.0</option><option value="iso27001">ISO/IEC 27001:2022</option><option value="hipaa">HIPAA Technical Safeguards</option></select></div>
<div><label for="wvcontrol">Control</label><input id="wvcontrol" placeholder="5.2"></div>
<div><label for="wvapprover">Approver</label><input id="wvapprover" placeholder="security-lead"></div>
</div>
<div class="row" style="grid-template-columns:2fr 1fr 200px">
<div><label for="wvreason">Reason</label><input id="wvreason" placeholder="Compensating control in place"></div>
<div><label for="wvstatus">Show</label><select id="wvstatus" onchange="loadWaivers()"><option value="all">all</option><option value="active">active only</option></select></div>
<div><label for="wvexpires">Expires (local time)</label><input id="wvexpires" type="datetime-local"></div>
</div>
<div class="toolbar"><button style="margin:0" onclick="createWaiver()">Create waiver</button>
<button style="margin:0" onclick="loadWaivers()">Refresh</button></div>
<div class="note">Waived controls keep their original verdict but are excluded from score denominators until expiry or revocation; creation and revocation are recorded in the audit trail with the approver.</div>
<div id="wvlist" class="hist">add a saved host and scan it before waiving a failing control</div>
</div>
<div class="card"><h3 style="margin-top:0">Heatmap <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; hosts / issues at a glance</span></h3>
<div class="toolbar">
<select id="hmmode" onchange="loadHeatmap()" style="max-width:180px" aria-label="Heatmap mode"><option value="host">by host</option><option value="issue">by issue</option></select>
<button style="margin:0" onclick="loadHeatmap()">Refresh</button>
</div>
<div id="hmlegend" class="note"></div>
<div id="heatmap" class="heatmap"><div class="hmempty">loading&hellip;</div></div>
<div id="heatdetail" class="hist" style="margin-top:8px"></div>
</div>
<div class="card"><h3 style="margin-top:0">Scan schedules</h3>
<div class="row" style="grid-template-columns:1fr 1fr 140px 120px">
<div><label for="schedhost">Host</label><select id="schedhost"></select></div>
<div><label for="schedname">Name</label><input id="schedname" placeholder="nightly"></div>
<div><label for="schedcron">Cron</label><input id="schedcron" value="0 3 * * *"></div>
<div><label for="schednotify">Notify</label><select id="schednotify"><option value="regression">regression</option><option value="threshold">threshold</option><option value="always">always</option><option value="never">never</option><option value="digest">digest (daily summary)</option></select></div>
</div>
<div class="row" style="grid-template-columns:1fr 120px">
<div><label for="schedhook">Webhook URL (optional, stored server-side, never shown)</label><input id="schedhook" placeholder="https://hooks.example.com/..."></div>
<div><label for="schedmin">Min index</label><input id="schedmin" placeholder="70"></div>
</div>
<button onclick="addSched()">Add schedule</button>
<div id="scheds" class="hist" style="margin-top:10px">loading&hellip;</div>
</div>
<div class="card"><h3 style="margin-top:0">Compare reports <span style="color:var(--dim);font-size:12px;font-weight:400">&mdash; pick any two runs for a host</span></h3>
<div class="row" style="grid-template-columns:1fr 1fr 1fr 130px">
<div><label for="cmpHost">Host</label><select id="cmpHost" onchange="loadCompareReports()"><option value="">all saved reports</option></select></div>
<div><label for="cmpA">Baseline (A)</label><select id="cmpA"></select></div>
<div><label for="cmpB">Current (B)</label><select id="cmpB"></select></div>
<div><label>&nbsp;</label><button id="cmpGo" style="margin:0" onclick="runDiff()" disabled>Compare</button></div>
</div>
<div class="note">Checks are matched by test ID; the newest 200 reports for the selected host are listed. The A/B shortcuts in Saved reports prefill these selectors.</div>
<div class="toolbar"><button style="margin:0" onclick="loadCompareHosts()">Refresh list</button></div>
<div id="cmpstat" class="hist" aria-live="polite"></div><div id="cmpout"></div></div>
<div class="card"><h3 style="margin-top:0">Saved reports (persisted)</h3>
<div class="row" style="grid-template-columns:1fr 150px 150px 150px 140px">
<div><label for="repq">Host contains</label><input id="repq" placeholder="web-01" onchange="loadReports()"></div>
<div><label for="repstatus">Status</label><select id="repstatus" onchange="loadReports()"><option value="">any</option><option value="done">done</option><option value="error">error</option></select></div>
<div><label for="repsince">Since (UTC date)</label><input id="repsince" type="date" onchange="loadReports()"></div>
<div><label for="repuntil">Until (UTC date)</label><input id="repuntil" type="date" onchange="loadReports()"></div>
<div><label>&nbsp;</label><button style="margin:0" onclick="copyReportView()">Copy view link</button></div>
</div>
<div class="toolbar"><button style="margin:0" onclick="loadReports()">Refresh</button><span class="note">Filters sync to the URL; copy it to share this view.</span></div>
<div id="reps" class="hist">loading&hellip;</div><div id="diff"></div></div>
<div class="card"><h3 style="margin-top:0">Saved hosts</h3>
<div class="row" style="grid-template-columns:1fr 1fr 1fr 100px 110px">
<div><label for="hname">Name</label><input id="hname" placeholder="prod-web-01"></div>
<div><label for="hhost">Hostname / IP</label><input id="hhost" placeholder="192.168.1.100"></div>
<div><label for="huser">SSH username</label><input id="huser" placeholder="admin"></div>
<div><label for="hport">Port</label><input id="hport" value="22"></div>
<div><label for="hauth">Auth</label><select id="hauth"><option value="password">password</option><option value="key">key</option></select></div>
</div>
<button onclick="addHost()">Add host</button>
<div id="hosts" class="hist" style="margin-top:10px">loading&hellip;</div>
<div style="margin-top:14px"><label for="hostimp">Bulk import (CSV, TSV, or JSON)</label>
<textarea id="hostimp" rows="5" style="width:100%;background:#0d1117;border:1px solid var(--line);color:var(--txt);border-radius:6px" placeholder="name,hostname,username,port,auth&#10;web-01,192.0.2.10,admin,22,key"></textarea>
<div class="toolbar">
<select id="hostfmt" aria-label="Inventory format"><option value="csv">CSV / TSV</option><option value="json">JSON</option></select>
<button style="margin:0" onclick="importHosts()">Import</button>
<button style="margin:0" onclick="exportHosts('csv')">Export CSV</button>
<button style="margin:0" onclick="exportHosts('json')">Export JSON</button>
</div>
<div class="note">Header: name, hostname, username, port, auth. Invalid rows are listed and skipped; valid rows still import. The same hostname and username updates the saved host. Passwords and private keys are rejected.</div>
<div id="hostimpstat" class="hist" aria-live="polite"></div></div>
<div style="margin-top:10px"><label for="keytext">Private key for selected host (write-only, stored 0600, never readable back)</label>
<div class="toolbar"><select id="keyhost" aria-label="Host for private key"></select></div>
<textarea id="keytext" rows="4" style="width:100%;background:#0d1117;border:1px solid var(--line);color:var(--txt);border-radius:6px" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
<div class="toolbar"><button style="margin:0" onclick="putKey()">Save key</button>
<button style="margin:0" onclick="delKey()">Delete key</button></div></div>
</div>
<div id="result" aria-live="polite"></div>
</main>
<script>
let cur=null,timer=null,scanES=null,rangeTimer=null,rangeJobs=[],rangeReports={},rangeSummary="";
let TOK=sessionStorage.getItem("auditless_tok")||"";
const THEME_KEY="auditless_theme";
function applyTheme(mode){document.documentElement.dataset.theme=mode;
 const b=document.getElementById("themeBtn");const light=mode==="light";
 if(b){b.textContent=light?"Dark mode":"Light mode";
 b.setAttribute("aria-label",light?"Switch to dark theme":"Switch to light theme")}}
function toggleTheme(){const next=document.documentElement.dataset.theme==="light"?"dark":"light";
 applyTheme(next);try{localStorage.setItem(THEME_KEY,next)}catch(e){}}
function initTheme(){let saved=null;try{saved=localStorage.getItem(THEME_KEY)}catch(e){}
 const pref=window.matchMedia&&window.matchMedia("(prefers-color-scheme: light)").matches?"light":"dark";
 applyTheme(saved==="light"||saved==="dark"?saved:pref)}
function printReport(){if(!window._rep)return;window.print()}
async function api(p,o){o=o||{};o.headers=Object.assign({},o.headers||{});
 if(TOK)o.headers["Authorization"]="Bearer "+TOK;
 const r=await fetch(p,o);let j=null;
 try{j=await r.json()}catch(e){j={detail:r.status}}
 if(r.status===401){tokbar(true);throw new Error("API token required")}
 if(!r.ok)throw new Error((j&&(j.detail||j.error))||r.status);return j}
function tokbar(show){document.getElementById("tokbar").style.display=show?"block":"none"}
function saveTok(){TOK=tokinput.value;sessionStorage.setItem("auditless_tok",TOK);
 tokbar(false);loadHosts();loadReports();loadHist()}
function clearTok(){TOK="";sessionStorage.removeItem("auditless_tok");tokinput.value=""}
async function startScan(){
 clearInterval(rangeTimer);
 const net=document.getElementById("net").value.trim();
 if(net){await startRangeScan(net);return}
 const hs=hostsel.value;
 const b=hs?{host_id:hs}:{hostname:host.value,username:user.value,
  port:parseInt(port.value||"22",10)};
 if(pass.value)b.password=pass.value;
 if(!hs)b.port=parseInt(port.value||"22",10);
 Object.assign(b,{strict_host_key_checking:strict.checked,
  enable_rootkit_scan:rootkit.checked,check_package_hygiene:hygiene.checked});
 pass.value="";status("starting&hellip;");
 try{const j=await api("/api/scans",{method:"POST",
  headers:{"Content-Type":"application/json"},body:JSON.stringify(b)});
  cur=j.id;go.disabled=true;status(esc(j.progress||"queued")+"&hellip;", j.log||"", true);poll();}
 catch(e){status('<span class="err">'+esc(e.message)+"</span>")}}
async function startRangeScan(net){
 clearInterval(timer);
 const b={network:net,username:user.value,
  port:parseInt(port.value||"22",10),
  strict_host_key_checking:strict.checked,
  enable_rootkit_scan:rootkit.checked,check_package_hygiene:hygiene.checked};
 if(pass.value)b.password=pass.value;
 pass.value="";go.disabled=true;
 status("probing "+esc(net)+"&hellip;");
 try{
  const j=await api("/api/scans/range",{method:"POST",
   headers:{"Content-Type":"application/json"},body:JSON.stringify(b)});
  rangeJobs=j.jobs||[];rangeReports={};
  if(!rangeJobs.length){
   status("no hosts with SSH open in "+esc(net));
   go.disabled=false;loadHist();return}
  rangeSummary="probed "+j.candidates+" addresses &mdash; "+j.discovered+
   " with SSH open, "+rangeJobs.length+" scans launched";
  status(rangeSummary);
  renderRangeTable();pollRange();
 }catch(e){go.disabled=false;status('<span class="err">'+esc(e.message)+"</span>")}}
function renderRangeTable(){
 document.getElementById("status").innerHTML=
  "<div style='margin-bottom:8px'>"+rangeSummary+"</div>"+
  "<table><tr><th>Host</th><th>Status</th><th>Index</th><th></th></tr>"+
  rangeJobs.map((x,i)=>`<tr id="rj${i}"><td>${esc(x.host)}</td>`+
   `<td>queued</td><td>&ndash;</td><td><a onclick="showRangeLog(${i})">log</a></td></tr>`).join("")+"</table>"+
  "<div id='rangelog'></div>"}
async function pollRange(){
 clearInterval(rangeTimer);
 rangeTimer=setInterval(async()=>{
  const pending=rangeJobs.map((x,i)=>({x,i})).filter(({x})=>!x._done);
  if(!pending.length){
   clearInterval(rangeTimer);go.disabled=false;loadHist();return}
  await Promise.all(pending.map(async({x,i})=>{
   try{
    const j=await api("/api/scans/"+x.job_id);
    const row=document.getElementById("rj"+i);if(!row)return;
    const cells=row.children;
    cells[1].textContent=j.progress||j.status;
    x._last=j;
    if(j.status==="done"){
     x._done=true;rangeReports[x.job_id]=j.report;
     cells[1].textContent="done";
     const s=(j.report&&j.report.summary)||{};
     cells[2].textContent=s.hardening_index??"\u2013";
     cells[3].innerHTML='<a onclick="showRangeReport(\\''+esc(x.job_id)+'\\')">view</a> <a onclick="showRangeLog('+i+')">log</a>';
    }else if(j.status==="error"){
     x._done=true;cells[1].innerHTML='<span class="err">'+esc(j.error||"failed")+"</span>";
     cells[3].innerHTML='<a onclick="showRangeLog('+i+')">log</a>';
    }else{
     cells[3].innerHTML='<a onclick="showRangeLog('+i+')">log</a>';
    }
   }catch(e){/* transient poll error: retry next tick */}
  }));
 },1500)}
function showRangeReport(id){const r=rangeReports[id];if(r)render(r)}
async function showRangeLog(i){
 const x=rangeJobs[i];if(!x)return;
 try{
  const j=x._last||await api("/api/scans/"+x.job_id);
  x._last=j;
  const box=document.getElementById("rangelog");
  box.innerHTML="<h4 style='margin:8px 0 4px'>"+esc(x.host)+" session output</h4>"+renderLog(j.log||"(no output yet)", true);
 }catch(e){document.getElementById("rangelog").innerHTML='<span class="err">'+esc(e.message)+"</span>"}
}
function hostPick(){const d=!!hostsel.value;
 [host,user,port].forEach(i=>i.disabled=d)}
function poll(){
 if(scanES){scanES.close();scanES=null}
 clearInterval(timer);
 if(!window.EventSource){pollFallback();return}
 const q=TOK?"?token="+encodeURIComponent(TOK):"";
 scanES=new EventSource("/api/scans/"+cur+"/events"+q);
 scanES.addEventListener("status",e=>{const j=JSON.parse(e.data);
  status(esc(j.progress||j.status)+"&hellip;", j.log||"", true)});
 scanES.addEventListener("done",async e=>{const j=JSON.parse(e.data);
  if(scanES){scanES.close();scanES=null}
  go.disabled=false;
  if(j.status==="done"){
   try{const full=await api("/api/scans/"+j.id);
    status("done", full.log||"", false);render(full.report)}
   catch(err){status('<span class="err">'+esc(err.message)+"</span>")}
  }else{status('<span class="err">'+esc(j.error||"failed")+"</span>", "", true)}
  loadHist();});
 scanES.onerror=()=>{const wasOpen=!!scanES;if(scanES){scanES.close();scanES=null}
  if(wasOpen)pollFallback()};
}
function pollFallback(){
 clearInterval(timer);
 timer=setInterval(async()=>{
  try{const j=await api("/api/scans/"+cur);
   if(j.status==="running"||j.status==="queued"){status(esc(j.progress||j.status)+"&hellip;", j.log||"", true);return}
   clearInterval(timer);go.disabled=false;
   if(j.status==="done"){status("done", j.log||"", false);render(j.report)}else{status('<span class="err">'+esc(j.error||"failed")+"</span>", j.log||"", true)}
   loadHist();
  }catch(e){clearInterval(timer);go.disabled=false;status('<span class="err">'+esc(e.message)+"</span>")}
 },1200)}
function renderLog(log, open){
 if(!log)return"";
 const attr=open?" open":"";
 return `<details class="logbox"${attr}><summary>Session output</summary><pre>${esc(log)}</pre></details>`;
}
function status(h, log, open){
 document.getElementById("status").innerHTML=h+(log?renderLog(log, open):"");
}
function esc(s){return String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
function lvl(i){return i>=90?"pass":i>=75?"pass":i>=60?"warn":"fail"}
async function loadHist(){
 try{const h=await api("/api/scans");
  document.getElementById("hist").innerHTML=h.length?h.map(j=>
   `<div><a onclick="show('${j.id}')">${esc(j.hostname)}</a> &mdash; ${j.status}`+
   (j.hardening_index!=null?` &mdash; <b>${j.hardening_index}/100</b>`:"")+
   (j.error?` &mdash; <span class="err">${esc(j.error.slice(0,80))}</span>`:"")+"</div>").join("")
  :"no scans yet &mdash; start one with the New scan form above";}
 catch(e){document.getElementById("hist").textContent="unavailable"}}
async function show(id){cur=id;const j=await api("/api/scans/"+id);
 if(j.status==="done"){status("done", j.log||"", false);render(j.report);}
 else if(j.status==="error"){status('<span class="err">'+esc(j.error||"failed")+"</span>", j.log||"", true)}
 else status(esc(j.progress||j.status)+"&hellip;", j.log||"", true)}
let cmpData=[];
function cmpLabel(x){const when=x.finished_at||x.created_at;
 const ts=when?new Date(when*1000).toLocaleString():"unknown time";
 return (x.hostname||"?")+" \u2014 "+ts+" \u2014 "+(x.hardening_index??"?")+"/100"}
async function loadCompareHosts(){
 try{const h=await api("/api/hosts");
  const sel=document.getElementById("cmpHost");
  const cur=sel.value;
  sel.innerHTML='<option value="">all saved reports</option>'+
   h.map(x=>`<option value="${esc(x.id)}">${esc(x.name)} (${esc(x.hostname)})</option>`).join("");
  if([...sel.options].some(o=>o.value===cur))sel.value=cur;
 }catch(e){document.getElementById("cmpstat").textContent="hosts unavailable"}
 await loadCompareReports()}
async function loadCompareReports(){
 const host=document.getElementById("cmpHost").value;
 const a=document.getElementById("cmpA"),b=document.getElementById("cmpB");
 const prevA=a.value,prevB=b.value;
 try{
  const q=host?"&host_id="+encodeURIComponent(host):"";
  cmpData=await api("/api/reports?limit=200"+q);
 }catch(e){cmpData=[]}
 const opts=cmpData.map(x=>`<option value="${esc(x.id)}">${esc(cmpLabel(x))}</option>`).join("");
 a.innerHTML=opts;b.innerHTML=opts;
 const ids=cmpData.map(x=>x.id);
 a.value=ids.includes(prevA)?prevA:(ids.length>1?ids[1]:(ids[0]||""));
 b.value=ids.includes(prevB)?prevB:(ids[0]||"");
 document.getElementById("cmpGo").disabled=cmpData.length<2;
 const stat=document.getElementById("cmpstat");
 if(!cmpData.length){stat.textContent="no saved reports for this selection \u2014 run a scan to create two runs to compare";
  document.getElementById("cmpout").innerHTML=""}
 else if(cmpData.length===1){stat.textContent="one report \u2014 scan again to compare";
  document.getElementById("cmpout").innerHTML=""}
 else stat.textContent=cmpData.length+" reports available"}
async function addCmpOption(sel,id){
 if([...sel.options].some(o=>o.value===id))return true;
 try{
  const r=await api("/api/reports/"+encodeURIComponent(id));
  const o=document.createElement("option");
  o.value=id;o.textContent=cmpLabel(r);sel.appendChild(o);return true;
 }catch(e){return false}}
async function loadHosts(){
 try{const h=await api("/api/hosts");
  hostsel.innerHTML='<option value="">manual entry</option>'+h.map(x=>
   `<option value="${x.id}">${esc(x.name)} (${esc(x.hostname)})${x.auth==="key"?" [key]":""}</option>`).join("");
  keyhost.innerHTML=h.map(x=>`<option value="${x.id}">${esc(x.name)}</option>`).join("");
  document.getElementById("hosts").innerHTML=h.length?h.map(x=>
   `<div>${esc(x.name)} &mdash; ${esc(x.username)}@${esc(x.hostname)}:${x.port}`+
   ` [${x.auth}${x.has_key?", key stored":""}] `+
   `<a onclick="scanHost('${x.id}')">scan</a> `+
   `<a onclick="delHost('${x.id}')">delete</a></div>`).join(""):"no saved hosts yet &mdash; add one above or import a CSV/JSON inventory";}
 catch(e){document.getElementById("hosts").textContent="unavailable"}}
async function addHost(){
 const b={name:hname.value,hostname:hhost.value,username:huser.value,
  port:parseInt(hport.value||"22",10),auth:hauth.value};
 try{await api("/api/hosts",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify(b)});
  hname.value=hhost.value=huser.value="";loadHosts();}
 catch(e){status('<span class="err">'+esc(e.message)+"</span>")}}
async function importHosts(){
 const text=document.getElementById("hostimp").value;
 const format=document.getElementById("hostfmt").value;
 const stat=document.getElementById("hostimpstat");
 stat.textContent="importing\u2026";
 try{
  const r=await api("/api/hosts/import",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({format:format,text:text})});
  const errs=(r.errors||[]).map(function(e){return "row "+e.row+": "+esc(e.detail)}).join("<br>");
  stat.innerHTML="created "+(r.created||[]).length+", updated "+(r.updated||[]).length+
   (errs?'<br><span class="err">'+errs+"</span>":"");
  loadHosts();loadFleet();
 }catch(e){stat.innerHTML='<span class="err">'+esc(e.message)+"</span>"}}
async function exportHosts(fmt){
 const stat=document.getElementById("hostimpstat");
 try{
  const o={headers:{}};
  if(TOK)o.headers.Authorization="Bearer "+TOK;
  const r=await fetch("/api/hosts/export?format="+encodeURIComponent(fmt),o);
  if(r.status===401){tokbar(true);throw new Error("API token required")}
  if(!r.ok){let j=null;try{j=await r.json()}catch(e){j=null}
   throw new Error((j&&j.detail)||("export failed ("+r.status+")"))}
  const blob=await r.blob();
  const a=document.createElement("a");
  a.href=URL.createObjectURL(blob);
  a.download=fmt==="csv"?"auditless-hosts.csv":"auditless-hosts.json";
  document.body.appendChild(a);a.click();a.remove();
  URL.revokeObjectURL(a.href);
  stat.textContent="downloaded "+a.download;
 }catch(e){stat.innerHTML='<span class="err">'+esc(e.message)+"</span>"}}
async function delHost(id){await api("/api/hosts/"+id,{method:"DELETE"});loadHosts()}
async function scanHost(id){hostsel.value=id;hostPick();window.scrollTo(0,0)}
async function putKey(){
 try{await api("/api/hosts/"+keyhost.value+"/key",{method:"PUT",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify({key:keytext.value})});
  keytext.value="";loadHosts();status("key stored (0600, never readable back)");}
 catch(e){status('<span class="err">'+esc(e.message)+"</span>")}}
async function delKey(){await api("/api/hosts/"+keyhost.value+"/key",{method:"DELETE"});loadHosts()}
async function scanFleet(){
 const pw=prompt("SSH/sudo password for password-auth hosts (empty if all key auth):","")||"";
 const r=await api("/api/fleet/scan",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({password:pw})});
 status("launched "+r.jobs.length+" scans (bounded pool)");loadHist();}
async function loadTokens(){
 try{const t=await api("/api/tokens");
  document.getElementById("toks").innerHTML=t.length?t.map(x=>
   `<div>${esc(x.name)} &mdash; last used: ${x.last_used?new Date(x.last_used*1000).toLocaleString():"never"} `+
   `<a onclick="delToken('${x.id}')">revoke</a></div>`).join(""):"no named tokens yet &mdash; create one above for API or CI access";}
 catch(e){document.getElementById("toks").textContent="unavailable"}}
async function addToken(){
 const t=await api("/api/tokens",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({name:tokname.value})});
 document.getElementById("tokout").innerHTML=
  `<b>Copy now — shown exactly once:</b> <code>${esc(t.token)}</code>`;
 tokname.value="";loadTokens()}
async function delToken(id){await api("/api/tokens/"+id,{method:"DELETE"});loadTokens()}
async function loadAudit(){
 try{const a=await api("/api/audit?limit=50");
  document.getElementById("audit").innerHTML=a.length?a.map(x=>
   `<div>${new Date(x.ts*1000).toLocaleString()} &mdash; <b>${esc(x.actor)}</b> `+
   `${esc(x.action)} ${esc(x.target_type)}:${esc(x.target_id)} `+
   `<span style="color:var(--dim)">${esc((x.detail||"").slice(0,80))}</span></div>`).join(""):"no audit records yet &mdash; scans, host changes and token actions will appear here";}
 catch(e){document.getElementById("audit").textContent="unavailable"}}
async function verifyAudit(){
 const v=await api("/api/audit/verify");
 document.getElementById("audstat").innerHTML=v.ok?
  `<span class="pass">chain valid (${v.checked} records)</span>`:
  `<span class="err">BROKEN at record ${v.broken_at} (${v.checked} verified)</span>`}
async function loadFleet(force){
 try{const f=await api("/api/fleet");
  let h=[];try{h=await api("/api/fleet/health"+(force?"?refresh=1":""))}catch(e){}
  const health={};h.forEach(x=>health[x.host_id]=x);
  document.getElementById("fleet").innerHTML=f.length?("<table><tr><th>Host</th>"+
   "<th>Latest</th><th>Reports</th><th>Last seen</th><th>SSH</th><th></th></tr>"+f.map(x=>{
   const hh=health[x.host_id];
   const seen=hh&&hh.last_seen?new Date(hh.last_seen*1000).toLocaleString():"&ndash;";
   const state=!hh?'<span style="color:var(--dim)">unknown</span>':
    (`<span class="${hh.status==="online"?"pass":"err"}">${esc(hh.status)}</span>`+
     (hh.cached?' <span style="color:var(--dim)">(cached)</span>':""));
   return `<tr><td>${esc(x.name)}<br><span style="color:var(--dim)">${esc(x.hostname)}</span></td>`+
    `<td class="${lvl(x.latest_index||0)}"><b>${x.latest_index??"&ndash;"}</b></td>`+
    `<td>${x.total_reports}</td><td>${seen}</td><td>${state}</td>`+
    `<td><a onclick="showTrend('${x.host_id}','${esc(x.name)}')">trend</a></td></tr>`}).join("")+
   "</table>"):"no saved hosts yet &mdash; add one under Saved hosts below or run a manual scan";}
 catch(e){document.getElementById("fleet").textContent="unavailable"}}
async function loadRemediationMetrics(){
 const el=document.getElementById("remmetrics");
 try{const m=await api("/api/remediation/metrics");
  const rows=m.by_remediation||[];
  const t=m.totals||{};
  const active=rows.some(x=>(x.proposed||0)+(x.approved||0)+(x.applied||0)+
   (x.preflight_failed||0)+(x.verification_succeeded||0)+
   (x.verification_failed||0)+(x.verification_pending||0)>0);
  if(!active){el.innerHTML="no remediation activity yet &mdash; propose a fix from a saved report to start tracking MTTR and success rate";return}
  const pct=v=>v==null?"&ndash;":esc(String(v))+"%";
  const secs=v=>v==null?"&ndash;":esc(String(v))+"s";
  el.innerHTML=`<div><b>${esc(String(t.applied||0))}</b> applied &mdash; success rate: ${pct(t.success_rate)} &mdash; MTTR: ${secs(t.mttr_seconds)}</div>`+
   "<table><tr><th>Fix</th><th>Checks</th><th>Proposed</th><th>Applied</th>"+
   "<th>Preflight failed</th><th>Verified</th><th>Pending</th><th>Success</th><th>MTTR</th></tr>"+
   rows.map(x=>`<tr><td>${esc(x.title||x.remediation_id)}<br><span style="color:var(--dim)">${esc(x.remediation_id)}</span></td>`+
    `<td>${esc((x.test_ids||[]).join(", "))}</td>`+
    `<td>${esc(String(x.proposed||0))}</td><td>${esc(String(x.applied||0))}</td>`+
    `<td>${esc(String(x.preflight_failed||0))}</td>`+
    `<td>${esc(String(x.verification_succeeded||0))}/${esc(String((x.verification_succeeded||0)+(x.verification_failed||0)))}</td>`+
    `<td>${esc(String(x.verification_pending||0))}</td>`+
    `<td>${pct(x.success_rate)}</td><td>${secs(x.mttr_seconds)}</td></tr>`).join("")+
   "</table>";}
 catch(e){el.textContent="unavailable"}}
async function loadRemediationHistoryHosts(){
 const sel=document.getElementById("rhhost");
 if(!sel)return;
 const prev=sel.value;
 try{const hs=await api("/api/hosts");
  sel.innerHTML=hs.length?hs.map(h=>`<option value="${esc(h.id)}">${esc(h.name)} (${esc(h.hostname)})</option>`).join(""):"";
  if(hs.some(h=>h.id===prev))sel.value=prev;
  if(hs.length)loadRemediationHistory();
  else document.getElementById("remhist").textContent="no saved hosts yet \u2014 add one under Saved hosts below to track remediation history";}
 catch(e){document.getElementById("remhist").textContent="unavailable"}}
async function loadRemediationHistory(){
 const host=(document.getElementById("rhhost")||{}).value||"";
 const el=document.getElementById("remhist");
 if(!host){el.textContent="add a saved host to track remediation history";return}
 try{const h=await api("/api/hosts/"+encodeURIComponent(host)+"/remediation-history?limit=50");
  if(!h.length){el.textContent="no remediation history for this host \u2014 propose and apply a fix from a saved report";return}
  const when=x=>x.applied_at||x.preflight_failed_at||x.approved_at||x.proposed_at;
  const idx=v=>v==null?"&ndash;":esc(String(v));
  const delta=x=>x.delta==null?"":` <span class="${x.delta>=0?"pass":"err"}">(${x.delta>=0?"+":""}${esc(String(x.delta))})</span>`;
  el.innerHTML="<table><tr><th>Fix</th><th>When</th><th>By</th><th>Before</th><th>After</th><th>Status</th></tr>"+
   h.map(x=>`<tr><td>${esc(x.title||x.remediation_id)}<br><span style="color:var(--dim)">${esc(x.remediation_id)}</span></td>`+
    `<td>${when(x)?esc(new Date(when(x)*1000).toLocaleString()):"&ndash;"}</td>`+
    `<td>${esc(x.actor||"unknown")}</td><td>${idx(x.before_index)}</td>`+
    `<td>${idx(x.after_index)}${delta(x)}</td><td>${esc(x.status||"")}</td></tr>`).join("")+"</table>";}
 catch(e){el.textContent="unavailable"}}
async function loadCoverage(){
 const fw=(document.getElementById("covfw")||{}).value||"cis-ubuntu22";
 const sum=document.getElementById("covsum"),un=document.getElementById("covunmapped");
 try{const c=await api("/api/compliance/controls?framework="+encodeURIComponent(fw));
  const mapped=Object.keys(c.mapping||{}).length;
  const unmapped=Object.entries(c.unmapped||{}).sort((a,b)=>a[0].localeCompare(b[0]));
  const statement=c.coverage_statement?"<p class='hist'>"+esc(c.coverage_statement)+"</p>":"";
  sum.innerHTML=`<b>${esc(c.benchmark)}</b> &mdash; ${mapped} mapped test IDs, ${unmapped.length} extended (non-CIS) checks`+statement;
  un.innerHTML=unmapped.length?("<table><tr><th>Test ID</th><th>Why it is unmapped</th></tr>"+
   unmapped.map(([tid,why])=>`<tr><td><code>${esc(tid)}</code></td><td>${esc(why)}</td></tr>`).join("")+
   "</table>"):"<p class='hist'>no unmapped checks for this framework</p>";}
 catch(e){sum.textContent="unavailable";un.textContent=""}}
async function loadTrendHosts(){
 const sel=document.getElementById("cthost");
 if(!sel)return;
 try{const hs=await api("/api/hosts");
  sel.innerHTML=hs.length?hs.map(h=>`<option value="${esc(h.id)}">${esc(h.name)}</option>`).join(""):"";
  if(hs.length)loadComplianceTrend();else document.getElementById("ctsum").textContent="no saved hosts yet \u2014 add one under Saved hosts below to track compliance";}
 catch(e){document.getElementById("ctsum").textContent="unavailable"}}
async function loadComplianceTrend(){
 const host=(document.getElementById("cthost")||{}).value||"";
 const fw=(document.getElementById("ctfw")||{}).value||"auto";
 const sum=document.getElementById("ctsum"),delta=document.getElementById("ctdelta"),
  pts=document.getElementById("ctpoints");
 if(!host){sum.textContent="select a host \u2014 add one under Saved hosts below";delta.textContent="";pts.textContent="";return}
 try{const t=await api("/api/compliance/v1/hosts/"+encodeURIComponent(host)+
   "/trend?framework="+encodeURIComponent(fw)+"&limit=20");
  const p=t.points||[];
  if(!p.length){sum.textContent="no completed reports for this host \u2014 run a scan to start the trend";delta.textContent="";pts.textContent="";return}
  const last=p[p.length-1],d=t.delta||{};
  const overall=d.overall;
  const tag=overall==null?"":` <span class="${overall>=0?"pass":"err"}">${overall>=0?"+":""}${overall}</span>`;
  sum.innerHTML=`<b>${esc(last.framework)}</b> &mdash; ${p.length} report${p.length===1?"":"s"}, latest score ${last.overall_score??"&ndash;"}${tag}`;
  const titles=t.section_titles||{};
  const secs=Object.entries(d.sections||{}).sort((a,b)=>a[0].localeCompare(b[0]));
  delta.innerHTML=secs.length?("<table><tr><th>Section</th><th>Change</th></tr>"+
   secs.map(([k,v])=>`<tr><td>${esc(titles[k]||k)}</td>`+
    `<td class="${v==null?"":(v>=0?"pass":"err")}">${v==null?"&ndash;":(v>=0?"+":"")+v}</td></tr>`).join("")+
   "</table>"):"";
  pts.innerHTML="<table><tr><th>Report</th><th>When</th><th>Score</th></tr>"+
   p.slice().reverse().map(x=>`<tr><td><a onclick="viewReport('${esc(x.report_id||"")}');return false">${esc(x.report_id)}</a></td>`+
    `<td>${new Date((x.created_at||0)*1000).toLocaleString()}</td>`+
    `<td class="${lvl(x.overall_score||0)}">${x.overall_score??"&ndash;"}</td></tr>`).join("")+
   "</table>";}
 catch(e){sum.textContent="unavailable";delta.textContent="";pts.textContent=""}}
async function loadWaiverHosts(){
 const sel=document.getElementById("wvhost");
 if(!sel)return;
 const prev=sel.value;
 try{const hs=await api("/api/hosts");
  sel.innerHTML=hs.length?hs.map(h=>`<option value="${esc(h.id)}">${esc(h.name)} (${esc(h.hostname)})</option>`).join(""):"";
  if(hs.some(h=>h.id===prev))sel.value=prev;
  if(hs.length)loadWaivers();
  else document.getElementById("wvlist").textContent="add a saved host and scan it before waiving a failing control";}
 catch(e){document.getElementById("wvlist").textContent="unavailable"}}
async function loadWaivers(){
 const host=(document.getElementById("wvhost")||{}).value||"";
 const fw=(document.getElementById("wvfw")||{}).value||"";
 const only=((document.getElementById("wvstatus")||{}).value||"all")==="active";
 const el=document.getElementById("wvlist");
 if(!host){el.textContent="add a saved host and scan it before waiving a failing control";return}
 try{const r=await api("/api/compliance/v1/hosts/"+encodeURIComponent(host)+
   "/waivers?active_only="+(only?"true":"false")+"&framework="+encodeURIComponent(fw));
  const ws=r.waivers||[];
  if(!ws.length){el.innerHTML="no waivers for this host &mdash; choose a control with an approver and expiry to accept the risk";return}
  el.innerHTML="<table><tr><th>Control</th><th>Framework</th><th>Status</th><th>Approver</th><th>Expires</th><th>Reason</th><th></th></tr>"+
   ws.map(x=>`<tr><td><code>${esc(x.control)}</code></td><td>${esc(x.framework)}</td>`+
    `<td class="${x.status==="active"?"pass":x.status==="expired"?"warn":"fail"}">${esc(x.status)}</td>`+
    `<td>${esc(x.approver)}<br><span style="color:var(--dim)">by ${esc(x.created_by||"anonymous")}</span></td>`+
    `<td>${esc(new Date((x.expires_at||0)*1000).toLocaleString())}</td>`+
    `<td>${esc(x.reason)}</td>`+
    `<td>${x.status==="active"?`<a onclick="revokeWaiver('${esc(x.id)}')">revoke</a>`:""}</td></tr>`).join("")+"</table>";}
 catch(e){el.textContent="unavailable"}}
async function createWaiver(){
 const host=(document.getElementById("wvhost")||{}).value||"";
 const fw=(document.getElementById("wvfw")||{}).value||"";
 const control=(document.getElementById("wvcontrol")||{}).value||"";
 const reason=(document.getElementById("wvreason")||{}).value||"";
 const approver=(document.getElementById("wvapprover")||{}).value||"";
 const expires=(document.getElementById("wvexpires")||{}).value||"";
 const el=document.getElementById("wvlist");
 if(!host){el.textContent="add a saved host and scan it before waiving a failing control";return}
 if(!expires){el.textContent="pick an expiry date and time in the future";return}
 try{await api("/api/compliance/v1/hosts/"+encodeURIComponent(host)+"/waivers",
   {method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({framework:fw,control:control,reason:reason,approver:approver,
     expires_at:new Date(expires).getTime()/1000})});
  document.getElementById("wvcontrol").value="";
  document.getElementById("wvreason").value="";
  document.getElementById("wvapprover").value="";
  document.getElementById("wvexpires").value="";
  loadWaivers();loadAudit();}
 catch(e){el.textContent="waiver not created: "+e.message}}
async function revokeWaiver(id){
 try{await api("/api/compliance/v1/waivers/"+encodeURIComponent(id),{method:"DELETE"});
  loadWaivers();loadAudit();}
 catch(e){document.getElementById("wvlist").textContent="waiver not revoked: "+e.message}}
async function showTrend(id,name){
 const t=await api("/api/hosts/"+id+"/trend?limit=100");
 const el=document.getElementById("trend");
 if(!t.length){el.innerHTML="<p class='hist'>no reports yet for "+esc(name)+" &mdash; run a scan to build the trend</p>";return}
 const W=520,H=160,P=28,vals=t.map(x=>x.hardening_index??0);
 const pts=vals.map((v,i)=>[P+i*(W-2*P)/Math.max(1,vals.length-1),H-P-v/100*(H-2*P)]);
 const rid=i=>esc(t[i].report_id||"");
 el.innerHTML=`<h4>${esc(name)} hardening trend</h4>`+
  `<svg width="${W}" height="${H}" style="background:#0d1117;border:1px solid var(--line);border-radius:6px">`+
  `<line x1="${P}" y1="${H-P}" x2="${W-P}" y2="${H-P}" stroke="#30363d"/>`+
  `<polyline fill="none" stroke="#58a6ff" stroke-width="2" points="${pts.map(p=>p.join(",")).join(" ")}"/>`+
  pts.map((p,i)=>`<circle cx="${p[0]}" cy="${p[1]}" r="3" fill="${vals[i]>=75?"#3fb950":vals[i]>=60?"#d29922":"#f85149"}" style="cursor:pointer" role="button" tabindex="0" aria-label="Open report ${rid(i)} with index ${vals[i]}" onclick="viewReport('${rid(i)}')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();viewReport('${rid(i)}')}"><title>${vals[i]} @ ${rid(i)}</title></circle>`).join("")+
  `</svg>`+
  `<div class="hist" style="margin-top:8px">`+
  t.slice().reverse().map(x=>`<div><a href="#" onclick="viewReport('${esc(x.report_id||"")}');return false">${esc(x.created_at?new Date(x.created_at*1000).toLocaleString():"unknown time")}</a> &mdash; index <b>${x.hardening_index??"&ndash;"}</b> &mdash; ${esc(x.status||"")}</div>`).join("")+
  `</div>`}
let hmData=null,hmMode="host";
function hmTreemap(items,x,y,w,h,out){
 items=(items||[]).filter(i=>i&&i.value>0).slice().sort((a,b)=>b.value-a.value);
 const total=items.reduce((s,i)=>s+i.value,0);
 if(!total||w<=0||h<=0)return out;
 if(items.length===1){out.push({item:items[0],x:x,y:y,w:w,h:h});return out}
 let acc=0,i=0;
 while(i<items.length-1&&acc+items[i].value<total/2){acc+=items[i].value;i++}
 if(i===0){i=1;acc=items[0].value}
 const a=items.slice(0,i),b=items.slice(i);
 if(w>=h){const wa=w*acc/total;hmTreemap(a,x,y,wa,h,out);hmTreemap(b,x+wa,y,w-wa,h,out)}
 else{const ha=h*acc/total;hmTreemap(a,x,y,w,ha,out);hmTreemap(b,x,y+ha,w,h-ha,out)}
 return out}
async function loadHeatmap(){
 const el=document.getElementById("heatmap");
 const mode=document.getElementById("hmmode").value;
 try{
  const data=await api("/api/fleet/heatmap?mode="+encodeURIComponent(mode));
  hmData=data;hmMode=mode;hmRender(el);
 }catch(e){el.innerHTML='<div class="hmempty">unavailable</div>'}}
function hmRender(el){
 el=el||document.getElementById("heatmap");
 el.innerHTML="";
 if(!hmData)return;
 const groups=(hmData.groups||[]).filter(g=>g.tiles&&g.tiles.length);
 if(!groups.length){
  el.innerHTML='<div class="hmempty">no reports yet &mdash; add a saved host and scan it to populate the heatmap</div>';
  document.getElementById("hmlegend").textContent="";return}
 document.getElementById("hmlegend").textContent=hmMode==="host"
  ?"size = findings + 1 · colour = hardening index · click a tile for trend"
  :"size = weighted findings · colour = worst status · click a tile for impact";
 const W=Math.max(320,el.clientWidth||900),H=Math.max(200,el.clientHeight||420);
 const nodes=groups.map(g=>({g:g,value:g.tiles.reduce((s,t)=>s+Math.max(1,t.value||0),0)}));
 const laid=hmTreemap(nodes,0,0,W,H,[]);
 for(const n of laid){
  const g=n.item.g;
  const gd=document.createElement("div");gd.className="hmgroup";
  gd.style.left=n.x+"px";gd.style.top=n.y+"px";
  gd.style.width=n.w+"px";gd.style.height=n.h+"px";gd.title=g.name;
  const name=document.createElement("div");name.className="hmname";
  name.textContent=g.name;gd.appendChild(name);
  const inner=document.createElement("div");
  inner.style.cssText="position:absolute;left:0;right:0;top:18px;bottom:0";
  gd.appendChild(inner);
  const tiles=hmTreemap(g.tiles,0,0,n.w,Math.max(1,n.h-18),[]);
  for(const tn of tiles){
   const t=tn.item;
   const d=document.createElement("div");d.className="hmtile";
   d.style.left=tn.x+"px";d.style.top=tn.y+"px";
   d.style.width=tn.w+"px";d.style.height=tn.h+"px";
   d.style.background=t.color||"#30363d";
   d.title=(t.label||"")+" — "+(t.sublabel||"")+"\\n"+
    (t.hosts||[]).map(x=>x.name+" ("+x.status+")").join("\\n");
   d.setAttribute("role","button");
   d.setAttribute("tabindex","0");
   d.setAttribute("aria-label",(t.label||"tile")+" — "+(t.sublabel||""));
   d.onclick=(function(tile){return function(){hmSelect(tile)}})(t);
   d.onkeydown=(function(tile){return function(e){
    if(e.key==="Enter"||e.key===" "){e.preventDefault();hmSelect(tile)}}})(t);
   const lab=document.createElement("div");lab.className="hmlabel";
   lab.textContent=t.label||"";d.appendChild(lab);
   const sub=document.createElement("div");sub.className="hmsub";
   sub.textContent=t.sublabel||"";d.appendChild(sub);
   inner.appendChild(d)}
  el.appendChild(gd)}}
function hmSelect(t){
 const m=t.meta||{},detail=document.getElementById("heatdetail");
 if(hmMode==="host"){
  detail.textContent="";
  if(m.host_id){
   showTrend(m.host_id,t.label||m.hostname||"host");
   document.getElementById("trend").scrollIntoView({behavior:"smooth",block:"nearest"})}
  return}
 const hosts=(t.hosts||[]).map(x=>esc(x.name)+" ("+esc(x.status)+")").join(", ");
 detail.innerHTML="<b>"+esc(t.label||"")+"</b> &mdash; "+esc(t.sublabel||"")+
  (m.test_id?" <code>"+esc(m.test_id)+"</code>":"")+
  (m.category?" ["+esc(m.category)+"]":"")+"<br>"+hosts+
  (m.recommendation?"<br>"+esc(m.recommendation):"")}
window.addEventListener("resize",()=>{if(hmData)hmRender()});
async function loadScheds(){
 try{const s=await api("/api/schedules");
  const hosts=await api("/api/hosts");
  schedhost.innerHTML=hosts.map(x=>`<option value="${x.id}">${esc(x.name)}</option>`).join("");
  document.getElementById("scheds").innerHTML=s.length?s.map(x=>
   `<div>${esc(x.name)} &mdash; <code>${esc(x.cron)}</code> &mdash; `+
   `${x.enabled?"enabled":"disabled"} &mdash; notify:${x.notify_on}`+
   `${x.has_webhook?" (webhook)":""} &mdash; next:${x.next_run?new Date(x.next_run*1000).toLocaleString():"?"}`+
   ` <a onclick="runSched('${x.id}')">run now</a> `+
   `<a onclick="toggleSched('${x.id}',${x.enabled?0:1})">${x.enabled?"disable":"enable"}</a> `+
   `<a onclick="delSched('${x.id}')">delete</a></div>`).join(""):"no schedules yet &mdash; pick a saved host above and add a cron to run scans automatically";}
 catch(e){document.getElementById("scheds").textContent="unavailable"}}
async function addSched(){
 const b={host_id:schedhost.value,name:schedname.value,cron:schedcron.value,
  notify_on:schednotify.value,webhook_url:schedhook.value};
 if(schedmin.value)b.min_index=parseInt(schedmin.value,10);
 try{await api("/api/schedules",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify(b)});
  schedname.value=schedhook.value=schedmin.value="";loadScheds();}
 catch(e){status('<span class="err">'+esc(e.message)+"</span>")}}
async function delSched(id){await api("/api/schedules/"+id,{method:"DELETE"});loadScheds()}
async function toggleSched(id,en){await api("/api/schedules/"+id,{method:"PATCH",
 headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled:!!en})});loadScheds()}
async function runSched(id){const j=await api("/api/schedules/"+id+"/run",{method:"POST"});
 status("manual run started: "+j.id);cur=j.id;poll();loadHist()}
function reportFilterQuery(){
 const p=new URLSearchParams();
 const host=((document.getElementById("repq")||{}).value||"").trim();
 const status=(document.getElementById("repstatus")||{}).value||"";
 const since=(document.getElementById("repsince")||{}).value||"";
 const until=(document.getElementById("repuntil")||{}).value||"";
 if(host)p.set("host",host);
 if(status)p.set("status",status);
 if(since)p.set("since",since);
 if(until)p.set("until",until);
 return p.toString()}
function restoreReportFilters(){
 const p=new URLSearchParams(location.search);
 const ids={repq:"host",repstatus:"status",repsince:"since",repuntil:"until"};
 for(const [id,key] of Object.entries(ids)){
  const el=document.getElementById(id),v=p.get(key);
  if(el&&v)el.value=v}}
function copyReportView(){
 const q=reportFilterQuery();
 const url=location.origin+location.pathname+(q?"?"+q:"");
 if(navigator.clipboard&&navigator.clipboard.writeText){
  navigator.clipboard.writeText(url).then(()=>status("report view link copied"),
   ()=>prompt("Copy this view link:",url))}
 else prompt("Copy this view link:",url)}
async function loadReports(){
 const q=reportFilterQuery();
 try{const r=await api("/api/reports?limit=30"+(q?"&"+q:""));
  history.replaceState(null,"",location.pathname+(q?"?"+q:""));
  document.getElementById("reps").innerHTML=r.length?r.map(x=>
   `<div><a onclick="viewReport('${x.id}')">${esc(x.hostname)}</a> &mdash; ${x.status}`+
   (x.hardening_index!=null?` &mdash; <b>${x.hardening_index}/100</b>`:"")+
   ` <a onclick="setDiff('A','${x.id}')">A</a> <a onclick="setDiff('B','${x.id}')">B</a> `+
   (x.host_id?`<a onclick="showComp('${x.host_id}','${x.id}')">compliance</a> `:"")+
   `<a onclick="proposeFixes('${x.id}')">fix</a> `+
   `<a onclick="delReport('${x.id}')">delete</a></div>`).join(""):"no saved reports yet &mdash; run a scan or adjust the filters to find one";}
 catch(e){document.getElementById("reps").textContent="unavailable"}}
async function viewReport(id){const r=await api("/api/reports/"+id);
 window._repHost=r.host_id||null;
 if(r.report)render(r.report);else status("report has no payload")}
async function proposeFixes(id,only){
 let ps=await api("/api/reports/"+id+"/remediations",{method:"POST"});
 if(only)ps=ps.filter(p=>p.remediation_id===only);
 if(!ps.length){status(only?"no matching fix proposed for this control":"no safe fixes proposed for this report");return}
 window._props=Object.fromEntries(ps.map(p=>[p.proposal_id,p]));
 document.getElementById("diff").innerHTML="<h3>Proposed fixes (dry-run — nothing executed)</h3>"+
  ps.map(p=>`<div class="card"><b>${esc(p.title)}</b> `+
   (p.risk_badges||[p.risk]).map(b=>`<span class="chip">${esc(b)}</span>`).join(" ")+
   ` <span class="chip">${esc(p.test_id)} ${esc(p.item)}</span>`+
   (p.requires_confirmation?`<span class="chip">typed confirmation</span>`:"")+
   `<p class="hist">${esc(p.description)}<br>Preconditions: ${esc(p.preconditions)}</p>`+
   `<pre>${esc(p.script.join("\\n"))}</pre>`+
   `<div class="hist" id="fixprev-${p.proposal_id}"></div>`+
   `<button onclick="previewFix('${p.proposal_id}')">Preview diff</button> `+
   `<button onclick="approveFix('${p.proposal_id}')">Approve &amp; apply</button></div>`).join("");}
async function previewFix(pid){
 const pw=prompt("SSH/sudo password for read-only preview (empty for key-auth hosts):","")||"";
 const hid=window._repHost||(hostsel.value||prompt("Host id to preview:","")||"");
 if(!hid){status('<span class="err">no host selected</span>');return}
 const out=document.getElementById("fixprev-"+pid);
 try{const r=await api("/api/remediations/"+pid+"/preview",{method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({host_id:hid,password:pw})});
  if(out)out.innerHTML=r.diff?`<pre>${esc(r.diff)}</pre>`:"no file change would be made"}
 catch(e){if(out)out.textContent="preview failed: "+e.message}}
async function approveFix(pid){
 const prop=(window._props||{})[pid]||{};
 let confirmation="";
 if(prop.requires_confirmation){
  confirmation=prompt("Dangerous fix. Type "+prop.remediation_id+" to confirm:","")||"";
  if(confirmation!==prop.remediation_id){
   status('<span class="err">dangerous fix not confirmed</span>');return}
 }
 const pw=prompt("SSH/sudo password (empty for key-auth hosts):","")||"";
 const hid=window._repHost||(hostsel.value||prompt("Host id to fix:","")||"");
 if(!hid){status('<span class="err">no host selected</span>');return}
 const r=await api("/api/remediations/"+pid+"/apply",{method:"POST",
  headers:{"Content-Type":"application/json"},
  body:JSON.stringify({host_id:hid,password:pw,confirmation:confirmation})});
 const rows=r.results.map(x=>`<tr><td><code>${esc(x.command.slice(0,60))}</code></td>`+
  `<td class="${x.exit_code===0?"pass":"fail"}"><b>${x.exit_code}</b></td>`+
  `<td>${esc((x.stdout||x.stderr||"").slice(0,200))}</td></tr>`).join("");
 document.getElementById("diff").innerHTML+=
  `<h3>Apply results</h3><table><tr><th>Command</th><th>Exit</th><th>Output</th></tr>${rows}</table>`+
  `<p class="hist">Verification scan: <a onclick="show('${r.verification_job_id}')">${r.verification_job_id}</a> (polls automatically)</p>`+
  `<button onclick="rollbackFix('${pid}')">Rollback fix</button><div id="fixroll-${pid}" class="hist"></div>`;
 cur=r.verification_job_id;poll();loadHist();}
async function rollbackFix(pid){
 const pw=prompt("SSH/sudo password to roll back the fix (empty for key-auth hosts):","")||"";
 const hid=window._repHost||(hostsel.value||prompt("Host id to roll back:","")||"");
 if(!hid){status('<span class="err">no host selected</span>');return}
 const out=document.getElementById("fixroll-"+pid);
 try{const r=await api("/api/remediations/"+pid+"/rollback",{method:"POST",
   headers:{"Content-Type":"application/json"},
   body:JSON.stringify({host_id:hid,password:pw})});
  const rows=r.results.map(x=>`<tr><td><code>${esc(x.command.slice(0,60))}</code></td>`+
   `<td class="${x.exit_code===0?"pass":"fail"}"><b>${x.exit_code}</b></td>`+
   `<td>${esc((x.stdout||x.stderr||"").slice(0,200))}</td></tr>`).join("");
  if(out)out.innerHTML=`<h4>Rollback results</h4><table><tr><th>Command</th><th>Exit</th><th>Output</th></tr>${rows}</table>`+
   `<p>Rollback verification scan: <a onclick="show('${r.verification_job_id}')">${r.verification_job_id}</a></p>`;
  cur=r.verification_job_id;poll();loadHist();}
 catch(e){if(out)out.textContent="rollback failed: "+e.message}}
async function delReport(id){await api("/api/reports/"+id,{method:"DELETE"});loadReports()}
async function setDiff(which,id){
 const sel=document.getElementById(which==="A"?"cmpA":"cmpB");
 if(!(await addCmpOption(sel,id))){
  status('<span class="err">could not load report for compare</span>');return}
 sel.value=id;
 const picked=sel.options[sel.selectedIndex];
 document.getElementById("cmpstat").textContent=
  (which==="A"?"baseline A":"current B")+": "+(picked?picked.text:"");
 document.getElementById("cmpout").scrollIntoView({behavior:"smooth",block:"nearest"})}
async function showComp(hostId,reportId){
 const fw=(document.getElementById("compfw")||{}).value||"auto";
 const c=await api("/api/hosts/"+hostId+"/compliance?framework="+fw);
 const rid=reportId||c.report_id||"";
 window._repHost=hostId;
 const fixes=x=>{
  const links=(x.remediations||[]).map(r=>rid
   ?`<a onclick="proposeFixes('${esc(rid)}','${esc(r.id)}');return false">${esc(r.title)}</a> <span style="color:var(--dim)">${esc(r.id)}</span>`
   :`${esc(r.title)} <span style="color:var(--dim)">${esc(r.id)}</span>`).join("<br>");
  return links||(x.status==="fail"||x.status==="warn"?'<span style="color:var(--dim)">no matching fix in catalog</span>':"")};
 const rows=c.controls.map(x=>`<tr><td>${esc(x.control)}<br><span style="color:var(--dim)">${esc(x.title)}</span></td>`+
  `<td>${x.level}</td><td class="${x.waived?"":x.status}">${x.waived
   ?`<span class="chip">waived</span><br><span style="color:var(--dim)">${esc((x.waiver||{}).approver||"")} until ${esc(new Date(((x.waiver||{}).expires_at||0)*1000).toLocaleDateString())}</span>`
   :`<b>${esc(String(x.status).toUpperCase())}</b>`}</td>`+
  `<td>${x.score??"n/a"}</td><td>${x.tests.map(t=>esc(t.test_id)).join(", ")}</td>`+
  `<td>${fixes(x)}</td></tr>`).join("");
 const secs=Object.entries(c.sections).map(([k,v])=>
  `<tr><td>${esc(v.section)}</td><td class="${v.score==null?"unknown":v.score>=75?"pass":v.score>=60?"warn":"fail"}"><b>${v.score??"n/a"}</b></td><td>${v.controls}</td></tr>`).join("");
 document.getElementById("diff").innerHTML=
  `<h3>CIS compliance: <span class="score ${c.overall_score==null?"unknown":lvl(c.overall_score)}">${c.overall_score??"n/a"}/100</span></h3>`+
  `<p class="hist">${esc(c.benchmark)} &mdash; coverage ${c.coverage.mapped_checks}/${c.coverage.total_checks} checks (${c.coverage.percent}%) &mdash; ${c.extended.length} extended (non-CIS) checks &mdash; ${(c.waivers_applied||[]).length} active waivers</p>`+
  `<h4>By section</h4><table><tr><th>Section</th><th>Score</th><th>Controls</th></tr>${secs}</table>`+
  `<h4>Controls</h4><table><tr><th>Control</th><th>Level</th><th>Status</th><th>Score</th><th>Tests</th><th>Fixes</th></tr>${rows}</table>`}
async function runDiff(){
 const a=document.getElementById("cmpA").value;
 const b=document.getElementById("cmpB").value;
 const out=document.getElementById("cmpout");
 if(!a||!b){out.innerHTML='<p class="err">pick two reports first</p>';return}
 if(a===b){out.innerHTML='<p class="err">pick two different reports</p>';return}
 try{
  const d=await api("/api/diff?from_id="+encodeURIComponent(a)+"&to_id="+encodeURIComponent(b));
  const row=x=>`<tr><td>${esc(x.test_id||"")}</td><td>${esc(x.item||"")}</td>`+
   `<td>${esc(x.category||"")}</td><td>${esc(x.from||"")}&rarr;<b>${esc(x.to||"")}</b></td></tr>`;
  const table=items=>items.length?`<table><tr><th>Test</th><th>Item</th><th>Category</th><th>Status</th></tr>`+
   items.map(row).join("")+"</table>":'<p class="hist">none</p>';
  const from=d.from||{},to=d.to||{};
  out.innerHTML=
   `<h4>${esc(from.hostname||"")} <span style="color:var(--dim)">${esc(a)}</span> &rarr; `+
   `${esc(to.hostname||"")} <span style="color:var(--dim)">${esc(b)}</span></h4>`+
   `<h4>Hardening ${d.hardening_before??"?"} &rarr; <b>${d.hardening_after??"?"}</b>`+
   ` (delta ${d.hardening_delta>=0?"+":""}${d.hardening_delta})</h4>`+
   `<h4 class="pass">Fixed (${d.fixed.length})</h4>${table(d.fixed)}`+
   `<h4 class="fail">Regressed (${d.regressed.length})</h4>${table(d.regressed)}`+
   `<h4>Changed (${(d.changed||[]).length})</h4>${table(d.changed||[])}`+
   (d.new.length?`<h4>New (${d.new.length})</h4>${table(d.new)}`:"")+
   (d.gone.length?`<h4>Gone (${d.gone.length})</h4>${table(d.gone)}`:"");
 }catch(e){out.innerHTML='<p class="err">'+esc(e.message)+"</p>"}}
function render(r){
 const s=r.summary||{};const cats=r.hardening_by_category||{};
 const el=document.getElementById("result");
 el.innerHTML=`<div class="card"><h3 style="margin-top:0">Hardening index:
  <span class="score ${lvl(s.hardening_index||0)}">${s.hardening_index??"&ndash;"}/100</span>
  <span class="${lvl(s.hardening_index||0)}">${esc(s.hardening_level||"")}</span></h3>
  <div class="chips"><span class="chip">${s.total_checks} checks</span>
  <span class="chip pass">&#9989; ${s.passed} pass</span>
  <span class="chip warn">&#9888;&#65039; ${s.warned} warn</span>
  <span class="chip fail">&#10060; ${s.failed} fail</span>
  <span class="chip">${(r.ports||{}).open||0} open ports</span></div>
  <p style="color:var(--dim);font-size:13px">${esc((r.system||{}).hostname||"")} &mdash;
  ${esc((r.system||{}).os||"")} &mdash; ${esc((r.system||{}).kernel||"")}</p></div>
  <div class="card"><h3 style="margin-top:0">By category</h3><table>
  <tr><th>Category</th><th>Index</th><th>Pass</th><th>Warn</th><th>Fail</th></tr>
  ${Object.entries(cats).map(([k,v])=>
   `<tr><td>${esc(k)}</td><td class="${lvl(v.index)}"><b>${v.index}</b></td>
   <td>${v.passed}</td><td>${v.warned}</td><td>${v.failed}</td></tr>`).join("")}</table></div>
  <div class="card"><h3 style="margin-top:0">Checks
   <button style="margin:0 0 0 12px;padding:4px 10px;font-size:12px"
    onclick="dl()">Download JSON</button>
   <button style="margin:0 0 0 12px;padding:4px 10px;font-size:12px"
    onclick="printReport()">Print report</button></h3>
  <div class="toolbar"><select id="f" onchange="flt()" aria-label="Filter checks by status"><option value="">all</option>
  <option value="fail">fail</option><option value="warn">warn</option>
  <option value="pass">pass</option><option value="unknown">unknown</option></select>
  <input id="q" placeholder="filter text or test id&hellip;" oninput="flt()" aria-label="Filter checks by text or test ID"></div>
  <table id="ct"><tr><th>Status</th><th>Test</th><th>Item</th><th>Details</th><th>Fix</th></tr>
  ${(r.checks||[]).map(c=>`<tr data-s="${c.status}"
   data-t="${esc((c.item+" "+c.details+" "+(c.test_id||"")).toLowerCase())}">
   <td class="${c.status}"><b>${c.status.toUpperCase()}</b></td>
   <td>${esc(c.test_id||"")}<br><span style="color:var(--dim)">${esc(c.category||"")}</span></td>
   <td>${esc(c.item||"")}</td><td>${esc(c.details||"")}</td>
   <td>${esc(c.recommendation||"")}</td></tr>`).join("")}</table></div>`;
 window._rep=r;flt()}
function flt(){const f=(document.getElementById("f")||{}).value||"";
 const q=((document.getElementById("q")||{}).value||"").toLowerCase();
 document.querySelectorAll("#ct tr[data-s]").forEach(tr=>{
  tr.style.display=(!f||tr.dataset.s===f)&&(!q||tr.dataset.t.includes(q))?"":"none"})}
function dl(){const b=new Blob([JSON.stringify(window._rep,null,2)],
 {type:"application/json"});const a=document.createElement("a");
 a.href=URL.createObjectURL(b);a.download="auditless-report.json";a.click()}
let searchTimer=null;
function runSearch(){clearTimeout(searchTimer);
 searchTimer=setTimeout(doSearch,200)}
async function doSearch(){
 const q=(document.getElementById("searchq").value||"").trim();
 const el=document.getElementById("searchres");
 if(!q){el.innerHTML="type a hostname, test ID or CVE to search saved data";return}
 try{const r=await api("/api/search?q="+encodeURIComponent(q));
  const parts=[];
  if(r.hosts.length)parts.push("<b>Hosts</b><br>"+r.hosts.map(x=>
   `<a href="#" onclick="showTrend('${x.id}',this.textContent);return false">${esc(x.name)}</a> `+
   `<span style="color:var(--dim)">${esc(x.hostname)}</span>`).join("<br>"));
  if(r.reports.length)parts.push("<b>Reports</b><br>"+r.reports.map(x=>
   `<a href="#" onclick="viewReport('${x.id}');return false">${esc(x.hostname)}</a> `+
   `<span style="color:var(--dim)">${esc(x.status)} `+
   `${x.created_at?new Date(x.created_at*1000).toLocaleString():""}</span>`+
   (x.checks&&x.checks.length?" &mdash; "+
    x.checks.map(c=>esc(c.test_id||"")+" "+esc(c.item||"")).join(", "):"")).join("<br>"));
  if(r.checks.length)parts.push("<b>Checks</b><br>"+r.checks.map(c=>
   `<code>${esc(c.test_id)}</code> ${esc(c.name)}`).join("<br>"));
  el.innerHTML=parts.length?parts.join("<br><br>"):"no matches &mdash; try a hostname, test ID or CVE prefix";}
 catch(e){el.innerHTML='<span class="err">'+esc(e.message)+"</span>"}}
function enhanceLinks(root){
 (root||document).querySelectorAll("a[onclick]:not([href])").forEach(a=>{
  if(!a.hasAttribute("tabindex"))a.setAttribute("tabindex","0");
  if(!a.hasAttribute("role"))a.setAttribute("role","link");
  if(!a.hasAttribute("aria-label"))a.setAttribute("aria-label",a.textContent.trim()||"action")});
}
document.addEventListener("keydown",e=>{
 const a=e.target&&e.target.closest?e.target.closest("a[onclick]:not([href])"):null;
 if(a&&(e.key==="Enter"||e.key===" ")){e.preventDefault();a.click()}});
if(window.MutationObserver){
 new MutationObserver(muts=>{
  for(const m of muts)for(const n of m.addedNodes){
   if(n.nodeType!==1)continue;
   if(n.matches&&n.matches("a[onclick]:not([href])"))enhanceLinks(n.parentNode);
   else enhanceLinks(n)}}).observe(document.body,{childList:true,subtree:true})}
document.addEventListener("keydown",e=>{
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){
  const el=document.getElementById("searchq");
  if(el){e.preventDefault();el.focus();el.select()}}});
enhanceLinks(document);
initTheme();
loadHist();
loadHosts();
loadCompareHosts();
restoreReportFilters();
loadReports();
loadFleet();
loadRemediationMetrics();
loadRemediationHistoryHosts();
loadCoverage();
loadWaiverHosts();
loadTrendHosts();
loadHeatmap();
loadScheds();
loadTokens();
loadAudit();
</script>
</body>
</html>
"""


def _audit(
    actor: str,
    action: str,
    target_type: str = "",
    target_id: str = "",
    detail: str = "",
) -> None:
    """Best-effort operator audit record (never breaks the request)."""
    try:
        get_store().audit(actor, action, target_type, target_id, detail)
    except Exception:
        pass


def _public_job(job: ScanJob, include_report: bool = False) -> ScanJobPublic:
    data = job.summary()
    if include_report and job.status == "done":
        data["report"] = job.report
    return ScanJobPublic(**data)


# build_fastapi turns native telemetry off when this FastAPI/OpenTelemetry
# pair would raise TypeError from get_logger on the first request.
app = build_fastapi(
    title="Auditless API",
    description=(
        "Local web API for the Auditless Linux security scanner. "
        "The SSH password is write-only: accepted on POST /api/scans, "
        "kept in server memory for the run, and never stored or returned."
    ),
    version="1.0",
)

PROBLEM_CONTENT = {
    "application/problem+json": {
        "schema": {"$ref": "#/components/schemas/Problem"},
        "example": {
            "type": "about:blank",
            "title": "Not Found",
            "status": 404,
            "detail": "unknown report",
            "instance": "/api/reports/unknown",
        },
    }
}

PROBLEM_SERVER_CONTENT = {
    "application/problem+json": {
        "schema": {"$ref": "#/components/schemas/Problem"},
        "example": {
            "type": "about:blank",
            "title": "Internal Server Error",
            "status": 500,
            "detail": "Internal server error",
            "instance": "/api/scans",
        },
    }
}

PROBLEM_SCHEMA = {
    "type": "object",
    "required": ["type", "title", "status", "detail"],
    "properties": {
        "type": {"type": "string", "format": "uri-reference"},
        "title": {"type": "string"},
        "status": {"type": "integer"},
        "detail": {"type": "string"},
        "instance": {"type": "string", "format": "uri-reference"},
    },
    "example": PROBLEM_CONTENT["application/problem+json"]["example"],
}


def _problem_response(
    request: Request,
    status: int,
    title: str,
    detail: str,
    headers: dict[str, str] | None = None,
    **extra: object,
) -> JSONResponse:
    """Render an RFC 7807 problem document for an API error."""
    body: dict[str, object] = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
        "instance": request.url.path,
    }
    body.update(extra)
    return JSONResponse(
        status_code=status,
        content=body,
        media_type="application/problem+json",
        headers=headers,
    )


def _status_title(status: int) -> str:
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return "HTTP error"


@app.exception_handler(StarletteHTTPException)
async def _http_exception_problem(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, str) else json.dumps(exc.detail)
    return _problem_response(
        request,
        exc.status_code,
        _status_title(exc.status_code),
        detail,
        headers=getattr(exc, "headers", None),
    )


@app.exception_handler(RequestValidationError)
async def _validation_exception_problem(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return _problem_response(
        request,
        422,
        _status_title(422),
        "Request validation failed",
        errors=jsonable_encoder(exc.errors()),
    )


@app.exception_handler(Exception)
async def _unhandled_exception_problem(
    request: Request, _exc: Exception
) -> JSONResponse:
    return _problem_response(request, 500, _status_title(500), "Internal server error")


def _problem_openapi() -> dict:
    """Add the shared problem schema and 4xx/5xx responses to the OpenAPI spec."""
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    schemas = schema.setdefault("components", {}).setdefault("schemas", {})
    schemas["Problem"] = PROBLEM_SCHEMA
    methods = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
    for path_item in schema.get("paths", {}).values():
        for method, operation in path_item.items():
            if method not in methods:
                continue
            responses = operation.setdefault("responses", {})
            for code in list(responses):
                if code[:1] in {"4", "5"}:
                    content = (
                        PROBLEM_CONTENT if code[:1] == "4" else PROBLEM_SERVER_CONTENT
                    )
                    responses[code] = {
                        "description": responses[code].get("description", "Error"),
                        "content": content,
                    }
            responses.setdefault(
                "4XX",
                {"description": "Client error", "content": PROBLEM_CONTENT},
            )
            responses.setdefault(
                "5XX",
                {"description": "Server error", "content": PROBLEM_SERVER_CONTENT},
            )
    app.openapi_schema = schema
    return schema


app.openapi = _problem_openapi  # type: ignore[method-assign]

# Dashboard HTML uses one inline <script>, one <style>, and onclick handlers.
# Swagger UI at /docs and /redoc loads assets from cdn.jsdelivr.net.
_SECURITY_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.jsdelivr.net; "
    "font-src 'self' https://cdn.jsdelivr.net; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(
    request: Request, call_next: RequestResponseEndpoint
) -> Response:
    """Attach browser isolation headers to every response.

    HSTS is omitted because the default bind is loopback HTTP. Operators
    who terminate TLS at a reverse proxy should set HSTS there.
    """
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault("Content-Security-Policy", _SECURITY_CSP)
    return response


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index() -> str:
    """Single-page dashboard UI."""
    return INDEX_HTML


@app.get("/healthz", summary="Liveness and service status probe")
def healthz() -> dict:
    """Report liveness plus version, uptime, and scan queue depth."""
    from . import __version__

    return {
        "status": "ok",
        "version": __version__,
        "uptime_seconds": round(max(0.0, time.time() - _STARTED_AT), 3),
        "queue_depth": _queue_depth(),
    }


@app.get(
    "/metrics",
    summary="Prometheus metrics for scans, scores, and durations",
    dependencies=_guarded,
)
def metrics() -> Response:
    """Prometheus text exposition of aggregate scan metrics.

    Aggregate only: report counts by status, hardening-index aggregates,
    scan durations, and the in-memory queue depth. Hostnames, usernames,
    and report payloads never appear. Every series is a gauge because
    deleting a report can legitimately lower the value.
    """
    snapshot = get_store().report_metrics()
    lines = [
        "# HELP auditless_reports_total Stored scan reports (gauge).",
        "# TYPE auditless_reports_total gauge",
        f"auditless_reports_total {snapshot['total']}",
        "# HELP auditless_reports_by_status Stored scan reports by status.",
        "# TYPE auditless_reports_by_status gauge",
    ]
    for status in sorted(snapshot["by_status"]):
        lines.append(
            f'auditless_reports_by_status{{status="{_prom_label(status)}"}} '
            f"{snapshot['by_status'][status]}"
        )
    lines += [
        "# HELP auditless_hardening_index Hardening index across scored reports.",
        "# TYPE auditless_hardening_index gauge",
    ]
    for aggregation, value in (
        ("average", snapshot["score_avg"]),
        ("min", snapshot["score_min"]),
        ("max", snapshot["score_max"]),
    ):
        if value is not None:
            lines.append(
                f'auditless_hardening_index{{aggregation="{aggregation}"}} '
                f"{_prom_number(value)}"
            )
    lines += [
        "# HELP auditless_scan_duration_seconds Completed scan duration.",
        "# TYPE auditless_scan_duration_seconds gauge",
    ]
    for aggregation, value in (
        ("average", snapshot["duration_avg"]),
        ("max", snapshot["duration_max"]),
        ("total", snapshot["duration_total"]),
    ):
        if snapshot["durations"]:
            lines.append(
                f'auditless_scan_duration_seconds{{aggregation="{aggregation}"}} '
                f"{_prom_number(value)}"
            )
    lines += [
        "# HELP auditless_scan_queue_depth Queued plus running in-memory jobs.",
        "# TYPE auditless_scan_queue_depth gauge",
        f"auditless_scan_queue_depth {_queue_depth()}",
    ]
    return Response(
        content="\n".join(lines) + "\n",
        media_type="text/plain; version=0.0.4",
    )


@app.get(
    "/api/version", summary="Scanner and API version metadata", dependencies=_guarded
)
def api_version() -> dict:
    """Scanner version, API version, and supported feature flags."""
    return get_version_info()


@app.get(
    "/api/scans",
    dependencies=_guarded,
    response_model=list[ScanJobPublic],
    summary="List recent scan jobs (newest first, no credentials)",
)
def api_list_scans(
    host: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int | None = Query(default=None, ge=1, le=MAX_JOBS),
    offset: int = Query(default=0, ge=0),
) -> list[ScanJobPublic]:
    """Summaries of recent jobs; full reports only via per-job GET.

    Supports host substring, status, and created-at range filters plus
    limit/offset paging. Omitting every parameter preserves the historical
    newest-first, all-jobs response.
    """
    status = _status_filter(status, SCAN_STATUSES)
    start, end = _time_range(since, until)
    with _jobs_lock:
        jobs = [_jobs[jid] for jid in reversed(_jobs_order) if jid in _jobs]
    if host:
        needle = host.lower()
        jobs = [job for job in jobs if needle in job.hostname.lower()]
    if status is not None:
        jobs = [job for job in jobs if job.status == status]
    if start is not None:
        jobs = [job for job in jobs if job.created_at >= start]
    if end is not None:
        jobs = [job for job in jobs if job.created_at <= end]
    jobs = jobs[offset:]
    if limit is not None:
        jobs = jobs[:limit]
    return [_public_job(job) for job in jobs]


@app.post(
    "/api/scans",
    dependencies=_guarded,
    response_model=ScanJobPublic,
    status_code=201,
    summary="Start a scan (password is write-only)",
)
def api_start_scan(
    data: ScanRequest, actor: str = Depends(require_token)
) -> ScanJobPublic:
    """Register a job and run the shared CLI scan pipeline in the background.

    Poll GET /api/scans/{id} until status is done or error. Pass host_id
    to scan a saved host (password still per-request unless key auth).
    """
    host_id = data.host_id
    overrides = {
        "port": data.port,
        "timeout": data.timeout,
        "command_timeout": data.command_timeout,
        "scan_ports": data.scan_ports,
        "profile": data.profile,
        "enable_rootkit_scan": data.enable_rootkit_scan,
        "check_package_hygiene": data.check_package_hygiene,
        "strict_host_key_checking": data.strict_host_key_checking,
    }
    secret = data.password.get_secret_value() if data.password else ""
    jump_secret = data.jump_password.get_secret_value() if data.jump_password else ""
    try:
        if host_id:
            try:
                base, run_params = resolve_host_scan(
                    host_id,
                    {**overrides, "password": secret, "jump_password": jump_secret},
                )
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            params = run_params
            job = start_scan({**base, "password": secret}, priority=data.priority)
        else:
            params = {
                "hostname": data.hostname,
                "username": data.username,
                "password": secret,
                "key_path": "",
                **overrides,
            }
            job = start_scan(params, priority=data.priority)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Own thread (not BackgroundTasks): deterministic under both uvicorn
    # and TestClient, whose background-task timing varies by version.
    worker = threading.Thread(
        target=_run_job, args=(job, params, host_id, actor), daemon=True
    )
    worker.start()
    return _public_job(job)


@app.post(
    "/api/scans/range",
    dependencies=_guarded,
    response_model=RangeScanResponse,
    status_code=201,
    summary="Probe a network range and scan every host with SSH open",
)
def api_range_scan(
    data: RangeScanRequest, actor: str = Depends(require_token)
) -> RangeScanResponse:
    """Discover reachable SSH hosts in a range, then scan each in parallel.

    The port probe only checks TCP reachability — no credentials are used
    until a host is confirmed open. Each launched job is independent and is
    polled through ``GET /api/scans/{id}`` like any other scan. Discovered
    hosts are not registered as saved hosts.
    """
    secret = data.password.get_secret_value() if data.password else ""
    if not data.username.strip() or not secret:
        raise HTTPException(
            status_code=400, detail="username and password are required"
        )
    try:
        candidates = parse_network(data.network, data.max_hosts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    reachable = probe_hosts(
        candidates,
        port=data.port,
        timeout=data.probe_timeout,
        max_concurrent=data.probe_concurrency,
    )
    slots = threading.Semaphore(min(max(1, data.max_concurrent), 8))
    overrides = {
        "port": data.port,
        "timeout": data.timeout,
        "command_timeout": data.command_timeout,
        "scan_ports": data.scan_ports,
        "profile": data.profile,
        "enable_rootkit_scan": data.enable_rootkit_scan,
        "check_package_hygiene": data.check_package_hygiene,
        "strict_host_key_checking": data.strict_host_key_checking,
    }

    def _range_worker(job: ScanJob, params: dict) -> None:
        with slots:
            _run_job(job, params, None, actor)

    jobs: list[RangeJob] = []
    for host in reachable:
        params = {
            "hostname": host,
            "username": data.username,
            "password": secret,
            "key_path": "",
            **overrides,
        }
        try:
            job = start_scan(params)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        threading.Thread(target=_range_worker, args=(job, params), daemon=True).start()
        jobs.append(RangeJob(host=host, job_id=job.id))

    _audit(
        actor,
        "scan.range",
        "range",
        data.network,
        f"candidates={len(candidates)} hosts={len(jobs)}",
    )
    return RangeScanResponse(
        network=data.network,
        candidates=len(candidates),
        discovered=len(reachable),
        jobs=jobs,
    )


@app.get(
    "/api/scans/{job_id}",
    dependencies=_guarded,
    response_model=ScanJobPublic,
    summary="Job status; includes the full report once done",
)
def api_get_scan(job_id: str) -> ScanJobPublic:
    """Fetch one job; report field is present only when done."""
    job = get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="unknown scan id")
    return _public_job(job, include_report=True)


@app.get(
    "/api/scans/{job_id}/events",
    dependencies=_guarded,
    summary="Live scan progress as Server-Sent Events",
)
def api_scan_events(job_id: str) -> StreamingResponse:
    """Stream ``status`` frames until the scan finishes.

    Clients that can use ``EventSource`` should connect here instead of
    polling ``GET /api/scans/{id}`` every second. Pass the bearer token as
    ``?token=...`` because browser EventSource cannot set headers. The
    stream never includes credentials or the report body.
    """
    if get_job(job_id) is None:
        raise HTTPException(status_code=404, detail="unknown scan id")
    return StreamingResponse(
        _scan_event_stream(job_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.delete(
    "/api/scans/{job_id}",
    dependencies=_guarded,
    summary="Forget a job record",
)
def api_delete_scan(job_id: str, actor: str = Depends(require_token)) -> dict:
    """Remove a job from history."""
    if not delete_job(job_id):
        raise HTTPException(status_code=404, detail="unknown scan id")
    _audit(actor, "scan.delete", "scan", job_id)
    return {"deleted": job_id}


@app.post(
    "/api/scans/{job_id}/cancel",
    dependencies=_guarded,
    response_model=ScanJobPublic,
    summary="Cancel a queued or running scan",
)
def api_cancel_scan(job_id: str, actor: str = Depends(require_token)) -> ScanJobPublic:
    """Cancel a queued scan immediately or request a running scan to discard.

    Queued jobs never start. Running jobs finish their current SSH operation
    but their result is discarded and the job becomes ``canceled`` instead of
    ``done`` (the remote command is cooperative, not forcefully killed).
    Already-terminal jobs return ``409``.
    """
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown scan id")
        if job.status in TERMINAL_JOB_STATUSES:
            raise HTTPException(status_code=409, detail="scan already finished")
        job.cancel_requested = True
        job._cancel_event.set()
        if job.status == "queued":
            job.status = "canceled"
            job.progress = "canceled"
            job.finished_at = time.time()
            job.error = "canceled"
            state = "queued"
        else:
            job.progress = "cancelling"
            state = "running"
    _audit(actor, "scan.cancel", "scan", job_id, state)
    return _public_job(job)


@app.get(
    "/api/scans/{job_id}/report",
    dependencies=_guarded,
    summary="Finished report in json, md or text",
)
def api_get_report(  # pylint: disable=redefined-builtin
    job_id: str, format: str = "json"
) -> Response:
    """Re-render a completed scan's stored report in the requested format."""
    job = get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="unknown scan id")
    try:
        content, content_type = render_saved_report(job, format)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return Response(content=content, media_type=content_type)


@app.get(
    "/api/profiles",
    summary="Scan profiles discovered on this host",
    dependencies=_guarded,
)
def api_list_profiles() -> list[dict]:
    """Profile names/paths usable as the scan `profile` parameter."""
    return list_profiles()


def scan_host_now(
    host_id: str, overrides: dict, actor: str = "scheduler"
) -> tuple[ScanJob, dict | None]:
    """Run a saved-host scan synchronously with persistence (scheduler path)."""
    base, run_params = resolve_host_scan(host_id, overrides)
    job = start_scan({**base, "password": run_params.get("password", "")})
    _run_job(job, run_params, host_id, actor)
    return job, (job.report if job.status == "done" else None)


def _schedule_public(row: dict) -> SchedulePublic:
    return SchedulePublic(
        id=str(row["id"]),
        host_id=str(row["host_id"]),
        name=str(row["name"]),
        cron=str(row["cron"]),
        profile=str(row.get("profile") or ""),
        has_webhook=bool(row.get("webhook_url")),
        notify_on=str(row["notify_on"]),
        min_index=row.get("min_index"),
        enabled=int(row["enabled"]),
        last_run=row.get("last_run"),
        next_run=row.get("next_run"),
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
    )


def _compliance_controls_payload(framework: str) -> dict:
    """Shared control-catalog payload for legacy and v1 compliance routes."""
    from .compliance import FRAMEWORKS, framework_by_ref

    try:
        active = framework_by_ref(framework)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="unknown framework") from exc
    payload = {
        "benchmark": f"{active.title} {active.version}",
        "framework": active.id,
        "framework_ref": active.ref,
        "deprecated": active.deprecated,
        "superseded_by": active.superseded_by,
        "frameworks": sorted(FRAMEWORKS),
        "controls": active.titles,
        "mapping": {
            tid: [{"control": c, "level": lvl} for c, lvl in mappings]
            for tid, mappings in active.mapping.items()
        },
        "unmapped": active.unmapped,
    }
    if active.coverage_statement:
        payload["coverage_statement"] = active.coverage_statement
    return payload


def _latest_completed_report_entry(host_id: str) -> tuple[str, dict] | None:
    """Newest completed stored report id and payload for a host, if any."""
    import json as _json

    for row in get_store().list_reports(host_id, limit=20):
        if row["status"] == "done":
            full = get_store().get_report(row["id"])
            if full and full.get("report_json"):
                parsed: dict = _json.loads(full["report_json"])
                return str(row["id"]), parsed
    return None


def _latest_completed_report(host_id: str) -> dict | None:
    """Newest completed stored report payload for a host, if any."""
    entry = _latest_completed_report_entry(host_id)
    return entry[1] if entry else None


def _check_compliance_framework(framework: str) -> None:
    """Reject an unknown framework id before loading a report."""
    from .compliance import framework_by_ref

    if framework == "auto":
        return
    try:
        framework_by_ref(framework)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="unknown framework") from exc


def _normalize_waiver_framework(framework: str) -> str:
    """Resolve a waiver framework id/ref; auto is not valid for a waiver."""
    from .compliance import framework_by_ref

    if framework.strip() == "auto":
        raise HTTPException(
            status_code=400, detail="framework must be explicit for waivers"
        )
    try:
        return framework_by_ref(framework).id
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="unknown framework") from exc


def _public_waiver(row: dict, now: float | None = None) -> dict:
    """Operator-facing waiver metadata with a computed lifecycle status."""
    from .compliance import waiver_status

    return {
        "id": str(row["id"]),
        "host_id": str(row["host_id"]),
        "framework": str(row["framework"]),
        "control": str(row["control"]),
        "reason": str(row["reason"]),
        "approver": str(row["approver"]),
        "created_by": str(row.get("created_by", "")),
        "created_at": float(row["created_at"]),
        "expires_at": float(row["expires_at"]),
        "revoked_at": row.get("revoked_at"),
        "revoked_by": str(row.get("revoked_by", "")),
        "status": waiver_status(row, now),
    }


def _host_waivers(host_id: str, active_only: bool = False) -> list[dict]:
    """All or only currently active waivers stored for one host."""
    return get_store().list_compliance_waivers(host_id, active_only=active_only)


def _host_compliance_payload(host_id: str, framework: str) -> dict:
    """Shared host-score payload for legacy and v1 compliance routes."""
    from .compliance import compliance_summary

    _check_compliance_framework(framework)
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    latest = _latest_completed_report_entry(host_id)
    if latest is None:
        raise HTTPException(status_code=409, detail="no completed report")
    report_id, report = latest
    try:
        result = compliance_summary(
            report, framework, waivers=_host_waivers(host_id, active_only=True)
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["host_id"] = host_id
    result["report_id"] = report_id
    return result


def _host_compliance_evidence_payload(
    host_id: str, framework: str, redact: str
) -> dict:
    """Per-control evidence payload with optional redaction."""
    from .compliance import compliance_evidence
    from .redaction import parse_redact_kinds

    _check_compliance_framework(framework)
    try:
        kinds = parse_redact_kinds(redact)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    latest = _latest_completed_report(host_id)
    if latest is None:
        raise HTTPException(status_code=409, detail="no completed report")
    try:
        result = compliance_evidence(
            latest,
            framework,
            kinds,
            waivers=_host_waivers(host_id, active_only=True),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result["host_id"] = host_id
    return result


def _host_compliance_trend_payload(host_id: str, framework: str, limit: int) -> dict:
    """Score a host's recent completed reports, oldest first, with deltas."""
    import json as _json

    from .compliance import compliance_trend

    _check_compliance_framework(framework)
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    entries = []
    for row in get_store().list_reports(host_id, limit=min(500, limit * 2)):
        if row["status"] != "done":
            continue
        full = get_store().get_report(row["id"])
        if full and full.get("report_json"):
            entries.append(
                {
                    "report_id": row["id"],
                    "created_at": row["created_at"],
                    "report": _json.loads(full["report_json"]),
                }
            )
        if len(entries) >= limit:
            break
    if not entries:
        raise HTTPException(status_code=409, detail="no completed report")
    return compliance_trend(
        entries,
        framework,
        limit,
        waivers=_host_waivers(host_id, active_only=True),
    )


@app.get(
    "/api/compliance/v1/hosts/{host_id}/trend",
    summary="Compliance score trend for a host's recent reports (API v1)",
    dependencies=_guarded,
)
def api_compliance_v1_host_trend(
    host_id: str,
    framework: str = "auto",
    limit: int = Query(default=20, ge=1, le=100),
) -> dict:
    """Score-over-time points and per-section deltas under the v1 namespace."""
    return {
        "api_version": "v1",
        "host_id": host_id,
        **_host_compliance_trend_payload(host_id, framework, limit),
    }


@app.get(
    "/api/hosts/{host_id}/compliance/trend",
    summary="Compliance score trend for a host's recent reports (legacy alias)",
    dependencies=_guarded,
)
def api_host_compliance_trend(
    host_id: str,
    framework: str = "auto",
    limit: int = Query(default=20, ge=1, le=100),
) -> dict:
    """Legacy alias for the versioned host compliance trend route."""
    return _host_compliance_trend_payload(host_id, framework, limit)


@app.get(
    "/api/compliance/v1/hosts/{host_id}/evidence",
    summary="Per-control evidence for a host's latest report (API v1)",
    dependencies=_guarded,
)
def api_compliance_v1_host_evidence(
    host_id: str,
    framework: str = "auto",
    redact: str = "",
) -> dict:
    """Export the evidence behind each control verdict (optionally redacted).

    ``redact`` accepts the same comma-separated kinds as the CLI
    ``--redact`` flag (``hosts``, ``ips``, ``users``).
    """
    return {
        "api_version": "v1",
        **_host_compliance_evidence_payload(host_id, framework, redact),
    }


@app.get(
    "/api/compliance/controls",
    summary="Compliance control catalogs (legacy alias)",
    dependencies=_guarded,
)
def api_compliance_controls(framework: str = "cis-ubuntu22") -> dict:
    """Test-ID mappings per framework (best effort, unmapped listed)."""
    return _compliance_controls_payload(framework)


@app.get(
    "/api/compliance/v1/frameworks",
    summary="Versioned compliance framework catalog",
    dependencies=_guarded,
)
def api_compliance_v1_frameworks() -> dict:
    """Pinned benchmark ids, versions, and mapping counts (API v1)."""
    from .compliance import framework_catalog

    return {"api_version": "v1", "frameworks": framework_catalog()}


@app.get(
    "/api/compliance/v1/controls",
    summary="Versioned compliance control catalog",
    dependencies=_guarded,
)
def api_compliance_v1_controls(framework: str = "cis-ubuntu22") -> dict:
    """Test-ID mappings per framework under the stable v1 namespace."""
    return {"api_version": "v1", **_compliance_controls_payload(framework)}


@app.get(
    "/api/compliance/v1/hosts/{host_id}",
    summary="Versioned compliance score for a host's latest report",
    dependencies=_guarded,
)
def api_compliance_v1_host(host_id: str, framework: str = "auto") -> dict:
    """Score the host's latest completed report under the v1 namespace."""
    return {"api_version": "v1", **_host_compliance_payload(host_id, framework)}


@app.get(
    "/api/hosts/{host_id}/compliance",
    summary="Compliance score for a host's latest report (legacy alias)",
    dependencies=_guarded,
)
def api_host_compliance(host_id: str, framework: str = "auto") -> dict:
    """Score the host's latest completed report (auto-detects distro)."""
    return _host_compliance_payload(host_id, framework)


@app.get(
    "/api/compliance/v1/hosts/{host_id}/waivers",
    summary="List compliance risk-acceptance waivers for a host (API v1)",
    dependencies=_guarded,
)
def api_compliance_v1_host_waivers(
    host_id: str,
    framework: str = "",
    active_only: bool = False,
) -> dict:
    """List waivers with computed active/expired/revoked lifecycle status."""
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    normalized = _normalize_waiver_framework(framework) if framework else None
    rows = get_store().list_compliance_waivers(
        host_id, framework=normalized, active_only=active_only
    )
    return {
        "api_version": "v1",
        "host_id": host_id,
        "waivers": [_public_waiver(row) for row in rows],
    }


@app.post(
    "/api/compliance/v1/hosts/{host_id}/waivers",
    summary="Create a time-boxed compliance waiver (API v1)",
    dependencies=_guarded,
    status_code=201,
)
def api_create_compliance_waiver(
    host_id: str,
    data: ComplianceWaiverCreate,
    actor: str = Depends(require_token),
) -> dict:
    """Risk-accept one control until ``expires_at`` with a named approver."""
    import math

    from .compliance import framework_by_ref

    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    framework = _normalize_waiver_framework(data.framework)
    active = framework_by_ref(framework)
    control = data.control.strip()
    known_controls = set(active.titles)
    known_controls.update(
        name for mappings in active.mapping.values() for name, _level in mappings
    )
    if control not in known_controls:
        raise HTTPException(status_code=400, detail="unknown control for framework")
    reason = data.reason.strip()
    if not reason:
        raise HTTPException(status_code=400, detail="reason is required")
    approver = data.approver.strip()
    if not approver:
        raise HTTPException(status_code=400, detail="approver is required")
    now = time.time()
    if not math.isfinite(data.expires_at) or data.expires_at <= now:
        raise HTTPException(status_code=400, detail="expires_at must be in the future")
    existing = get_store().list_compliance_waivers(
        host_id, framework=framework, active_only=True
    )
    if any(row["control"] == control for row in existing):
        raise HTTPException(
            status_code=409, detail="active waiver already exists for this control"
        )
    created = get_store().create_compliance_waiver(
        host_id,
        framework,
        control,
        reason,
        approver,
        data.expires_at,
        created_by=actor,
    )
    _audit(
        actor,
        "compliance.waiver.create",
        "host",
        host_id,
        json.dumps(
            {
                "waiver_id": created["id"],
                "framework": framework,
                "control": control,
                "approver": approver,
                "expires_at": data.expires_at,
                "reason": reason,
            },
            sort_keys=True,
        ),
    )
    return {"api_version": "v1", "waiver": _public_waiver(created)}


@app.delete(
    "/api/compliance/v1/waivers/{waiver_id}",
    summary="Revoke a compliance waiver (API v1)",
    dependencies=_guarded,
)
def api_revoke_compliance_waiver(
    waiver_id: str, actor: str = Depends(require_token)
) -> dict:
    """Revoke an active waiver immediately and record who did it."""
    row = get_store().get_compliance_waiver(waiver_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown waiver")
    if row.get("revoked_at") is not None:
        raise HTTPException(status_code=409, detail="waiver already revoked")
    updated = get_store().revoke_compliance_waiver(waiver_id, revoked_by=actor)
    assert updated is not None
    _audit(
        actor,
        "compliance.waiver.revoke",
        "host",
        str(row["host_id"]),
        json.dumps(
            {
                "waiver_id": waiver_id,
                "framework": row["framework"],
                "control": row["control"],
                "approver": row["approver"],
            },
            sort_keys=True,
        ),
    )
    return {"api_version": "v1", "waiver": _public_waiver(updated)}


def _host_public(row: dict) -> HostPublic:
    return HostPublic(
        id=str(row["id"]),
        name=str(row["name"]),
        hostname=str(row["hostname"]),
        port=int(row["port"]),
        username=str(row["username"]),
        auth=str(row["auth"]),
        has_key=int(row["has_key"]),
        jump_hostname=str(row.get("jump_hostname") or ""),
        jump_port=int(row.get("jump_port") or 22),
        jump_username=str(row.get("jump_username") or ""),
        jump_auth=str(row.get("jump_auth") or "password"),
        has_jump_key=int(row.get("has_jump_key") or 0),
        tags=decode_tags(row.get("tags")),
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
    )


@app.get(
    "/api/hosts",
    response_model=list[HostPublic],
    summary="List saved hosts",
    dependencies=_guarded,
)
def api_list_hosts(
    host: str | None = None,
    tag: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int | None = Query(default=None, ge=1, le=MAX_HOST_PAGE),
    offset: int = Query(default=0, ge=0),
) -> list[HostPublic]:
    """Saved hosts (metadata only; key bytes never exposed).

    Filters match host name/hostname substrings, one normalized host tag
    and created-at range; the default response still includes every saved
    host.
    """
    start, end = _time_range(since, until)
    try:
        rows = get_store().list_hosts(
            host=host,
            since=start,
            until=end,
            limit=limit,
            offset=offset,
            tag=tag,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [_host_public(row) for row in rows]


@app.get(
    "/api/hosts/export",
    dependencies=_guarded,
    summary="Export saved hosts as CSV or JSON",
)
def api_export_hosts(
    format: str = "json",  # pylint: disable=redefined-builtin
) -> Response:
    """Inventory of saved hosts. Keys and passwords are never included."""
    kind = format.strip().lower()
    rows = sorted(
        get_store().list_hosts(),
        key=lambda row: (
            str(row["name"]).lower(),
            str(row["hostname"]),
            str(row["username"]),
        ),
    )
    if kind == "csv":
        return Response(
            content=render_csv(rows),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="auditless-hosts.csv"'
            },
        )
    if kind == "json":
        return JSONResponse(
            content=render_json(rows),
            headers={
                "Content-Disposition": 'attachment; filename="auditless-hosts.json"'
            },
        )
    raise HTTPException(status_code=400, detail="format must be csv or json")


@app.post(
    "/api/hosts/import",
    dependencies=_guarded,
    response_model=HostImportResult,
    summary="Import hosts from CSV or JSON",
)
def api_import_hosts(
    data: HostImportRequest, actor: str = Depends(require_token)
) -> HostImportResult:
    """Create or update hosts from an inventory.

    Each invalid row is reported and skipped. Valid rows still apply.
    Re-importing a hostname and username updates that saved host.
    Passwords and private keys are rejected and never stored.
    """
    try:
        parsed, issues = parse_inventory(data.format, data.text, data.hosts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    planned, conflicts = plan_import(parsed, get_store().list_hosts())
    issues.extend(conflicts)
    created: list[HostPublic] = []
    updated: list[HostPublic] = []
    for host_id, row in planned:
        try:
            saved = get_store().upsert_host(
                row.name,
                row.hostname,
                row.username,
                row.port,
                row.auth,
                host_id=host_id,
                jump_hostname=row.jump_hostname,
                jump_port=row.jump_port,
                jump_username=row.jump_username,
                jump_auth=row.jump_auth,
                tags=list(row.tags),
            )
        except ValueError as exc:
            issues.append(RowIssue(row.row, str(exc)))
            continue
        public = _host_public(saved)
        if host_id:
            updated.append(public)
            _audit(actor, "host.update", "host", host_id, saved["hostname"])
        else:
            created.append(public)
            _audit(actor, "host.create", "host", saved["id"], saved["hostname"])
    issues.sort(key=lambda item: item.row)
    _audit(
        actor,
        "host.import",
        "host",
        "",
        f"created={len(created)} updated={len(updated)} errors={len(issues)}",
    )
    return HostImportResult(
        created=created,
        updated=updated,
        errors=[HostImportError(row=item.row, detail=item.detail) for item in issues],
    )


@app.post(
    "/api/hosts",
    dependencies=_guarded,
    response_model=HostPublic,
    status_code=201,
    summary="Register a host",
)
def api_create_host(
    data: HostCreate, actor: str = Depends(require_token)
) -> HostPublic:
    """Save a host for key auth and report history."""
    if data.auth not in ("password", "key"):
        raise HTTPException(status_code=400, detail="auth must be 'password' or 'key'")
    if data.jump_auth not in ("password", "key"):
        raise HTTPException(
            status_code=400, detail="jump_auth must be 'password' or 'key'"
        )
    try:
        row = get_store().upsert_host(
            data.name,
            data.hostname,
            data.username,
            data.port,
            data.auth,
            jump_hostname=data.jump_hostname,
            jump_port=data.jump_port,
            jump_username=data.jump_username,
            jump_auth=data.jump_auth,
            tags=data.tags,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit(actor, "host.create", "host", row["id"], row["hostname"])
    return _host_public(row)


@app.get(
    "/api/hosts/{host_id}",
    response_model=HostPublic,
    summary="Fetch one host",
    dependencies=_guarded,
)
def api_get_host(host_id: str) -> HostPublic:
    """Fetch host metadata (never key bytes)."""
    row = get_store().get_host(host_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown host")
    return _host_public(row)


@app.patch(
    "/api/hosts/{host_id}",
    response_model=HostPublic,
    summary="Update a host",
    dependencies=_guarded,
)
def api_update_host(
    host_id: str, data: HostUpdate, actor: str = Depends(require_token)
) -> HostPublic:
    """Partial host update; changing auth to password drops nothing else."""
    row = get_store().get_host(host_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown host")
    if data.auth is not None and data.auth not in ("password", "key"):
        raise HTTPException(status_code=400, detail="auth must be 'password' or 'key'")
    if data.jump_auth is not None and data.jump_auth not in ("password", "key"):
        raise HTTPException(
            status_code=400, detail="jump_auth must be 'password' or 'key'"
        )
    tags: list[str] | None = None
    if data.tags is not None:
        try:
            tags = normalize_tags(data.tags)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    updated = get_store().upsert_host(
        data.name or row["name"],
        data.hostname or row["hostname"],
        data.username or row["username"],
        data.port if data.port is not None else row["port"],
        data.auth or row["auth"],
        host_id=host_id,
        jump_hostname=(
            data.jump_hostname
            if data.jump_hostname is not None
            else row["jump_hostname"]
        ),
        jump_port=data.jump_port if data.jump_port is not None else row["jump_port"],
        jump_username=(
            data.jump_username
            if data.jump_username is not None
            else row["jump_username"]
        ),
        jump_auth=data.jump_auth or row["jump_auth"],
        tags=tags,
    )
    _audit(actor, "host.update", "host", host_id)
    return _host_public(updated)


@app.delete(
    "/api/hosts/{host_id}", summary="Delete a host and its key", dependencies=_guarded
)
def api_delete_host(host_id: str, actor: str = Depends(require_token)) -> dict:
    """Remove a host record and any stored key material."""
    if not get_store().delete_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    _audit(actor, "host.delete", "host", host_id)
    return {"deleted": host_id}


@app.put(
    "/api/hosts/{host_id}/key",
    summary="Store a host private key",
    dependencies=_guarded,
)
def api_put_host_key(
    host_id: str,
    data: KeyUpload,
    actor: str = Depends(require_token),
    kind: str = "host",
) -> dict:
    """Save key bytes with owner-only permissions (write-only endpoint)."""
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    if not data.key.strip():
        raise HTTPException(status_code=400, detail="empty key")
    try:
        get_store().set_host_key(host_id, data.key, kind=kind)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="unknown host") from exc
    _audit(actor, f"key.store.{kind}", "host", host_id)
    return {"host_id": host_id, "has_key": True}


@app.get(
    "/api/hosts/{host_id}/key",
    summary="Key presence (never the key)",
    dependencies=_guarded,
)
def api_get_host_key(host_id: str, kind: str = "host") -> dict:
    """Whether key bytes are stored. The key itself is never returned."""
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    try:
        present = get_store().has_host_key(host_id, kind=kind)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="unknown host") from exc
    return {"host_id": host_id, "has_key": present}


@app.delete(
    "/api/hosts/{host_id}/key", summary="Remove a stored key", dependencies=_guarded
)
def api_delete_host_key(
    host_id: str, actor: str = Depends(require_token), kind: str = "host"
) -> dict:
    """Delete stored key bytes (host record kept, flag cleared)."""
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    try:
        get_store().clear_host_key(host_id, kind=kind)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="unknown host") from exc
    _audit(actor, f"key.delete.{kind}", "host", host_id)
    return {"host_id": host_id, "has_key": False}


@app.get(
    "/api/reports",
    summary="Persisted scan reports, newest first",
    dependencies=_guarded,
)
def api_list_reports(
    host_id: str | None = None,
    host: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    limit: int = Query(default=50, ge=1, le=MAX_REPORT_PAGE),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """Stored report summaries, optionally filtered by host, status or time.

    ``host_id`` matches a saved host exactly; ``host`` matches a hostname
    substring. Defaults keep the historical newest-first 50-row response.
    """
    status = _status_filter(status, REPORT_STATUSES)
    start, end = _time_range(since, until)
    return get_store().list_reports(
        host_id,
        limit=limit,
        offset=offset,
        status=status,
        host=host,
        since=start,
        until=end,
    )


@app.get(
    "/api/reports/{report_id}",
    summary="Fetch one persisted report",
    dependencies=_guarded,
)
def api_get_stored_report(report_id: str) -> dict:
    """Full stored report including the JSON payload."""
    import json as _json

    row = get_store().get_report(report_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown report")
    payload = dict(row)
    if payload.get("report_json"):
        payload["report"] = _json.loads(payload["report_json"])
    del payload["report_json"]
    return payload


@app.delete(
    "/api/reports/{report_id}",
    summary="Forget a persisted report",
    dependencies=_guarded,
)
def api_delete_stored_report(
    report_id: str, actor: str = Depends(require_token)
) -> dict:
    """Remove a stored report."""
    if not get_store().delete_report(report_id):
        raise HTTPException(status_code=404, detail="unknown report")
    _audit(actor, "report.delete", "report", report_id)
    return {"deleted": report_id}


@app.get(
    "/api/reports/{report_id}/report",
    summary="Persisted report re-rendered",
    dependencies=_guarded,
)
def api_get_stored_report_rendered(
    report_id: str, format: str = "json"  # pylint: disable=redefined-builtin
) -> Response:
    """Stored report rendered as json, md, text, html or pdf."""
    import json as _json

    row = get_store().get_report(report_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown report")
    if not row.get("report_json"):
        raise HTTPException(status_code=409, detail="scan did not complete")
    try:
        content, content_type = render_report_dict(
            _json.loads(row["report_json"]), format
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(content=content, media_type=content_type)


@app.get(
    "/api/diff", summary="Diff two reports (fixed vs regressed)", dependencies=_guarded
)
def api_diff_reports(from_id: str, to_id: str) -> dict:
    """Check-by-check progress between two stored reports."""
    import json as _json

    rows = [get_store().get_report(rid) for rid in (from_id, to_id)]
    if rows[0] is None or rows[1] is None:
        raise HTTPException(status_code=404, detail="unknown report id")
    if not rows[0].get("report_json") or not rows[1].get("report_json"):
        raise HTTPException(status_code=409, detail="report incomplete")
    result = diff_reports(
        _json.loads(rows[0]["report_json"]), _json.loads(rows[1]["report_json"])
    )
    result["from"] = {"id": from_id, "hostname": rows[0]["hostname"]}
    result["to"] = {"id": to_id, "hostname": rows[1]["hostname"]}
    return result


@app.get(
    "/api/schedules",
    response_model=list[SchedulePublic],
    summary="List scan schedules",
    dependencies=_guarded,
)
def api_list_schedules() -> list[SchedulePublic]:
    """Unattended scan schedules (webhook URLs never exposed)."""
    return [_schedule_public(row) for row in get_store().list_schedules()]


@app.post(
    "/api/schedules",
    response_model=SchedulePublic,
    status_code=201,
    summary="Create a scan schedule",
    dependencies=_guarded,
)
def api_create_schedule(
    data: ScheduleCreate, actor: str = Depends(require_token)
) -> SchedulePublic:
    """Schedule recurring scans for a saved host (cron validated)."""
    try:
        row = get_store().create_schedule(
            data.host_id,
            data.name,
            data.cron,
            data.profile,
            data.webhook_url,
            data.notify_on,
            data.min_index,
            data.enabled,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _audit(actor, "schedule.create", "schedule", row["id"], row["name"])
    return _schedule_public(row)


@app.get(
    "/api/schedules/{schedule_id}",
    response_model=SchedulePublic,
    summary="Fetch one schedule",
    dependencies=_guarded,
)
def api_get_schedule(schedule_id: str) -> SchedulePublic:
    """Fetch schedule metadata (never the webhook URL)."""
    row = get_store().get_schedule(schedule_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown schedule")
    return _schedule_public(row)


@app.patch(
    "/api/schedules/{schedule_id}",
    response_model=SchedulePublic,
    summary="Update a schedule",
    dependencies=_guarded,
)
def api_update_schedule(
    schedule_id: str, data: ScheduleUpdate, actor: str = Depends(require_token)
) -> SchedulePublic:
    """Partial update; changing cron recomputes the next run."""
    try:
        row = get_store().update_schedule(
            schedule_id,
            **{k: v for k, v in data.model_dump().items() if v is not None},
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if row is None:
        raise HTTPException(status_code=404, detail="unknown schedule")
    _audit(actor, "schedule.update", "schedule", schedule_id)
    return _schedule_public(row)


@app.delete(
    "/api/schedules/{schedule_id}", summary="Delete a schedule", dependencies=_guarded
)
def api_delete_schedule(schedule_id: str, actor: str = Depends(require_token)) -> dict:
    """Remove an unattended schedule."""
    if not get_store().delete_schedule(schedule_id):
        raise HTTPException(status_code=404, detail="unknown schedule")
    _audit(actor, "schedule.delete", "schedule", schedule_id)
    return {"deleted": schedule_id}


@app.post(
    "/api/schedules/{schedule_id}/run",
    response_model=ScanJobPublic,
    status_code=201,
    summary="Trigger a scheduled scan now",
    dependencies=_guarded,
)
def api_run_schedule_now(
    schedule_id: str, actor: str = Depends(require_token)
) -> ScanJobPublic:
    """Run a schedule's host immediately (same pipeline, persisted)."""
    row = get_store().get_schedule(schedule_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown schedule")
    try:
        job, _ = scan_host_now(
            row["host_id"], {"profile": row.get("profile") or ""}, actor
        )
    except (KeyError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _public_job(job, include_report=True)


@app.get(
    "/api/hosts/{host_id}/trend",
    summary="Hardening-index history for a host",
    dependencies=_guarded,
)
def api_host_trend(host_id: str, limit: int = 100) -> list[dict]:
    """Chronological hardening scores for charting progress."""
    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    rows = get_store().list_reports(host_id, max(1, min(limit, 500)))
    return [
        {
            "report_id": r["id"],
            "created_at": r["created_at"],
            "hardening_index": r["hardening_index"],
            "status": r["status"],
        }
        for r in reversed(rows)
    ]


@app.get(
    "/api/hosts/{host_id}/remediation-history",
    summary="Per-host remediation history",
    dependencies=_guarded,
)
def api_host_remediation_history(
    host_id: str,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    """Remediation attempts for a saved host with before/after index."""
    from .remediations import remediation_history

    if not get_store().get_host(host_id):
        raise HTTPException(status_code=404, detail="unknown host")
    return remediation_history(get_store(), host_id, limit)


@app.get(
    "/api/search",
    summary="Search hosts, reports, check IDs and CVE strings",
    dependencies=_guarded,
)
def api_search(
    q: str = Query(..., min_length=1, max_length=200),
    limit: int = Query(default=20, ge=1, le=50),
) -> dict:
    """Global search over saved hosts, stored report metadata and checks.

    Report bodies are scanned only to identify matching checks; raw
    details, credentials and command output never leave the server. This
    keeps CVE lookups useful without turning search into an evidence dump.
    """
    from .test_ids import CHECK_TEST_IDS

    needle = q.strip().lower()
    if not needle:
        raise HTTPException(status_code=400, detail="query is required")
    store = get_store()
    hosts = [
        {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "hostname": str(row["hostname"]),
        }
        for row in store.list_hosts()
        if needle
        in " ".join(
            str(row.get(key, "")) for key in ("name", "hostname", "username")
        ).lower()
    ][:limit]

    reports: list[dict[str, Any]] = []
    for row in store.list_reports(limit=200):
        if len(reports) >= limit:
            break
        hostname = str(row.get("hostname") or "")
        matched_checks: list[dict[str, str]] = []
        if needle not in hostname.lower() and needle not in str(row["id"]).lower():
            stored = store.get_report(str(row["id"]))
            payload = (stored or {}).get("report_json") or ""
            if needle not in payload.lower():
                continue
            try:
                parsed = json.loads(payload)
            except ValueError:
                parsed = {}
            for check in parsed.get("checks", []):
                haystack = " ".join(
                    str(check.get(key, ""))
                    for key in (
                        "test_id",
                        "category",
                        "item",
                        "status",
                        "details",
                        "recommendation",
                    )
                ).lower()
                if needle in haystack:
                    matched_checks.append(
                        {
                            "test_id": str(check.get("test_id", "")),
                            "item": str(check.get("item", "")),
                            "status": str(check.get("status", "")),
                        }
                    )
                    if len(matched_checks) >= 5:
                        break
        reports.append(
            {
                "id": str(row["id"]),
                "hostname": hostname,
                "status": str(row.get("status") or ""),
                "created_at": row.get("created_at"),
                "hardening_index": row.get("hardening_index"),
                "checks": matched_checks,
            }
        )

    checks = [
        {"test_id": test_id, "name": function}
        for function, test_id in CHECK_TEST_IDS.items()
        if needle in test_id.lower() or needle in function.lower()
    ]
    return {
        "query": q,
        "hosts": hosts,
        "reports": reports,
        "checks": checks[:limit],
    }


@app.post(
    "/api/maintenance/backup",
    summary="Snapshot the database",
    dependencies=_guarded,
)
def api_backup(actor: str = Depends(require_token)) -> dict:
    """Best-effort SQLite snapshot (pruned server-side)."""
    dest = get_store().backup()
    _audit(actor, "maintenance.backup", "backup", dest.name)
    return {"path": dest.name, "bytes": dest.stat().st_size}


@app.get(
    "/api/remediations",
    summary="Remediation catalog (dry-run scripts)",
    dependencies=_guarded,
)
def api_remediation_catalog() -> list[dict]:
    """All available fixes with their exact scripts (nothing executes)."""
    from .remediations import REMEDIATIONS

    return [
        {
            "id": r.id,
            "title": r.title,
            "risk": r.risk,
            "risk_badges": r.badges,
            "approval_policy": r.approval_policy,
            "description": r.description,
            "preconditions": r.preconditions,
            "services": list(r.services),
            "test_ids": r.test_ids,
            "script": list(r.script),
            "preflight": list(r.preflight),
            "preview_files": r.preview_files,
            "dangerous_patterns": r.dangerous_patterns,
            "requires_confirmation": r.requires_confirmation,
        }
        for r in REMEDIATIONS
    ]


@app.get(
    "/api/remediation/metrics",
    summary="Remediation MTTR and fix success rate",
    dependencies=_guarded,
)
def api_remediation_metrics() -> dict:
    """Aggregate remediation outcomes from the latest 1000 audit records."""
    from .remediations import remediation_metrics

    return remediation_metrics(get_store())


class RemediationApply(BaseModel):
    """Approval to execute a proposal on a host (password write-only)."""

    host_id: str
    password: SecretStr | None = Field(
        default=None,
        description="SSH/sudo password (memory-only; key hosts may omit).",
    )
    confirmation: str | None = Field(
        default=None,
        description="Exact remediation id typed by the approver for dangerous fixes.",
    )


class RemediationRollbackRequest(BaseModel):
    """Host target for restoring the pre-apply rollback snapshot."""

    host_id: str
    password: SecretStr | None = Field(
        default=None,
        description="SSH/sudo password (memory-only; key hosts may omit).",
    )


@app.post(
    "/api/reports/{report_id}/remediations",
    summary="Propose fixes for a report (dry-run)",
    dependencies=_guarded,
)
def api_propose_remediations(
    report_id: str, actor: str = Depends(require_token)
) -> list[dict]:
    """Match failed checks to catalog entries; returns scripts, runs nothing."""
    import json as _json
    import uuid as _uuid

    from .remediations import propose_for_report

    row = get_store().get_report(report_id)
    if row is None:
        raise HTTPException(status_code=404, detail="unknown report")
    if not row.get("report_json"):
        raise HTTPException(status_code=409, detail="report incomplete")
    proposals = []
    for proposal in propose_for_report(_json.loads(row["report_json"])):
        proposal = dict(proposal)
        proposal["proposal_id"] = _uuid.uuid4().hex[:12]
        proposal["report_id"] = report_id
        with _proposals_lock:
            _proposals[proposal["proposal_id"]] = proposal
        _audit(
            actor,
            "remediation.propose",
            "remediation",
            proposal["proposal_id"],
            proposal["remediation_id"],
        )
        _audit(
            actor,
            "remediation.context",
            "remediation",
            proposal["proposal_id"],
            report_id,
        )
        proposals.append(proposal)
    return proposals


class RemediationPreviewRequest(BaseModel):
    """Target host for a read-only dry-run diff preview (password write-only)."""

    host_id: str
    password: SecretStr | None = Field(
        default=None,
        description="SSH/sudo password (memory-only; key hosts may omit).",
    )


@app.post(
    "/api/remediations/{proposal_id}/preview",
    summary="Dry-run unified diff preview before applying a fix",
    dependencies=_guarded,
)
def api_preview_remediation(proposal_id: str, data: RemediationPreviewRequest) -> dict:
    """Fetch target files read-only and render the unified diff a fix would make."""
    from .checks import _run, reset_command_cache
    from .remediations import (
        REMEDIATIONS,
        preview_fetch_command,
        preview_remediation,
    )
    from .ssh_client import SSHSession

    with _proposals_lock:
        proposal = _proposals.get(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail="unknown proposal")
    entry = next(
        (r for r in REMEDIATIONS if r.id == proposal.get("remediation_id")), None
    )
    if entry is None:
        raise HTTPException(status_code=404, detail="unknown remediation")
    try:
        base, run_params = resolve_host_scan(
            data.host_id,
            {"password": data.password.get_secret_value() if data.password else ""},
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    password = run_params.get("password", "")
    fetched: dict[str, str] = {}
    fetch_error = ""
    try:
        try:
            with SSHSession(
                hostname=base["hostname"],
                username=base["username"],
                password=password,
                port=base["port"],
                timeout=10.0,
                key_path=base.get("key_path") or None,
            ) as ssh:
                reset_command_cache()
                for path in entry.preview_files:
                    code, out, err = _run(
                        ssh,
                        preview_fetch_command(path),
                        password,
                        use_cache=False,
                    )
                    if code == 0:
                        fetched[path] = out
                    elif code != 3:
                        fetch_error = f"{path}: {(err or out)[-200:]}"
                        break
        except Exception as exc:
            raise HTTPException(
                status_code=502, detail=f"preview fetch failed: {exc}"
            ) from exc
    finally:
        _scrub_temp_key(base)
    if fetch_error:
        raise HTTPException(
            status_code=502, detail=f"preview fetch failed for {fetch_error}"
        )
    result = preview_remediation(entry, fetched)
    result["proposal_id"] = proposal_id
    result["host_id"] = data.host_id
    return result


@app.post(
    "/api/remediations/{proposal_id}/apply",
    summary="Approve and execute a fix, then verify",
    dependencies=_guarded,
)
def api_apply_remediation(
    proposal_id: str, data: RemediationApply, actor: str = Depends(require_token)
) -> dict:
    """Execute the proposal script over SSH, then start a verify rescan.

    Returns per-command results plus the verification job id; poll the
    job and diff to prove the finding flipped. Touched preview files are
    snapshotted before the fix runs so ``.../rollback`` can restore them.
    """
    from .checks import _run, reset_command_cache
    from .remediations import preview_fetch_command
    from .ssh_client import SSHSession, invalidate_sessions

    with _proposals_lock:
        proposal = _proposals.get(proposal_id)
    if proposal is None:
        raise HTTPException(status_code=404, detail="unknown proposal")
    if proposal.get("requires_confirmation"):
        expected = proposal["remediation_id"]
        if (data.confirmation or "").strip() != expected:
            raise HTTPException(
                status_code=400,
                detail=f"dangerous fix requires typed confirmation: {expected}",
            )
    try:
        base, run_params = resolve_host_scan(
            data.host_id,
            {"password": data.password.get_secret_value() if data.password else ""},
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    _audit(
        actor,
        "remediation.host",
        "remediation",
        proposal_id,
        data.host_id,
    )
    _audit(
        actor,
        "remediation.approve",
        "remediation",
        proposal_id,
        proposal["remediation_id"],
    )
    password = run_params.get("password", "")
    preflight_results = []
    results = []
    failed_preflight = ""
    snapshot: dict[str, str | None] = {}
    snapshot_failure = ""
    try:
        with SSHSession(
            hostname=base["hostname"],
            username=base["username"],
            password=password,
            port=base["port"],
            timeout=10.0,
            key_path=base.get("key_path") or None,
        ) as ssh:
            reset_command_cache()
            for line in proposal.get("preflight", []):
                code, out, err = _run(ssh, line, password, use_cache=False)
                preflight_results.append(
                    {
                        "command": line,
                        "exit_code": code,
                        "stdout": out[-500:],
                        "stderr": err[-500:],
                    }
                )
                if code != 0:
                    failed_preflight = line
                    break
            if not failed_preflight:
                for path in proposal.get("preview_files", []):
                    code, out, err = _run(
                        ssh,
                        preview_fetch_command(path),
                        password,
                        use_cache=False,
                    )
                    if code == 0:
                        snapshot[path] = out
                    elif code == 3:
                        snapshot[path] = None
                    else:
                        snapshot_failure = f"{path}: {(err or out)[-200:]}"
                        break
            if not failed_preflight and not snapshot_failure:
                for line in proposal["script"]:
                    code, out, err = _run(ssh, line, password, use_cache=False)
                    results.append(
                        {
                            "command": line,
                            "exit_code": code,
                            "stdout": out[-500:],
                            "stderr": err[-500:],
                        }
                    )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"apply failed: {exc}") from exc

    if failed_preflight:
        _audit(
            actor,
            "remediation.preflight_failed",
            "remediation",
            proposal_id,
            proposal["remediation_id"],
        )
        raise HTTPException(
            status_code=409,
            detail={
                "message": "preflight failed; no fix commands were run",
                "command": failed_preflight,
                "results": preflight_results,
            },
        )
    if snapshot_failure:
        _audit(
            actor,
            "remediation.snapshot_failed",
            "remediation",
            proposal_id,
            proposal["remediation_id"],
        )
        raise HTTPException(
            status_code=409,
            detail={
                "message": "rollback snapshot failed; no fix commands were run",
                "error": snapshot_failure,
            },
        )

    with _proposals_lock:
        stored = _proposals.get(proposal_id)
        if stored is not None:
            stored["rollback_snapshot"] = snapshot
            stored["rollback_host_id"] = data.host_id

    # The fix may restart services (sshd); drop pooled sessions so the
    # verification rescan redials instead of racing a dying connection.
    invalidate_sessions(base["hostname"], base["port"], base["username"])
    _audit(
        actor,
        "remediation.apply",
        "remediation",
        proposal_id,
        proposal["remediation_id"],
    )

    job = start_scan({**base, "password": password})
    _audit(
        actor,
        "remediation.verify",
        "remediation",
        proposal_id,
        job.id,
    )
    worker = threading.Thread(
        target=_run_job, args=(job, {**run_params}, data.host_id, actor)
    )
    worker.daemon = True
    worker.start()
    return {
        "preflight": preflight_results,
        "results": results,
        "verification_job_id": job.id,
        "rollback_available": True,
        "snapshot_files": sorted(snapshot),
    }


@app.post(
    "/api/remediations/{proposal_id}/rollback",
    summary="Restore the pre-apply snapshot and verify with a rescan",
    dependencies=_guarded,
)
def api_rollback_remediation(
    proposal_id: str,
    data: RemediationRollbackRequest,
    actor: str = Depends(require_token),
) -> dict:
    """Restore files backed up before an apply, then start a verify rescan."""
    from .checks import _run, reset_command_cache
    from .remediations import rollback_commands
    from .ssh_client import SSHSession, invalidate_sessions

    with _proposals_lock:
        proposal = _proposals.get(proposal_id)
        snapshot = (
            dict(proposal["rollback_snapshot"])
            if proposal is not None and "rollback_snapshot" in proposal
            else None
        )
    if proposal is None:
        raise HTTPException(status_code=404, detail="unknown proposal")
    if snapshot is None:
        raise HTTPException(
            status_code=409,
            detail="no rollback snapshot; apply this fix before rolling back",
        )
    if proposal.get("rollback_host_id") != data.host_id:
        raise HTTPException(
            status_code=400,
            detail="rollback host must match the host that applied the fix",
        )
    try:
        base, run_params = resolve_host_scan(
            data.host_id,
            {"password": data.password.get_secret_value() if data.password else ""},
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    password = run_params.get("password", "")
    results = []
    try:
        with SSHSession(
            hostname=base["hostname"],
            username=base["username"],
            password=password,
            port=base["port"],
            timeout=10.0,
            key_path=base.get("key_path") or None,
        ) as ssh:
            reset_command_cache()
            for line in rollback_commands(snapshot):
                code, out, err = _run(ssh, line, password, use_cache=False)
                results.append(
                    {
                        "command": line,
                        "exit_code": code,
                        "stdout": out[-500:],
                        "stderr": err[-500:],
                    }
                )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"rollback failed: {exc}") from exc

    invalidate_sessions(base["hostname"], base["port"], base["username"])
    _audit(
        actor,
        "remediation.rollback",
        "remediation",
        proposal_id,
        proposal["remediation_id"],
    )
    job = start_scan({**base, "password": password})
    _audit(
        actor,
        "remediation.rollback_verify",
        "remediation",
        proposal_id,
        job.id,
    )
    worker = threading.Thread(
        target=_run_job, args=(job, {**run_params}, data.host_id, actor)
    )
    worker.daemon = True
    worker.start()
    return {
        "proposal_id": proposal_id,
        "results": results,
        "reverted_files": sorted(snapshot),
        "verification_job_id": job.id,
    }


class FleetScanRequest(BaseModel):
    """Launch scans across many hosts with bounded concurrency."""

    host_ids: list[str] | None = Field(
        default=None, description="Hosts to scan; default all saved hosts."
    )
    password: SecretStr | None = Field(
        default=None,
        description="SSH/sudo password applied to every target (memory-only).",
    )
    max_concurrent: int = Field(
        default=4, ge=1, le=8, description="Cap simultaneous scans."
    )
    priority: int = Field(
        default=0, ge=0, le=10, description="Queue priority; higher runs first."
    )
    host_priorities: dict[str, int] | None = Field(
        default=None,
        description="Per-host priority overrides (0-10) for this fleet batch.",
    )


def _resolve_fleet_priorities(
    hosts: list[dict], data: FleetScanRequest
) -> dict[str, int]:
    """Validate per-host priority overrides against the selected fleet."""
    overrides = data.host_priorities
    if overrides is None:
        return {host["id"]: data.priority for host in hosts}
    selected = {host["id"] for host in hosts}
    unknown = sorted(set(overrides) - selected)
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"host_priorities references unselected host(s): {', '.join(unknown)}",
        )
    priorities: dict[str, int] = {}
    for host in hosts:
        value = overrides.get(host["id"], data.priority)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 0 <= value <= 10
        ):
            raise HTTPException(
                status_code=400, detail="host_priorities values must be integers 0-10"
            )
        priorities[host["id"]] = value
    return priorities


@app.post(
    "/api/fleet/scan",
    summary="Scan many hosts in parallel",
    dependencies=_guarded,
)
def api_fleet_scan(data: FleetScanRequest, actor: str = Depends(require_token)) -> dict:
    """Queue one persisted scan per host in a bounded, priority-ordered pool.

    Higher ``priority`` (or per-host ``host_priorities``) jobs are dequeued
    first; ties keep the request order. Jobs stay ``queued`` until a worker
    slot frees up and can be canceled through ``POST /api/scans/{id}/cancel``.
    """
    store = get_store()
    targets = (
        [store.get_host(hid) for hid in (data.host_ids or [])]
        if data.host_ids is not None
        else store.list_hosts()
    )
    if data.host_ids is not None and any(h is None for h in targets):
        raise HTTPException(status_code=404, detail="unknown host id")
    hosts = [h for h in targets if h is not None]
    priorities = _resolve_fleet_priorities(hosts, data)
    secret = data.password.get_secret_value() if data.password else ""

    prepared: list[tuple[dict, dict, str, int]] = []
    for host in hosts:
        try:
            base, run_params = resolve_host_scan(host["id"], {"password": secret})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        prepared.append((base, run_params, host["id"], priorities[host["id"]]))

    heap: list[tuple[int, int, ScanJob, dict, str]] = []
    launched = []
    for seq, (base, run_params, host_id, priority) in enumerate(prepared):
        try:
            job = start_scan({**base, "password": secret}, priority=priority)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        heapq.heappush(heap, (-priority, seq, job, run_params, host_id))
        launched.append({"host_id": host_id, "job_id": job.id, "priority": priority})

    queue_lock = threading.Lock()

    def _fleet_worker() -> None:
        while True:
            with queue_lock:
                if not heap:
                    return
                _, _, job, run_params, host_id = heapq.heappop(heap)
            if job.status != "queued" or _job_canceled(job):
                continue
            _run_job(job, run_params, host_id, actor)

    worker_count = min(max(1, data.max_concurrent), len(heap))
    for _ in range(worker_count):
        threading.Thread(target=_fleet_worker, daemon=True).start()
    _audit(
        actor,
        "fleet.scan",
        "fleet",
        "",
        f"hosts={len(launched)} max_concurrent={worker_count}",
    )
    return {"jobs": launched}


@app.get(
    "/api/fleet/queue",
    dependencies=_guarded,
    response_model=list[ScanJobPublic],
    summary="Active scan queue ordered by priority",
)
def api_fleet_queue() -> list[ScanJobPublic]:
    """Running jobs first, then queued jobs by priority (higher first)."""
    with _jobs_lock:
        active = [
            _jobs[job_id]
            for job_id in _jobs_order
            if job_id in _jobs and _jobs[job_id].status in {"queued", "running"}
        ]
    active.sort(
        key=lambda job: (
            0 if job.status == "running" else 1,
            -job.priority,
            job.created_at,
        )
    )
    return [_public_job(job) for job in active]


def _health_payload(sample: tuple[float, bool], *, cached: bool, port: int) -> dict:
    """Shape one cached or freshly probed reachability result."""
    checked_at, online = sample
    return {
        "status": "online" if online else "offline",
        "checked_at": checked_at,
        "cached": cached,
        "port": port,
    }


def _host_health(hosts: list[dict], refresh: bool = False) -> dict[str, dict]:
    """Return SSH reachability for saved hosts, reusing unexpired results.

    Online/offline is a plain TCP probe on each host's SSH port (no
    credentials). Results are cached per (hostname, port) for
    ``HEALTH_CACHE_TTL`` seconds; ``refresh`` bypasses the cache.
    """
    now = time.time()
    statuses: dict[str, dict] = {}
    pending: dict[int, list[dict]] = {}
    with _health_lock:
        for host in hosts:
            port = int(host["port"])
            key = (str(host["hostname"]), port)
            cached = _health_cache.get(key)
            if (
                cached is not None
                and not refresh
                and now - cached[0] < HEALTH_CACHE_TTL
            ):
                statuses[host["id"]] = _health_payload(cached, cached=True, port=port)
            else:
                pending.setdefault(port, []).append(host)
    for port, batch in pending.items():
        targets = sorted({str(host["hostname"]) for host in batch})
        reachable = set(
            probe_hosts(
                targets,
                port=port,
                timeout=HEALTH_PROBE_TIMEOUT,
                max_concurrent=HEALTH_PROBE_CONCURRENCY,
            )
        )
        checked_at = time.time()
        with _health_lock:
            for host in batch:
                name = str(host["hostname"])
                online = name in reachable
                _health_cache[(name, port)] = (checked_at, online)
                statuses[host["id"]] = _health_payload(
                    (checked_at, online), cached=False, port=port
                )
    return statuses


@app.get(
    "/api/fleet/health",
    summary="SSH reachability for saved hosts (cached)",
    dependencies=_guarded,
)
def api_fleet_health(refresh: bool = False) -> list[dict]:
    """Reachability plus last successful scan time for every saved host."""
    store = get_store()
    hosts = store.list_hosts()
    health = _host_health(hosts, refresh=refresh)
    rows = []
    for host in hosts:
        latest = store.list_reports(host["id"], limit=1)
        last = latest[0] if latest else None
        rows.append(
            {
                "host_id": host["id"],
                "name": host["name"],
                "hostname": host["hostname"],
                "port": int(host["port"]),
                **health[host["id"]],
                "last_seen": last["created_at"] if last else None,
                "latest_report_id": last["id"] if last else None,
            }
        )
    return rows


@app.get(
    "/api/fleet", summary="Fleet overview: latest score per host", dependencies=_guarded
)
def api_fleet(tag: str | None = None) -> list[dict]:
    """One row per saved host with its latest hardening index.

    The optional ``tag`` filter narrows the fleet to one host group.
    """
    store = get_store()
    try:
        hosts = store.list_hosts(tag=tag)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    fleet = []
    for host in hosts:
        rows = store.list_reports(host["id"], limit=1)
        latest = rows[0] if rows else None
        fleet.append(
            {
                "host_id": host["id"],
                "name": host["name"],
                "hostname": host["hostname"],
                "latest_index": latest["hardening_index"] if latest else None,
                "latest_report_id": latest["id"] if latest else None,
                "latest_at": latest["created_at"] if latest else None,
                "total_reports": len(store.list_reports(host["id"], limit=1000)),
            }
        )
    return fleet


@app.get(
    "/api/fleet/groups",
    dependencies=_guarded,
    response_model=list[FleetGroup],
    summary="Fleet rollups grouped by host tag",
)
def api_fleet_groups() -> list[FleetGroup]:
    """Aggregate latest index metrics for every host tag.

    Hosts carrying multiple tags appear in each group. Untagged hosts are
    not part of a group; use ``GET /api/hosts?tag=...`` to filter hosts.
    """
    store = get_store()
    grouped: dict[str, list[FleetGroupHost]] = {}
    for host in store.list_hosts():
        tags = decode_tags(host.get("tags"))
        if not tags:
            continue
        rows = store.list_reports(host["id"], limit=1)
        latest = rows[0] if rows else None
        entry = FleetGroupHost(
            host_id=str(host["id"]),
            name=str(host["name"]),
            hostname=str(host["hostname"]),
            tags=tags,
            latest_index=latest["hardening_index"] if latest else None,
            latest_report_id=latest["id"] if latest else None,
            latest_at=latest["created_at"] if latest else None,
            total_reports=len(store.list_reports(host["id"], limit=1000)),
        )
        for tag in tags:
            grouped.setdefault(tag, []).append(entry)
    groups: list[FleetGroup] = []
    for tag in sorted(grouped):
        hosts = sorted(
            grouped[tag],
            key=lambda item: (item.name.lower(), item.hostname, item.host_id),
        )
        indexes = [item.latest_index for item in hosts if item.latest_index is not None]
        times = [item.latest_at for item in hosts if item.latest_at is not None]
        groups.append(
            FleetGroup(
                tag=tag,
                host_count=len(hosts),
                scanned_hosts=sum(
                    1 for item in hosts if item.latest_report_id is not None
                ),
                average_index=(
                    round(sum(indexes) / len(indexes), 1) if indexes else None
                ),
                min_index=min(indexes) if indexes else None,
                max_index=max(indexes) if indexes else None,
                latest_at=max(times) if times else None,
                hosts=hosts,
            )
        )
    return groups


@app.get(
    "/api/fleet/heatmap",
    dependencies=_guarded,
    response_model=HeatmapResponse,
    summary="Treemap data for saved hosts or fleet-wide issues",
)
def api_fleet_heatmap(mode: str = "host") -> HeatmapResponse:
    """Aggregate the latest report per host into grouped heatmap tiles.

    ``mode=host`` sizes tiles by finding weight and colours by hardening
    index; ``mode=issue`` aggregates checks across hosts by category. Raw
    check details never leave this endpoint (only labels and counts).
    """
    if mode not in ("host", "issue"):
        raise HTTPException(status_code=400, detail="mode must be 'host' or 'issue'")
    store = get_store()
    hosts = store.list_hosts()
    latest: dict[str, dict] = {}
    for host in hosts:
        rows = store.list_reports(host["id"], limit=1)
        if not rows:
            continue
        row = store.get_report(rows[0]["id"])
        raw = (row or {}).get("report_json")
        if not raw:
            continue
        with contextlib.suppress(TypeError, ValueError):
            payload = json.loads(raw)
            if isinstance(payload, dict):
                latest[host["id"]] = payload
    return HeatmapResponse(**build_heatmap(hosts, latest, mode))


class TokenCreate(BaseModel):
    """Name for a new API token (plaintext returned exactly once)."""

    name: str = Field(examples=["ci-pipeline"])


class RotateRequest(BaseModel):
    """Rotate data encryption to a new master key (both write-only)."""

    current_key: SecretStr = Field(description="Key the data is under now.")
    new_key: SecretStr = Field(description="Key to re-encrypt everything to.")


@app.post(
    "/api/tokens",
    summary="Create a named API token",
    dependencies=_guarded,
)
def api_create_token(data: TokenCreate, actor: str = Depends(require_token)) -> dict:
    """Mint a token; the plaintext shows exactly once — store it now."""
    if not data.name.strip():
        raise HTTPException(status_code=400, detail="name is required")
    created = get_store().create_token(data.name.strip())
    _audit(actor, "token.create", "token", created["id"], created["name"])
    return created


@app.get(
    "/api/tokens",
    summary="List API tokens (metadata only)",
    dependencies=_guarded,
)
def api_list_tokens() -> list[dict]:
    """Token metadata; hashes and plaintext never exposed."""
    return get_store().list_tokens()


@app.delete(
    "/api/tokens/{token_id}", summary="Revoke an API token", dependencies=_guarded
)
def api_delete_token(token_id: str, actor: str = Depends(require_token)) -> dict:
    """Revoke a token immediately."""
    if not get_store().delete_token(token_id):
        raise HTTPException(status_code=404, detail="unknown token")
    _audit(actor, "token.delete", "token", token_id)
    return {"deleted": token_id}


@app.get(
    "/api/audit",
    summary="Operator audit trail",
    dependencies=_guarded,
)
def api_list_audit(
    limit: int = Query(default=100, ge=1, le=MAX_AUDIT_PAGE),
) -> list[dict]:
    """Recent audit records, newest first.

    ``limit`` is bounded like every other paginated endpoint so one request
    cannot pull an unbounded audit log into memory (SQLite treats a
    negative LIMIT as "no limit").
    """
    return get_store().list_audit(limit)


@app.get(
    "/api/audit/verify",
    summary="Verify the audit hash chain",
    dependencies=_guarded,
)
def api_verify_audit() -> dict:
    """Recompute the chain; reports the first break, if any."""
    return get_store().verify_audit()


@app.get(
    "/api/scheduler/status",
    summary="Scheduler queue health",
    dependencies=_guarded,
)
def api_scheduler_status() -> dict:
    """Next runs, lag, recent failures, and worker state (read-only)."""
    from .scheduler import scheduler_status

    return scheduler_status(get_store())


@app.post(
    "/api/maintenance/migrate-secrets",
    summary="Encrypt plaintext secrets in place",
    dependencies=_guarded,
)
def api_migrate_secrets(actor: str = Depends(require_token)) -> dict:
    """Idempotent migration to encrypted storage (needs master key set)."""
    result = get_store().migrate_secrets()
    _audit(actor, "maintenance.migrate", "maintenance", "secrets", str(result))
    return result


@app.post(
    "/api/maintenance/rotate-key",
    summary="Re-encrypt all secrets under a new key",
    dependencies=_guarded,
)
def api_rotate_key(data: RotateRequest, actor: str = Depends(require_token)) -> dict:
    """Rotate data encryption. Restart with the new AUDITLESS_MASTER_KEY after."""
    from .secrets import SecretBox

    try:
        old_box, new_box = SecretBox(data.current_key.get_secret_value()), SecretBox(
            data.new_key.get_secret_value()
        )
        # Validate the new key parses before touching any data.
        assert new_box.decrypt(new_box.encrypt("rotate-check")) == "rotate-check"
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid key: {exc}") from exc
    result = get_store().rotate_secrets(old_box, new_box)
    _audit(actor, "maintenance.rotate", "maintenance", "secrets", str(result))
    return result


def serve_forever(
    host: str = "127.0.0.1", port: int = 8080, scheduler: bool = True
) -> None:
    """Run the dashboard with uvicorn until interrupted."""
    import sys

    import uvicorn

    from .secrets import require_master_key

    require_master_key()  # refuse to boot on a misconfigured master key

    from .secrets import require_master_key

    require_master_key()  # refuse to boot on a misconfigured master key

    stop_event: threading.Event | None = None
    if scheduler:
        import threading as _threading

        from .scheduler import scheduler_loop

        stop_event = _threading.Event()
        worker = _threading.Thread(
            target=scheduler_loop,
            args=(get_store(), stop_event),
            kwargs={"interval": 30.0},
            daemon=True,
            name="auditless-scheduler",
        )
        worker.start()
        print("Scheduler enabled (30s tick): unattended scans will run")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"Warning: binding {host} exposes the unauthenticated dashboard"
            " to the network; put authentication + TLS in front.",
            file=sys.stderr,
        )
    print(f"Auditless UI on http://{host}:{port} (Ctrl-C to stop)")
    print(f"Swagger docs at http://{host}:{port}/docs")
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    except KeyboardInterrupt:
        pass
    finally:
        if stop_event is not None:
            stop_event.set()

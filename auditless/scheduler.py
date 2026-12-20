"""Unattended scheduled scans with drift alerts (stdlib only).

A background loop ticks over enabled schedules, runs due scans through
the shared scan pipeline, diffs each result against the host's previous
completed report, and POSTs a webhook payload on regression, threshold
breach, or every run depending on the schedule policy.

Webhook URLs may carry secrets: they live server-side in SQLite, are
never returned by the API, and never appear in logs.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.request
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .maintenance import (
    MaintenanceWindow,
    active_window,
    maintenance_status,
    parse_maintenance_windows,
    windows_spec,
)
from .notifiers import notifier_payload

WEBHOOK_SECRET_ENV = "AUDITLESS_WEBHOOK_SECRET"
WEBHOOK_SIGNATURE_HEADER = "X-Auditless-Signature"
DIGEST_INTERVAL_SECONDS = 24 * 60 * 60
SCHEDULE_JITTER_SECONDS = 30


def validate_timezone(name: str) -> str:
    """Return a usable IANA timezone name (or raise ``ValueError``)."""
    candidate = (name or "UTC").strip()
    if candidate.upper() == "UTC":
        return "UTC"
    try:
        ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError(f"bad timezone: {name!r}") from exc
    return candidate


def next_run_timestamp(
    cron: str, timezone_name: str = "UTC", now: float | None = None
) -> float:
    """Next cron firing as an epoch timestamp in the given timezone.

    The cron expression is matched against wall-clock time in
    ``timezone_name``, so daily jobs keep their local hour across DST
    changes. The returned value is timezone-independent epoch seconds.
    """
    from .cron import CronExpr

    zone = ZoneInfo(validate_timezone(timezone_name))
    instant = time.time() if now is None else now
    local = datetime.datetime.fromtimestamp(
        instant, tz=datetime.timezone.utc
    ).astimezone(zone)
    naive = local.replace(tzinfo=None)
    nxt = CronExpr(cron).next_after(naive)
    return nxt.replace(tzinfo=zone).timestamp()


def schedule_jitter_seconds(
    schedule_id: str, max_seconds: int = SCHEDULE_JITTER_SECONDS
) -> float:
    """Return a stable per-schedule delay applied to its next run.

    Spreading otherwise identical cron schedules prevents a thundering
    herd of scans from starting on the same second. The value is derived
    from the schedule id, so refreshes and process restarts keep the same
    offset (``next_run`` is also persisted). ``max_seconds <= 0`` disables
    jitter.
    """
    if max_seconds <= 0:
        return 0.0
    digest = hashlib.sha256(schedule_id.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big")
    return float(bucket % (max_seconds + 1))


def _previous_report(store: Any, host_id: str, exclude_id: str) -> dict | None:
    """Most recent completed report for the host other than the new one."""
    for row in store.list_reports(host_id, limit=10):
        if row["id"] != exclude_id and row["status"] == "done":
            full = store.get_report(row["id"])
            if full and full.get("report_json"):
                parsed: dict = json.loads(full["report_json"])
                return parsed
    return None


def should_notify(schedule: dict, report: dict | None, diff: dict | None) -> bool:
    """Decide whether a finished scheduled run pages the webhook.

    ``digest`` never sends per-run pages; :func:`build_digest` batches
    those runs into one daily summary instead.
    """
    policy = schedule.get("notify_on", "regression")
    if policy in ("never", "digest"):
        return False
    if policy == "always":
        return True
    if report is None:
        return False  # failed runs stay quiet unless policy is always
    if policy == "threshold":
        threshold = schedule.get("min_index")
        index = (report.get("summary") or {}).get("hardening_index")
        return threshold is not None and index is not None and index < threshold
    # regression (default): any regressed check versus the previous report
    return bool(diff and diff.get("regressed"))


def _last_digest_ts(store: Any, schedule_id: str) -> float | None:
    """Newest persisted digest marker for a schedule, if any.

    The audit trail survives restarts, so a daily digest does not repeat
    when the serving process is recycled.
    """
    for row in store.list_audit(limit=1000):
        if (
            row.get("actor") == "scheduler"
            and row.get("action") == "digest.sent"
            and row.get("target_id") == schedule_id
        ):
            return float(row["ts"])
    return None


def digest_window_start(store: Any, schedule_id: str, now: float) -> float | None:
    """When the next digest may send, return its window start (or None).

    A digest sends at most once per :data:`DIGEST_INTERVAL_SECONDS`. The
    first digest covers the preceding interval; later ones start at the
    last delivered digest.
    """
    last = _last_digest_ts(store, schedule_id)
    if last is not None and now - last < DIGEST_INTERVAL_SECONDS:
        return None
    return last if last is not None else now - DIGEST_INTERVAL_SECONDS


def build_digest(
    store: Any,
    schedule: dict,
    since: float,
    now: float,
    report: dict | None,
    diff: dict | None,
) -> dict[str, Any]:
    """Build the one-page daily summary posted for ``notify_on=digest``."""
    rows = store.list_reports(host_id=schedule["host_id"], since=since, limit=1000)
    completed = [row for row in rows if row["status"] == "done"]
    indexes = [
        row["hardening_index"]
        for row in completed
        if row["hardening_index"] is not None
    ]
    latest = (report.get("summary") or {}).get("hardening_index") if report else None
    return {
        "event": "scan.digest",
        "schedule_id": schedule["id"],
        "schedule_name": schedule.get("name", ""),
        "host_id": schedule["host_id"],
        "window_start": round(since, 3),
        "window_seconds": round(max(0.0, now - since), 3),
        "runs": len(rows),
        "completed": len(completed),
        "failed": sum(1 for row in rows if row["status"] == "error"),
        "hardening_latest": latest,
        "hardening_min": min(indexes) if indexes else None,
        "hardening_max": max(indexes) if indexes else None,
        "hardening_avg": round(sum(indexes) / len(indexes), 1) if indexes else None,
        "fixed": (diff or {}).get("fixed", []),
        "regressed": (diff or {}).get("regressed", []),
    }


def sign_webhook(body: bytes, secret: str) -> str:
    """Return an HMAC-SHA256 signature for a raw webhook body.

    The value is sent in ``X-Auditless-Signature`` as ``sha256=<hex>``.
    Receivers must verify it against the exact bytes they received.
    """
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def post_webhook(
    url: str,
    payload: dict,
    retries: int = 3,
    secret: str | None = None,
) -> bool:
    """POST JSON to a webhook URL with backoff retries.

    When a signing secret is supplied (or set via
    ``AUDITLESS_WEBHOOK_SECRET``), deliveries carry an HMAC-SHA256
    signature header. Secrets never logged. Returns True on delivery,
    False after exhausting retries (delivery failure never fails the scan).

    Slack, Microsoft Teams and PagerDuty URLs receive their native envelope
    (see :mod:`auditless.notifiers`); every other URL receives ``payload``
    unchanged. Signatures always cover the exact body that is sent.
    """
    if not url:
        return False
    body = json.dumps(notifier_payload(url, payload)).encode("utf-8")
    signing_secret = (
        os.environ.get(WEBHOOK_SECRET_ENV, "") if secret is None else secret
    )
    headers = {"Content-Type": "application/json"}
    if signing_secret:
        headers[WEBHOOK_SIGNATURE_HEADER] = sign_webhook(body, signing_secret)
    for attempt in range(max(1, retries)):
        request = urllib.request.Request(
            url,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
            return True
        except Exception:  # delivery failure must not fail the scan
            if attempt + 1 >= max(1, retries):
                print("webhook delivery failed after retries")
            else:
                time.sleep(2.0 * (attempt + 1))
    return False


_running: set[str] = set()
_running_lock = threading.Lock()


def _maintenance_window_at(now: float) -> MaintenanceWindow | None:
    """Active maintenance window at ``now``, or None (bad config ignored)."""
    spec = windows_spec()
    if not spec.strip():
        return None
    try:
        windows = parse_maintenance_windows(spec)
    except ValueError:
        return None
    return active_window(windows, now)


def _suppress_alert(
    store: Any, schedule: dict, event: str, report_id: str, now: float
) -> MaintenanceWindow | None:
    """Record an alert suppressed by an active maintenance window."""
    if not schedule.get("webhook_url"):
        return None
    window = _maintenance_window_at(now)
    if window is None:
        return None
    store.audit(
        "scheduler",
        "alert.suppressed",
        "schedule",
        schedule["id"],
        f"report={report_id} event={event} window={window.label}",
    )
    return window


def run_due_schedules(store: Any, scan_host: Any) -> list[dict]:
    """Run every enabled schedule whose next_run has passed.

    Args:
        store: Persistence handle.
        scan_host: Callable ``(host_id, overrides) -> (job, report_or_None)``
            performing a full persisted scan (dashboard.scan_host_now).

    Returns:
        Per-schedule outcome dicts (schedule id, report id, notified).
    """
    from .dashboard import diff_reports

    now = time.time()
    outcomes: list[dict] = []
    for schedule in store.list_schedules(enabled_only=True):
        if schedule.get("next_run") and schedule["next_run"] > now:
            continue
        with _running_lock:
            if schedule["id"] in _running:
                outcomes.append(
                    {"schedule_id": schedule["id"], "skipped": "already running"}
                )
                continue
            _running.add(schedule["id"])
        outcome: dict[str, Any] = {"schedule_id": schedule["id"], "notified": False}
        try:
            previous = _previous_report(store, schedule["host_id"], "")
            job, report = scan_host(schedule["host_id"], {})
            if report is not None:
                outcome["report_id"] = job.id
                diff = diff_reports(previous, report) if previous else None
                if schedule.get("notify_on") == "digest":
                    run_now = time.time()
                    since = digest_window_start(store, schedule["id"], run_now)
                    if since is not None:
                        digest = build_digest(
                            store, schedule, since, run_now, report, diff
                        )
                        window = _suppress_alert(
                            store, schedule, "scan.digest", job.id, run_now
                        )
                        if window is not None:
                            outcome["suppressed"] = True
                            outcome["maintenance_window"] = window.label
                        elif post_webhook(store.webhook_for(schedule), digest):
                            store.audit(
                                "scheduler",
                                "digest.sent",
                                "schedule",
                                schedule["id"],
                                f"runs={digest['runs']}",
                            )
                            outcome["notified"] = True
                            outcome["digest"] = True
                elif should_notify(schedule, report, diff):
                    notify_now = time.time()
                    window = _suppress_alert(
                        store, schedule, "scan.completed", job.id, notify_now
                    )
                    if window is not None:
                        outcome["suppressed"] = True
                        outcome["maintenance_window"] = window.label
                    elif post_webhook(
                        store.webhook_for(schedule),
                        {
                            "event": "scan.completed",
                            "schedule_id": schedule["id"],
                            "schedule_name": schedule.get("name", ""),
                            "host_id": schedule["host_id"],
                            "report_id": job.id,
                            "hardening_before": (diff or {}).get("hardening_before"),
                            "hardening_after": (
                                (report.get("summary") or {}).get("hardening_index")
                            ),
                            "fixed": (diff or {}).get("fixed", []),
                            "regressed": (diff or {}).get("regressed", []),
                        },
                    ):
                        outcome["notified"] = True
            else:
                outcome["error"] = (job.error or "scan failed")[:300]
        except Exception as exc:
            outcome["error"] = str(exc)[:300]
        finally:
            with _running_lock:
                _running.discard(schedule["id"])
            store.mark_schedule_run(schedule["id"])
        outcomes.append(outcome)
    return outcomes


def scheduler_status(store: Any) -> dict[str, Any]:
    """Read-only snapshot of scheduler queue health.

    Reports the next run of every enabled schedule, how long the oldest due
    schedule has been waiting, recent scheduler scan failures from the
    operator audit trail (last 100 records), and whether the single
    scheduler worker is busy. No network calls or state changes.
    """
    now = time.time()
    schedules = store.list_schedules(enabled_only=True)
    next_runs = [
        {
            "schedule_id": row["id"],
            "name": row.get("name", ""),
            "next_run": row.get("next_run"),
        }
        for row in sorted(schedules, key=lambda item: item.get("next_run") or 0)
    ]
    due = [
        row["next_run"]
        for row in schedules
        if row.get("next_run") and row["next_run"] <= now
    ]
    failures = sum(
        1
        for row in store.list_audit(limit=100)
        if row.get("actor") == "scheduler" and row.get("action") == "scan.failed"
    )
    with _running_lock:
        active = sorted(_running)
    return {
        "enabled_schedules": len(schedules),
        "next_runs": next_runs,
        "lag_seconds": round(max((now - ts for ts in due), default=0.0), 3),
        "failures": failures,
        "active_runs": active,
        "worker_saturation": 1.0 if active else 0.0,
        "maintenance": maintenance_status(now),
    }


def scheduler_loop(
    store: Any,
    stop: threading.Event,
    interval: float = 30.0,
    scan_host: Any | None = None,
) -> None:
    """Tick forever (daemon thread): run due schedules, then sleep.

    Takes a best-effort database snapshot once per calendar day.
    """
    from .dashboard import scan_host_now

    last_backup = ""
    while not stop.wait(interval):
        today = datetime.date.today().isoformat()
        if today != last_backup:
            try:
                store.backup()
            except Exception:
                pass
            last_backup = today
        try:
            run_due_schedules(store, scan_host or scan_host_now)
        except Exception as exc:  # the loop itself must never die
            print(f"scheduler tick failed: {exc}")

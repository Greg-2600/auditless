"""Webhook payload adapters for Slack, Microsoft Teams and PagerDuty.

Scheduled scans emit one stable Auditless event (``scan.completed`` or
``scan.digest``). Chat and on-call services expect different JSON envelopes,
so the receiver URL selects the adapter:

* ``hooks.slack.com`` - Slack incoming webhook (``{"text": ...}``)
* ``*.webhook.office.com`` / ``outlook.office.com`` - Teams MessageCard
* ``events.pagerduty.com`` with a ``routing_key`` query parameter - PagerDuty
  Events API v2 trigger

Any other URL keeps the raw Auditless payload, so existing generic receivers
are unaffected.

PagerDuty's fixed Events API endpoint does not embed the routing key, so put it
in the URL query string (stored encrypted with the rest of the webhook URL)::

    https://events.pagerduty.com/v2/enqueue?routing_key=YOUR_KEY

A PagerDuty URL without ``routing_key`` falls back to the generic payload; a
misconfiguration is then visible to the operator instead of silently dropping
every alert.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit

GENERIC = "generic"
SLACK = "slack"
TEAMS = "teams"
PAGERDUTY = "pagerduty"


def _host(url: str) -> str:
    """Return the lower-case hostname for ``url`` ("" when unparseable)."""
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _pagerduty_routing_key(url: str) -> str:
    """Extract a non-empty ``routing_key`` query parameter from ``url``."""
    values = parse_qs(urlsplit(url).query).get("routing_key", [])
    return values[0].strip() if values else ""


def detect_notifier(url: str) -> str:
    """Return the payload adapter implied by a webhook URL.

    Detection is intentionally host-based so schedules already stored on
    main keep working: a Slack or Teams incoming-webhook URL needs no new
    configuration. PagerDuty is detected only when its routing key is in
    the query string (see the module docstring).
    """
    host = _host(url)
    if host == "hooks.slack.com":
        return SLACK
    if host == "outlook.office.com" or host.endswith(".webhook.office.com"):
        return TEAMS
    if host in {"events.pagerduty.com", "events.eu.pagerduty.com"}:
        if _pagerduty_routing_key(url):
            return PAGERDUTY
    return GENERIC


def _count(value: Any) -> int:
    """Number of entries in a list-like payload field (0 otherwise)."""
    return len(value) if isinstance(value, list) else 0


def _value(value: Any) -> str:
    """Render a possibly missing metric without leaking ``None`` text."""
    return "n/a" if value is None else str(value)


def _title(event: dict[str, Any]) -> str:
    """Human title for the two scheduled-scan event shapes."""
    if event.get("event") == "scan.digest":
        return "Auditless daily digest"
    return "Auditless scheduled scan"


def _summary(event: dict[str, Any]) -> str:
    """One-line, human-readable summary shared by all chat providers.

    Only aggregate counts and hardening scores are included; raw check
    output and webhook URLs never reach a third-party service.
    """
    schedule = event.get("schedule_name") or event.get("schedule_id") or "schedule"
    host = event.get("host_id") or "host"
    fixed = _count(event.get("fixed"))
    regressed = _count(event.get("regressed"))
    if event.get("event") == "scan.digest":
        return (
            f"{_title(event)}: {schedule} on {host} - "
            f"{_value(event.get('completed'))}/{_value(event.get('runs'))} runs "
            f"completed, {_value(event.get('failed'))} failed, avg index "
            f"{_value(event.get('hardening_avg'))}, {regressed} regressed, "
            f"{fixed} fixed"
        )
    trend = _value(event.get("hardening_after"))
    if event.get("hardening_before") is not None:
        trend = f"{event.get('hardening_before')} -> {trend}"
    return (
        f"{_title(event)}: {schedule} on {host} - index {trend}, "
        f"{fixed} fixed, {regressed} regressed"
    )


def _severity(event: dict[str, Any]) -> str:
    """Map the event to a PagerDuty severity."""
    if _count(event.get("regressed")):
        return "error"
    after = event.get("hardening_after")
    if isinstance(after, (int, float)) and after < 70:
        return "warning"
    return "info"


def _slack_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Slack incoming webhooks accept the simple text envelope."""
    return {"text": _summary(event)}


def _teams_payload(event: dict[str, Any]) -> dict[str, Any]:
    """Microsoft Teams incoming webhooks accept a legacy MessageCard."""
    colors = {"error": "D93025", "warning": "F9AB00", "info": "1E8E3E"}
    severity = _severity(event)
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": _summary(event),
        "themeColor": colors[severity],
        "title": _title(event),
        "text": _summary(event),
    }


def _pagerduty_payload(url: str, event: dict[str, Any]) -> dict[str, Any]:
    """Build a PagerDuty Events API v2 trigger payload."""
    schedule_id = event.get("schedule_id") or event.get("host_id") or "auditless"
    return {
        "routing_key": _pagerduty_routing_key(url),
        "event_action": "trigger",
        "dedup_key": f"auditless:{schedule_id}",
        "payload": {
            "summary": _summary(event),
            "source": "auditless",
            "severity": _severity(event),
            "custom_details": {
                "event": event.get("event"),
                "host_id": event.get("host_id"),
                "schedule_id": event.get("schedule_id"),
                "report_id": event.get("report_id"),
                "hardening_before": event.get("hardening_before"),
                "hardening_after": event.get("hardening_after"),
                "fixed": event.get("fixed", []),
                "regressed": event.get("regressed", []),
            },
        },
    }


def notifier_payload(url: str, event: dict[str, Any]) -> dict[str, Any]:
    """Return the provider-specific envelope for ``event``.

    Generic URLs return the original event unchanged (same object), keeping
    the documented raw webhook contract byte-for-byte stable.
    """
    notifier = detect_notifier(url)
    if notifier == SLACK:
        return _slack_payload(event)
    if notifier == TEAMS:
        return _teams_payload(event)
    if notifier == PAGERDUTY:
        return _pagerduty_payload(url, event)
    return event

"""Offline tests for roadmap item 109: Slack/Teams/PagerDuty notifiers."""

from __future__ import annotations

import hashlib
import hmac
import json

from auditless.notifiers import detect_notifier, notifier_payload
from auditless.scheduler import post_webhook

EVENT = {
    "event": "scan.completed",
    "schedule_id": "sched-1",
    "schedule_name": "nightly",
    "host_id": "host-1",
    "report_id": "report-1",
    "hardening_before": 82,
    "hardening_after": 76,
    "fixed": ["SSH-7408"],
    "regressed": ["FIRE-4512", "AUTH-9341"],
}


def test_detect_notifier_by_url() -> None:
    """Known provider hosts select an adapter; unknown URLs stay generic."""
    assert detect_notifier("https://hooks.slack.com/services/T/B/X") == "slack"
    assert detect_notifier("https://contoso.webhook.office.com/webhookb2/x") == "teams"
    assert detect_notifier("https://outlook.office.com/webhook/x") == "teams"
    assert (
        detect_notifier("https://events.pagerduty.com/v2/enqueue?routing_key=abc")
        == "pagerduty"
    )
    assert detect_notifier("https://example.com/hook") == "generic"
    assert detect_notifier("") == "generic"
    assert detect_notifier("not a url") == "generic"
    assert detect_notifier("http://[::1") == "generic"  # malformed IPv6 host


def test_detect_notifier_is_case_insensitive() -> None:
    assert detect_notifier("https://HOOKS.SLACK.COM/services/x") == "slack"


def test_pagerduty_requires_a_routing_key() -> None:
    """Without a key the generic payload is kept, so misconfig is visible."""
    assert detect_notifier("https://events.pagerduty.com/v2/enqueue") == "generic"
    assert (
        detect_notifier("https://events.pagerduty.com/v2/enqueue?routing_key=")
        == "generic"
    )


def test_slack_payload_uses_summary_only() -> None:
    payload = notifier_payload("https://hooks.slack.com/services/T/B/X", EVENT)
    assert payload == {
        "text": (
            "Auditless scheduled scan: nightly on host-1 - index 82 -> 76, "
            "1 fixed, 2 regressed"
        )
    }


def test_digest_summary_counts_runs() -> None:
    digest = {
        "event": "scan.digest",
        "schedule_id": "sched-1",
        "schedule_name": "nightly",
        "host_id": "host-1",
        "runs": 4,
        "completed": 3,
        "failed": 1,
        "hardening_avg": 79.5,
        "hardening_min": 70,
        "hardening_max": 88,
        "fixed": ["A"],
        "regressed": [],
    }
    payload = notifier_payload("https://hooks.slack.com/services/T/B/X", digest)
    assert "Auditless daily digest" in payload["text"]
    assert "3/4 runs completed, 1 failed, avg index 79.5" in payload["text"]
    assert "0 regressed, 1 fixed" in payload["text"]


def test_teams_payload_is_a_message_card() -> None:
    payload = notifier_payload("https://contoso.webhook.office.com/webhookb2/x", EVENT)
    assert payload["@type"] == "MessageCard"
    assert payload["@context"] == "https://schema.org/extensions"
    assert payload["themeColor"] == "D93025"  # regressions are errors
    assert payload["summary"] == payload["text"]
    assert payload["title"] == "Auditless scheduled scan"
    assert "nightly" in payload["text"]


def test_teams_theme_follows_severity() -> None:
    healthy = dict(EVENT, hardening_before=90, hardening_after=70, regressed=[])
    assert (
        notifier_payload("https://outlook.office.com/webhook/x", healthy)["themeColor"]
        == "1E8E3E"
    )
    low = dict(EVENT, hardening_before=90, hardening_after=55, regressed=[])
    assert (
        notifier_payload("https://outlook.office.com/webhook/x", low)["themeColor"]
        == "F9AB00"
    )


def test_pagerduty_payload_triggers_with_dedup_key() -> None:
    url = "https://events.pagerduty.com/v2/enqueue?routing_key=rk-123"
    payload = notifier_payload(url, EVENT)
    assert payload["routing_key"] == "rk-123"
    assert payload["event_action"] == "trigger"
    assert payload["dedup_key"] == "auditless:sched-1"
    assert payload["payload"]["source"] == "auditless"
    assert payload["payload"]["severity"] == "error"
    details = payload["payload"]["custom_details"]
    assert details["report_id"] == "report-1"
    assert details["regressed"] == ["FIRE-4512", "AUTH-9341"]


def test_generic_payload_is_returned_unchanged() -> None:
    event = {"event": "scan.completed"}
    assert notifier_payload("https://example.com/hook", event) is event


def test_post_webhook_sends_provider_envelope_and_signs_it(monkeypatch) -> None:
    """The HMAC covers the transformed body, not the generic event."""
    captured: dict[str, object] = {}

    class _Response:
        def read(self) -> bytes:
            return b"ok"

        def __enter__(self) -> "_Response":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_urlopen(request: object, timeout: float) -> _Response:
        captured["body"] = request.data  # type: ignore[attr-defined]
        captured["headers"] = {
            key.lower(): value
            for key, value in request.header_items()  # type: ignore[attr-defined]
        }
        return _Response()

    monkeypatch.setattr("auditless.scheduler.urllib.request.urlopen", fake_urlopen)
    assert (
        post_webhook(
            "https://hooks.slack.com/services/T/B/X",
            EVENT,
            secret="shared-secret",
        )
        is True
    )
    body = captured["body"]
    assert isinstance(body, bytes)
    sent = json.loads(body)
    assert set(sent) == {"text"}
    expected = hmac.new(b"shared-secret", body, hashlib.sha256).hexdigest()
    headers = captured["headers"]
    assert isinstance(headers, dict)
    assert headers["x-auditless-signature"] == f"sha256={expected}"

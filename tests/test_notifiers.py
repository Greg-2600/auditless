"""Offline tests for roadmap item 109: Slack/Teams/PagerDuty notifiers.

Covers payload formatting per provider, empty and large finding lists,
missing or invalid configuration, and webhook transport errors. Every
HTTP call goes through a mocked ``urllib.request.urlopen``; no test
opens a socket or sleeps for real.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from typing import Any

import pytest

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


# ---------------------------------------------------------------------------
# Detection edge cases: lookalike hosts, ports, routing-key quirks (issue #358)
# ---------------------------------------------------------------------------

SLACK_URL = "https://hooks.slack.com/services/T/B/X"
TEAMS_URL = "https://contoso.webhook.office.com/webhookb2/x"
PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue?routing_key=rk-123"


def test_detect_notifier_ignores_lookalike_hosts() -> None:
    """Provider matching is exact (or a true subdomain), never substring."""
    assert detect_notifier("https://hooks.slack.com.evil.com/x") == "generic"
    assert detect_notifier("https://contoso.webhook.office.com.evil.com/x") == "generic"
    assert detect_notifier("https://outlook.office.com.evil.com/x") == "generic"
    assert detect_notifier("https://webhook.office.com/x") == "generic"
    assert detect_notifier("https://evil.com/?next=hooks.slack.com") == "generic"


def test_detect_notifier_accepts_port_and_userinfo() -> None:
    """Ports and credentials do not change the detected host."""
    assert detect_notifier("https://hooks.slack.com:443/x") == "slack"
    assert detect_notifier("https://user:pass@hooks.slack.com/x") == "slack"
    assert (
        detect_notifier("https://contoso.webhook.office.com:443/webhookb2/x") == "teams"
    )


def test_pagerduty_eu_endpoint_is_detected() -> None:
    """The EU Events API host works like the US one once a key is present."""
    url = "https://events.eu.pagerduty.com/v2/enqueue?routing_key=eu-1"
    assert detect_notifier(url) == "pagerduty"
    assert notifier_payload(url, EVENT)["routing_key"] == "eu-1"


def test_pagerduty_routing_key_edge_cases() -> None:
    """Blank, whitespace-only or duplicated keys behave deterministically."""
    base = "https://events.pagerduty.com/v2/enqueue"
    assert detect_notifier(base + "?routing_key=%20") == "generic"
    assert detect_notifier(base + "?routing_key=" + " " * 3) == "generic"
    # a '+' or trailing space decodes to whitespace, then strips to a key
    assert detect_notifier(base + "?routing_key=+rk%20") == "pagerduty"
    # other query parameters do not hide the routing key
    assert detect_notifier(base + "?foo=bar&routing_key=rk-9") == "pagerduty"
    # with duplicated keys the first occurrence wins
    duplicated = base + "?routing_key=first&routing_key=second"
    assert detect_notifier(duplicated) == "pagerduty"
    assert notifier_payload(duplicated, EVENT)["routing_key"] == "first"


# ---------------------------------------------------------------------------
# Payload formatting edge cases: placeholders, lists, severities
# ---------------------------------------------------------------------------


def test_slack_payload_for_empty_event_uses_placeholders() -> None:
    payload = notifier_payload(SLACK_URL, {})
    assert payload == {
        "text": (
            "Auditless scheduled scan: schedule on host - "
            "index n/a, 0 fixed, 0 regressed"
        )
    }


def test_summary_falls_back_to_schedule_id_and_host_placeholder() -> None:
    no_name = notifier_payload(
        SLACK_URL, {"schedule_id": "sched-9", "hardening_after": 80}
    )
    assert "sched-9 on host" in no_name["text"]
    no_ids = notifier_payload(SLACK_URL, {"hardening_after": 80})
    assert "schedule on host" in no_ids["text"]
    # empty strings count as missing, same as absent keys
    blank = notifier_payload(
        SLACK_URL, {"schedule_name": "", "schedule_id": "s2", "host_id": ""}
    )
    assert "s2 on host" in blank["text"]


def test_completed_summary_without_baseline_index() -> None:
    only_after = notifier_payload(SLACK_URL, {"hardening_after": 76})
    assert "index 76, 0 fixed" in only_after["text"]
    neither = notifier_payload(SLACK_URL, {})
    assert "index n/a, 0 fixed" in neither["text"]


def test_digest_summary_missing_metrics_render_n_a() -> None:
    digest = {"event": "scan.digest", "schedule_name": "nightly", "host_id": "h-1"}
    payload = notifier_payload(SLACK_URL, digest)
    assert payload["text"] == (
        "Auditless daily digest: nightly on h-1 - "
        "n/a/n/a runs completed, n/a failed, "
        "avg index n/a, 0 regressed, 0 fixed"
    )


def test_empty_finding_lists_stay_quiet() -> None:
    """No regressions plus a healthy index keeps every provider at info."""
    clean = dict(EVENT, fixed=[], regressed=[])
    assert notifier_payload(SLACK_URL, clean)["text"].endswith("0 fixed, 0 regressed")
    assert notifier_payload(TEAMS_URL, clean)["themeColor"] == "1E8E3E"
    pager = notifier_payload(PAGERDUTY_URL, clean)
    assert pager["payload"]["severity"] == "info"
    details = pager["payload"]["custom_details"]
    assert details["fixed"] == []
    assert details["regressed"] == []


def test_regressions_alone_force_error_severity() -> None:
    """Even a perfect index pages as error when checks regressed."""
    ev = dict(EVENT, hardening_before=95, hardening_after=95, regressed=["X-1"])
    assert notifier_payload(PAGERDUTY_URL, ev)["payload"]["severity"] == "error"
    assert notifier_payload(TEAMS_URL, ev)["themeColor"] == "D93025"


def test_large_finding_lists_are_counted_and_preserved() -> None:
    fixed = [f"SSH-{i:04d}" for i in range(500)]
    regressed = [f"FIRE-{i:04d}" for i in range(500)]
    big = dict(EVENT, fixed=fixed, regressed=regressed)
    assert "500 fixed, 500 regressed" in notifier_payload(SLACK_URL, big)["text"]
    assert "500 fixed, 500 regressed" in notifier_payload(TEAMS_URL, big)["text"]
    pager = notifier_payload(PAGERDUTY_URL, big)
    details = pager["payload"]["custom_details"]
    assert details["fixed"] == fixed
    assert details["regressed"] == regressed
    assert pager["payload"]["severity"] == "error"


def test_non_list_findings_count_as_zero() -> None:
    """Malformed diff fields never crash formatting; they count as zero."""
    odd = {"fixed": "SSH-1", "regressed": {"FIRE-1": True}, "hardening_after": 80}
    assert "0 fixed, 0 regressed" in notifier_payload(SLACK_URL, odd)["text"]
    assert notifier_payload(PAGERDUTY_URL, odd)["payload"]["severity"] == "info"


def test_severity_boundaries_and_non_numeric_index() -> None:
    def severity_after(after: Any) -> str:
        payload = notifier_payload(
            PAGERDUTY_URL, {"hardening_after": after, "regressed": []}
        )
        return str(payload["payload"]["severity"])

    assert severity_after(69.9) == "warning"
    assert severity_after(70) == "info"
    assert severity_after(0) == "warning"
    # a non-numeric index is never paged as a warning
    assert severity_after("50") == "info"
    assert severity_after(None) == "info"


def test_teams_digest_card_is_green_unless_regressed() -> None:
    digest = {
        "event": "scan.digest",
        "schedule_name": "nightly",
        "host_id": "h-1",
        "runs": 2,
        "completed": 2,
        "failed": 0,
        "hardening_avg": 88.0,
        "fixed": [],
        "regressed": [],
    }
    card = notifier_payload(TEAMS_URL, digest)
    assert card["title"] == "Auditless daily digest"
    assert card["themeColor"] == "1E8E3E"
    broken = dict(digest, regressed=["FIRE-1"])
    assert notifier_payload(TEAMS_URL, broken)["themeColor"] == "D93025"


def test_pagerduty_dedup_key_falls_back_to_host_then_product() -> None:
    assert notifier_payload(PAGERDUTY_URL, {"host_id": "host-7"})["dedup_key"] == (
        "auditless:host-7"
    )
    assert notifier_payload(PAGERDUTY_URL, {})["dedup_key"] == "auditless:auditless"


def test_pagerduty_custom_details_defaults_for_missing_keys() -> None:
    details = notifier_payload(PAGERDUTY_URL, {"schedule_id": "s1"})["payload"][
        "custom_details"
    ]
    assert details == {
        "event": None,
        "host_id": None,
        "schedule_id": "s1",
        "report_id": None,
        "hardening_before": None,
        "hardening_after": None,
        "fixed": [],
        "regressed": [],
    }


def test_generic_payload_for_empty_url_is_identity() -> None:
    event = {"event": "scan.completed"}
    assert notifier_payload("", event) is event


# ---------------------------------------------------------------------------
# Transport edge cases: retries, failures, signing (urlopen always mocked)
# ---------------------------------------------------------------------------


class _FakeResponse:
    """Minimal context-manager response double for ``urllib.request``."""

    def __init__(self, body: bytes = b"ok") -> None:
        self.body = body
        self.reads = 0

    def read(self) -> bytes:
        self.reads += 1
        return self.body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _install_transport(
    monkeypatch: Any, outcomes: list[BaseException | _FakeResponse]
) -> list[urllib.request.Request]:
    """Mock ``urlopen`` with queued outcomes and record every request.

    Exceptions raise when their turn comes; responses are returned. The
    final outcome repeats so retry counts can be asserted exactly.
    """
    calls: list[urllib.request.Request] = []

    def fake_urlopen(request: urllib.request.Request, timeout: float) -> _FakeResponse:
        calls.append(request)
        outcome = outcomes[min(len(calls) - 1, len(outcomes) - 1)]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr("auditless.scheduler.urllib.request.urlopen", fake_urlopen)
    return calls


def _record_sleeps(monkeypatch: Any) -> list[float]:
    """Replace the backoff sleep with a recorder so tests stay instant."""
    delays: list[float] = []
    monkeypatch.setattr("auditless.scheduler.time.sleep", delays.append)
    return delays


def test_post_webhook_empty_url_never_touches_the_network(monkeypatch: Any) -> None:
    calls = _install_transport(monkeypatch, [_FakeResponse()])
    assert post_webhook("", EVENT) is False
    assert calls == []


def test_post_webhook_unparseable_url_fails_before_sending(monkeypatch: Any) -> None:
    """A URL the stdlib cannot parse raises locally; nothing is sent."""
    calls = _install_transport(monkeypatch, [_FakeResponse()])
    with pytest.raises(ValueError):
        post_webhook("not a url", EVENT, retries=1)
    with pytest.raises(ValueError):
        post_webhook("http://[::1", EVENT, retries=1)
    assert calls == []


def test_post_webhook_exhausts_retries_with_backoff(monkeypatch: Any) -> None:
    calls = _install_transport(
        monkeypatch, [urllib.error.URLError("connection refused")]
    )
    delays = _record_sleeps(monkeypatch)
    assert post_webhook(SLACK_URL, EVENT) is False  # default retries=3
    assert len(calls) == 3
    assert delays == [2.0, 4.0]
    assert all(call.get_method() == "POST" for call in calls)


def test_post_webhook_succeeds_after_transient_failure(monkeypatch: Any) -> None:
    response = _FakeResponse()
    calls = _install_transport(
        monkeypatch, [urllib.error.URLError("reset by peer"), response]
    )
    delays = _record_sleeps(monkeypatch)
    assert post_webhook(SLACK_URL, EVENT) is True
    assert len(calls) == 2
    assert delays == [2.0]
    assert response.reads == 1  # the response body is drained


def test_post_webhook_http_error_status_fails(monkeypatch: Any) -> None:
    error = urllib.error.HTTPError(PAGERDUTY_URL, 500, "Server Error", {}, None)
    calls = _install_transport(monkeypatch, [error])
    _record_sleeps(monkeypatch)
    assert post_webhook(PAGERDUTY_URL, EVENT, retries=2) is False
    assert len(calls) == 2


def test_post_webhook_timeout_fails(monkeypatch: Any) -> None:
    calls = _install_transport(monkeypatch, [TimeoutError("timed out")])
    _record_sleeps(monkeypatch)
    assert post_webhook(SLACK_URL, EVENT, retries=1) is False
    assert len(calls) == 1


def test_post_webhook_non_positive_retries_still_attempt_once(
    monkeypatch: Any,
) -> None:
    calls = _install_transport(monkeypatch, [urllib.error.URLError("down")])
    delays = _record_sleeps(monkeypatch)
    assert post_webhook(SLACK_URL, EVENT, retries=0) is False
    assert post_webhook(SLACK_URL, EVENT, retries=-5) is False
    assert len(calls) == 2
    assert delays == []


def test_post_webhook_without_secret_sends_no_signature(monkeypatch: Any) -> None:
    monkeypatch.delenv("AUDITLESS_WEBHOOK_SECRET", raising=False)
    calls = _install_transport(monkeypatch, [_FakeResponse()])
    assert post_webhook(SLACK_URL, EVENT) is True
    header_names = {key.lower() for key, _ in calls[0].header_items()}
    assert "x-auditless-signature" not in header_names
    assert "content-type" in header_names


def test_post_webhook_signs_with_environment_secret(monkeypatch: Any) -> None:
    monkeypatch.setenv("AUDITLESS_WEBHOOK_SECRET", "env-secret")
    calls = _install_transport(monkeypatch, [_FakeResponse()])
    assert post_webhook(SLACK_URL, EVENT) is True
    body = calls[0].data
    assert isinstance(body, bytes)
    headers = {key.lower(): value for key, value in calls[0].header_items()}
    expected = hmac.new(b"env-secret", body, hashlib.sha256).hexdigest()
    assert headers["x-auditless-signature"] == f"sha256={expected}"


def test_post_webhook_explicit_secret_overrides_environment(
    monkeypatch: Any,
) -> None:
    monkeypatch.setenv("AUDITLESS_WEBHOOK_SECRET", "env-secret")
    calls = _install_transport(monkeypatch, [_FakeResponse()])
    assert post_webhook(SLACK_URL, EVENT, secret="explicit") is True
    body = calls[0].data
    assert isinstance(body, bytes)
    headers = {key.lower(): value for key, value in calls[0].header_items()}
    expected = hmac.new(b"explicit", body, hashlib.sha256).hexdigest()
    assert headers["x-auditless-signature"] == f"sha256={expected}"


def test_post_webhook_sends_native_envelopes_per_url(monkeypatch: Any) -> None:
    """Generic URLs get the raw event; provider URLs their own envelope."""
    monkeypatch.delenv("AUDITLESS_WEBHOOK_SECRET", raising=False)
    calls = _install_transport(monkeypatch, [_FakeResponse()])

    assert post_webhook("https://example.com/hook", EVENT) is True
    assert json.loads(calls[0].data) == EVENT

    assert post_webhook(TEAMS_URL, EVENT) is True
    assert set(json.loads(calls[1].data)) == {
        "@type",
        "@context",
        "summary",
        "themeColor",
        "title",
        "text",
    }

    assert post_webhook(PAGERDUTY_URL, EVENT) is True
    sent = json.loads(calls[2].data)
    assert sent["routing_key"] == "rk-123"
    assert sent["event_action"] == "trigger"
    assert sent["dedup_key"] == "auditless:sched-1"

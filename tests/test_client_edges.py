"""Offline edge-case tests for :mod:`auditless.client` (issue #346).

Every test replaces ``urllib.request.urlopen`` (or the client's ``time``
module reference), so nothing touches the network and the suite stays
deterministic. Covered behaviour: request building, timeout handling and
``wait_for`` retry polling, non-2xx responses, malformed JSON bodies and
Bearer auth header handling with dummy values.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from auditless import client as client_module
from auditless.client import ApiClient, ApiError

BASE = "http://api.test"
DUMMY_TOKEN = "dummy-token-abc123"

_Handler = Callable[[urllib.request.Request, float | None], Any]


class _FakeResponse:
    """Minimal context-manager stand-in for an ``urlopen`` response."""

    def __init__(self, body: bytes, content_type: str | None = "application/json"):
        self._body = body
        self.headers: dict[str, str] = {}
        if content_type is not None:
            self.headers["Content-Type"] = content_type

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class _RecordingFile(io.BytesIO):
    """BytesIO that records whether it was closed (HTTPError cleanup)."""

    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


class _FakeClock:
    """Deterministic stand-in for the ``time`` module inside the client."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.slept: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def _patch_urlopen(monkeypatch: pytest.MonkeyPatch, handler: _Handler):
    """Replace ``urlopen`` and record every (request, timeout) pair."""
    calls: list[tuple[urllib.request.Request, float | None]] = []

    def fake_urlopen(request, timeout=None):
        calls.append((request, timeout))
        return handler(request, timeout)

    monkeypatch.setattr(client_module.urllib.request, "urlopen", fake_urlopen)
    return calls


def _patch_clock(monkeypatch: pytest.MonkeyPatch) -> _FakeClock:
    """Swap the client module's ``time`` reference for a fake clock."""
    clock = _FakeClock()
    monkeypatch.setattr(client_module, "time", clock)
    return clock


def _json_response(payload: Any, content_type: str = "application/json"):
    return _FakeResponse(json.dumps(payload).encode("utf-8"), content_type)


def _http_error(url: str, code: int, body: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "boom", {}, io.BytesIO(body))


def _headers(request: urllib.request.Request) -> dict[str, str]:
    """Request headers with normalized (lower-cased) keys."""
    return {key.lower(): value for key, value in request.headers.items()}


def _ok(request, _timeout):
    return _json_response({"status": "ok"})


# --- request building -----------------------------------------------------


def test_get_request_built_without_payload_or_params(monkeypatch) -> None:
    """A plain GET carries no body, no content type and no query string."""
    calls = _patch_urlopen(monkeypatch, _ok)
    result = ApiClient(BASE).health()
    assert result == {"status": "ok"}
    assert len(calls) == 1
    request, _timeout = calls[0]
    assert request.full_url == BASE + "/healthz"
    assert request.get_method() == "GET"
    assert request.data is None
    assert "content-type" not in _headers(request)


def test_base_url_trailing_slashes_are_stripped(monkeypatch) -> None:
    """``base_url`` is normalized so paths never double up slashes."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE + "///").health()
    assert calls[0][0].full_url == BASE + "/healthz"


def test_path_ids_are_embedded_in_the_url(monkeypatch) -> None:
    """Path parameters land in the URL, not in query or body."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response({"id": "j1"}))
    ApiClient(BASE).get_scan("j1")
    assert calls[0][0].full_url == BASE + "/api/scans/j1"


def test_query_params_are_urlencoded(monkeypatch) -> None:
    """Filters become a percent-encoded query string on the request URL."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response([]))
    ApiClient(BASE).list_scans(
        host="web 01", status="done", since="2026-01-01", limit=5, offset=10
    )
    parts = urllib.parse.urlsplit(calls[0][0].full_url)
    assert parts.path == "/api/scans"
    assert urllib.parse.parse_qs(parts.query) == {
        "host": ["web 01"],
        "status": ["done"],
        "since": ["2026-01-01"],
        "limit": ["5"],
        "offset": ["10"],
    }


def test_no_query_string_when_params_are_empty(monkeypatch) -> None:
    """Default paging (offset 0) and absent filters add nothing to the URL."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response([]))
    ApiClient(BASE).list_scans()
    assert "?" not in calls[0][0].full_url


def test_post_payload_is_json_with_content_type(monkeypatch) -> None:
    """A payload is serialized as a JSON body with the right content type."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response({"id": "j1"}))
    result = ApiClient(BASE).start_scan(
        hostname="web-01", username="root", password="pw"
    )
    assert result == {"id": "j1"}
    request, _timeout = calls[0]
    assert request.get_method() == "POST"
    assert json.loads(request.data.decode("utf-8")) == {
        "hostname": "web-01",
        "username": "root",
        "password": "pw",
    }
    assert _headers(request)["content-type"] == "application/json"


def test_https_base_url_is_allowed(monkeypatch) -> None:
    """HTTPS passes the scheme guard like HTTP does."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient("https://api.test").health()
    assert calls[0][0].full_url == "https://api.test/healthz"


@pytest.mark.parametrize("scheme", ["ftp", "file", "ssh", "httpx"])
def test_non_http_scheme_is_refused_without_network(monkeypatch, scheme) -> None:
    """Only HTTP(S) URLs are ever handed to urlopen."""

    def never(request, timeout) -> Any:
        raise AssertionError("urlopen must not be called for refused schemes")

    _patch_urlopen(monkeypatch, never)
    with pytest.raises(ApiError) as excinfo:
        ApiClient(f"{scheme}://example.com").health()
    assert excinfo.value.status == 0
    assert "non-HTTP" in str(excinfo.value)


# --- timeout handling and wait_for retry polling --------------------------


def test_default_timeout_is_passed_to_urlopen(monkeypatch) -> None:
    """The documented 10s default reaches the transport layer."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE).health()
    assert calls[0][1] == 10.0


def test_custom_timeout_is_passed_to_urlopen(monkeypatch) -> None:
    """A per-client timeout overrides the default on every request."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE, timeout=2.5).health()
    assert calls[0][1] == 2.5


def test_connection_error_propagates_unwrapped(monkeypatch) -> None:
    """Transport-level failures are not converted into ApiError."""

    def timed_out(request, timeout) -> Any:
        raise urllib.error.URLError(reason=TimeoutError("timed out"))

    _patch_urlopen(monkeypatch, timed_out)
    with pytest.raises(urllib.error.URLError) as excinfo:
        ApiClient(BASE, timeout=1.0).health()
    assert isinstance(excinfo.value.reason, TimeoutError)


@pytest.mark.parametrize("terminal", ["done", "error", "canceled"])
def test_wait_for_returns_on_terminal_status(monkeypatch, terminal) -> None:
    """wait_for retries get_scan until a terminal status appears."""
    clock = _patch_clock(monkeypatch)
    statuses = iter(["running", "running", terminal])
    polls: list[str] = []

    def fake_get_scan(job_id: str) -> dict[str, Any]:
        polls.append(job_id)
        return {"id": job_id, "status": next(statuses)}

    api = ApiClient(BASE)
    monkeypatch.setattr(api, "get_scan", fake_get_scan)
    job = api.wait_for("j1", deadline=5.0, interval=0.25)
    assert job["status"] == terminal
    assert polls == ["j1"] * 3
    assert clock.slept == [0.25, 0.25]


def test_wait_for_returns_immediately_without_sleep(monkeypatch) -> None:
    """An already-finished job is returned without any backoff sleep."""
    clock = _patch_clock(monkeypatch)
    api = ApiClient(BASE)
    monkeypatch.setattr(
        api, "get_scan", lambda job_id: {"id": job_id, "status": "done"}
    )
    job = api.wait_for("j1", deadline=5.0)
    assert job["status"] == "done"
    assert clock.slept == []


def test_wait_for_raises_timeout_after_deadline(monkeypatch) -> None:
    """A job that never finishes raises TimeoutError once the deadline hits."""
    clock = _patch_clock(monkeypatch)
    polls = 0

    def never_done(job_id: str) -> dict[str, Any]:
        nonlocal polls
        polls += 1
        return {"id": job_id, "status": "running"}

    api = ApiClient(BASE)
    monkeypatch.setattr(api, "get_scan", never_done)
    with pytest.raises(TimeoutError, match="j1"):
        api.wait_for("j1", deadline=1.0, interval=0.5)
    # Polls at t=1000.0 and t=1000.5; the loop exits at t=1001.0.
    assert polls == 2
    assert clock.slept == [0.5, 0.5]


# --- non-2xx responses ----------------------------------------------------


@pytest.mark.parametrize("code", [400, 401, 403, 404, 409, 422, 500, 503])
def test_http_error_becomes_api_error(monkeypatch, code) -> None:
    """Every non-2xx status surfaces as ApiError with code and body."""

    def handler(request, timeout) -> Any:
        raise _http_error(request.full_url, code, b'{"detail": "nope"}')

    _patch_urlopen(monkeypatch, handler)
    with pytest.raises(ApiError) as excinfo:
        ApiClient(BASE).get_scan("j1")
    error = excinfo.value
    assert error.status == code
    assert error.body == '{"detail": "nope"}'
    assert str(error).startswith(f"API error {code}:")


def test_api_error_message_truncates_long_body(monkeypatch) -> None:
    """The exception message caps the body at 300 chars; the body is intact."""
    long_body = "A" * 300 + "B" * 200

    def handler(request, timeout) -> Any:
        raise _http_error(request.full_url, 500, long_body.encode("utf-8"))

    _patch_urlopen(monkeypatch, handler)
    with pytest.raises(ApiError) as excinfo:
        ApiClient(BASE).health()
    error = excinfo.value
    assert error.body == long_body
    assert str(error) == f"API error 500: {'A' * 300}"
    assert "B" not in str(error)


def test_http_error_body_invalid_utf8_is_replaced(monkeypatch) -> None:
    """Non-UTF-8 error bodies decode with replacement characters, no crash."""

    def handler(request, timeout) -> Any:
        raise _http_error(request.full_url, 500, b"\xff\xfe not utf8")

    _patch_urlopen(monkeypatch, handler)
    with pytest.raises(ApiError) as excinfo:
        ApiClient(BASE).health()
    assert "\ufffd" in excinfo.value.body


def test_http_error_empty_body_and_response_file_closed(monkeypatch) -> None:
    """An empty error body yields ``body == ""`` and always closes the file."""
    seen_files: list[_RecordingFile] = []

    def handler(request, timeout) -> Any:
        fp = _RecordingFile(b"")
        seen_files.append(fp)
        raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, fp)

    _patch_urlopen(monkeypatch, handler)
    with pytest.raises(ApiError) as excinfo:
        ApiClient(BASE).get_scan("gone")
    assert excinfo.value.status == 404
    assert excinfo.value.body == ""
    assert seen_files[0].was_closed


# --- malformed JSON responses ---------------------------------------------


def test_malformed_json_body_raises_decode_error(monkeypatch) -> None:
    """A JSON content type with a broken body raises JSONDecodeError."""
    _patch_urlopen(monkeypatch, lambda req, t: _FakeResponse(b"{not json"))
    with pytest.raises(json.JSONDecodeError):
        ApiClient(BASE).health()


def test_json_content_type_with_charset_suffix_is_parsed(monkeypatch) -> None:
    """``application/json; charset=utf-8`` still counts as JSON."""
    _patch_urlopen(
        monkeypatch,
        lambda req, t: _FakeResponse(b'{"a": 1}', "application/json; charset=utf-8"),
    )
    assert ApiClient(BASE).health() == {"a": 1}


def test_non_json_content_type_returns_raw_text(monkeypatch) -> None:
    """text/plain bodies are returned verbatim, even when JSON-shaped."""
    _patch_urlopen(monkeypatch, lambda req, t: _FakeResponse(b'{"a": 1}', "text/plain"))
    body = ApiClient(BASE).metrics()
    assert isinstance(body, str)
    assert body == '{"a": 1}'


def test_missing_content_type_returns_raw_text(monkeypatch) -> None:
    """A response without Content-Type degrades to the raw string body."""
    _patch_urlopen(monkeypatch, lambda req, t: _FakeResponse(b"plain text", None))
    assert ApiClient(BASE).metrics() == "plain text"


# --- auth header handling -------------------------------------------------


def test_bearer_header_sent_with_dummy_token(monkeypatch) -> None:
    """A configured token becomes ``Authorization: Bearer <token>``."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE, token=DUMMY_TOKEN).health()
    assert _headers(calls[0][0])["authorization"] == f"Bearer {DUMMY_TOKEN}"


def test_no_authorization_header_without_token(monkeypatch) -> None:
    """Anonymous clients send no Authorization header at all."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE).health()
    assert "authorization" not in _headers(calls[0][0])


def test_empty_token_sends_no_authorization_header(monkeypatch) -> None:
    """An empty-string token is treated as absent, not sent blank."""
    calls = _patch_urlopen(monkeypatch, _ok)
    ApiClient(BASE, token="").health()
    assert "authorization" not in _headers(calls[0][0])


def test_token_never_leaks_into_url(monkeypatch) -> None:
    """The token travels only in the header, never in the query string."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response([]))
    ApiClient(BASE, token=DUMMY_TOKEN).list_scans(host="web-01")
    assert DUMMY_TOKEN not in calls[0][0].full_url


def test_auth_header_accompanies_json_payload(monkeypatch) -> None:
    """POSTs carry both the Bearer header and the JSON content type."""
    calls = _patch_urlopen(monkeypatch, lambda req, t: _json_response({"id": "j1"}))
    ApiClient(BASE, token=DUMMY_TOKEN).start_scan(hostname="web-01")
    headers = _headers(calls[0][0])
    assert headers["authorization"] == f"Bearer {DUMMY_TOKEN}"
    assert headers["content-type"] == "application/json"


def test_auth_header_present_on_error_response(monkeypatch) -> None:
    """The header is attached before the call, so failed calls send it too."""

    def handler(request, timeout) -> Any:
        raise _http_error(request.full_url, 500, b"boom")

    calls = _patch_urlopen(monkeypatch, handler)
    with pytest.raises(ApiError):
        ApiClient(BASE, token=DUMMY_TOKEN).list_hosts()
    assert "authorization" in _headers(calls[0][0])

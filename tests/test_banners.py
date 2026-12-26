"""Tests for service banner grabbing + version inference (ROADMAP item 27)."""

import json
import socket
import threading
from typing import Any

import pytest

from auditless.report import render_report_json, render_report_text
from auditless.scanner import (
    KNOWN_SERVICES,
    PortStatus,
    _grab_banner,
    _identify_service,
    _scan_single,
    scan_ports,
)


class _StubSocket:
    """Minimal socket double for banner edge cases (never opens a connection)."""

    def __init__(self, responses: list[bytes | BaseException]) -> None:
        self._responses = responses
        self.sent: list[bytes] = []
        self.timeouts: list[float] = []

    def settimeout(self, timeout: float) -> None:
        self.timeouts.append(timeout)

    def recv(self, size: int) -> bytes:
        response = self._responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)


def _serve_once(payload: bytes, holder: dict[str, Any]) -> int:
    """Background TCP server answering one connection with payload."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    holder["port"] = int(listener.getsockname()[1])

    def _run() -> None:
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5.0)
                conn.sendall(payload)
        finally:
            listener.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    return int(holder["port"])


def test_identify_service_table_and_versions() -> None:
    """Port table + banner regexes identify common services."""
    assert _identify_service(22, "SSH-2.0-OpenSSH_9.6p1 Debian-1") == (
        "ssh",
        "9.6p1",
    )
    assert _identify_service(80, "Server: Apache/2.4.57 (Unix)") == ("http", "2.4.57")
    assert _identify_service(80, "server: nginx/1.25.3") == ("http", "1.25.3")
    assert _identify_service(25, "220 mail ESMTP Exim 4.96") == ("smtp", "4.96")
    assert _identify_service(22, "") == ("ssh", None)
    assert _identify_service(9999, "") == (None, None)


def test_grab_banner_spontaneous() -> None:
    """Daemons greeting on connect are captured verbatim-ish."""
    holder: dict[str, Any] = {}
    port = _serve_once(b"SSH-2.0-OpenSSH_9.6p1\r\n", holder)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        assert _grab_banner(sock, 22, 2.0) == "SSH-2.0-OpenSSH_9.6p1"


def test_grab_banner_truncated() -> None:
    """Oversized banners are capped, never fail the scan."""
    holder: dict[str, Any] = {}
    port = _serve_once(b"X" * 500, holder)
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        assert len(_grab_banner(sock, port, 2.0)) <= 256


def test_grab_banner_empty_non_http_response() -> None:
    """An empty greeting on a non-HTTP port is returned as an empty banner."""
    sock = _StubSocket([b""])
    assert _grab_banner(sock, 22, 2.0) == ""
    assert sock.sent == []


def test_grab_banner_normalizes_multiline_control_whitespace() -> None:
    """Line breaks and whitespace controls collapse without losing other data."""
    sock = _StubSocket([b"SSH-2.0-Test\r\nServer:\tExample\x01/1.0"])
    assert _grab_banner(sock, 22, 2.0) == "SSH-2.0-Test Server: Example\x01/1.0"


def test_grab_banner_preserves_unicode() -> None:
    """Valid non-ASCII banner text survives UTF-8 decoding."""
    sock = _StubSocket(["SSH-2.0-例え🔒\r\n".encode("utf-8")])
    assert _grab_banner(sock, 22, 2.0) == "SSH-2.0-例え🔒"


def test_grab_banner_truncates_long_protocol_banner() -> None:
    """Long protocol banners retain their prefix and respect the size cap."""
    sock = _StubSocket([b"SSH-2.0-" + b"A" * 500 + b"\r\n"])
    banner = _grab_banner(sock, 22, 2.0)
    assert banner.startswith("SSH-2.0-")
    assert len(banner) == 256


def test_grab_banner_http_probe() -> None:
    """Silent HTTP ports answer the HEAD probe with Server headers."""
    import threading

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def _run() -> None:
        try:
            conn, _ = listener.accept()
            with conn:
                conn.settimeout(5.0)
                request = conn.recv(1024)
                assert b"HEAD" in request
                conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TestSvc/1.2\r\n\r\n")
        finally:
            listener.close()

    threading.Thread(target=_run, daemon=True).start()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        assert _grab_banner(sock, 80, 2.0) == "HTTP/1.0 200 OK Server: TestSvc/1.2"


@pytest.mark.parametrize(
    "failure", [socket.timeout("silent"), OSError("connection reset")]
)
def test_grab_banner_http_probe_failure_returns_empty(failure: BaseException) -> None:
    """A failed HEAD probe is non-fatal and yields an empty banner."""
    sock = _StubSocket([b"", failure])
    assert _grab_banner(sock, 80, 2.0) == ""
    assert sock.sent == [b"HEAD / HTTP/1.0\r\nHost: auditless\r\n\r\n"]


def test_scan_single_unresolvable_host_returns_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DNS/protocol lookup failures are reported, never raised."""

    def _fail(*_args: Any, **_kwargs: Any) -> Any:
        raise socket.gaierror("name resolution failed")

    monkeypatch.setattr(socket, "getaddrinfo", _fail)
    result = _scan_single("no-such-host.invalid", 443, 0.1)
    assert result == PortStatus(port=443, open=False, reason="name resolution failed")


def test_scan_single_reports_banner_service_version() -> None:
    """Live loopback probe yields the full identification triple."""
    holder: dict[str, Any] = {}
    port = _serve_once(b"SSH-2.0-OpenSSH_9.6p1\r\n", holder)
    results = scan_ports("127.0.0.1", [port], timeout=3.0)
    assert len(results) == 1
    found = results[0]
    assert found.open is True
    assert found.banner == "SSH-2.0-OpenSSH_9.6p1"
    assert found.version == "9.6p1"


def test_scan_ports_opt_out_skips_banners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """grab_banners=False keeps service guess, drops the banner read."""
    holder: dict[str, Any] = {}
    port = _serve_once(b"", holder)
    monkeypatch.setitem(KNOWN_SERVICES, port, "ssh")

    def _unexpected_banner(*_args: Any, **_kwargs: Any) -> str:
        raise AssertionError("banner should not be read when disabled")

    monkeypatch.setattr("auditless.scanner._grab_banner", _unexpected_banner)
    results = scan_ports("127.0.0.1", [port], timeout=3.0, grab_banners=False)
    assert results[0].open is True
    assert results[0].banner is None
    assert results[0].service == "ssh"


def _base_system() -> Any:
    from auditless.checks import SystemInfo

    return SystemInfo("h", "TestOS 1.0", "1.0", "1 day", "u")


def test_json_report_carries_service_fields() -> None:
    """open_ports entries expose service/version/banner (additive keys)."""
    ports = [
        PortStatus(
            port=22,
            open=True,
            reason="Connected",
            banner="SSH-2.0-OpenSSH_9.6p1",
            service="ssh",
            version="9.6p1",
        )
    ]
    report = json.loads(render_report_json(_base_system(), [], ports, None))
    entry = report["ports"]["open_ports"][0]
    assert entry["service"] == "ssh"
    assert entry["version"] == "9.6p1"
    assert entry["banner"] == "SSH-2.0-OpenSSH_9.6p1"


def test_text_report_shows_service_suffix() -> None:
    """Human reports append the identification only when known."""
    known = [
        PortStatus(
            port=22, open=True, reason="Connected", service="ssh", version="9.6p1"
        )
    ]
    unknown = [PortStatus(port=22, open=True, reason="Connected")]
    assert "(ssh 9.6p1)" in render_report_text(_base_system(), [], known, None)
    assert "(ssh" not in render_report_text(_base_system(), [], unknown, None)

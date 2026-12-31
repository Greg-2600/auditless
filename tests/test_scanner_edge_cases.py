"""Deterministic offline tests for auditless/scanner.py."""

from __future__ import annotations

import socket
from typing import Any
import pytest

from auditless import scanner
from auditless.scanner import parse_port, normalize_host, scan_ports


def test_parse_port() -> None:
    """Test parse_port validation helper."""
    assert parse_port(80) == 80
    assert parse_port("443") == 443
    assert parse_port("  22  ") == 22
    assert parse_port(1) == 1
    assert parse_port(65535) == 65535
    assert parse_port(0) is None
    assert parse_port(65536) is None
    assert parse_port(-1) is None
    assert parse_port("abc") is None
    assert parse_port(True) is None
    assert parse_port(False) is None
    assert parse_port(80.0) is None
    assert parse_port(None) is None


def test_normalize_host() -> None:
    """Test normalize_host IPv6 literal brackets stripping."""
    assert normalize_host("192.168.1.1") == "192.168.1.1"
    assert normalize_host("example.com") == "example.com"
    assert normalize_host("[::1]") == "::1"
    assert normalize_host("  [2001:db8::1]  ") == "2001:db8::1"
    assert normalize_host("[]") == ""


class FakeSocket:
    """Mock socket for offline scanner testing."""

    def __init__(
        self,
        family: int = socket.AF_INET,
        type: int = socket.SOCK_STREAM,
        proto: int = 0,
    ) -> None:
        self.family = family
        self.type = type
        self.proto = proto
        self.timeout: float | None = None
        self.connected_addr: Any = None
        self.sent_data: list[bytes] = []
        self.recv_data = b""
        self.should_timeout = False
        self.should_os_error = False

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout

    def connect(self, addr: Any) -> None:
        self.connected_addr = addr
        if self.should_timeout:
            raise socket.timeout("connection timed out")
        if self.should_os_error:
            raise OSError("connection refused")

    def sendall(self, data: bytes) -> None:
        self.sent_data.append(data)

    def recv(self, bufsize: int) -> bytes:
        if self.should_timeout:
            raise socket.timeout("recv timed out")
        return self.recv_data

    def close(self) -> None:
        pass

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        pass


def test_scan_ports_empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan with empty or invalid port list returns empty results list."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 0))
        ],
    )
    results = scan_ports("127.0.0.1", [])
    assert results == []

    # Also check when invalid ports are passed
    results_invalid = scan_ports("127.0.0.1", [-5, 70000, "invalid", True])
    assert results_invalid == []


def test_scan_single_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan port handling timeout correctly via monkeypatched socket."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 22))
        ],
    )

    def fake_socket_factory(*args: Any, **kwargs: Any) -> FakeSocket:
        s = FakeSocket(*args, **kwargs)
        s.should_timeout = True
        return s

    monkeypatch.setattr(socket, "socket", fake_socket_factory)

    status = scanner._scan_single("127.0.0.1", 22, timeout=0.1)
    assert status.port == 22
    assert status.open is False
    assert status.reason == "timeout"


def test_scan_single_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan port handling a check that raises / OSError gracefully."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 80))
        ],
    )

    def fake_socket_factory(*args: Any, **kwargs: Any) -> FakeSocket:
        s = FakeSocket(*args, **kwargs)
        s.should_os_error = True
        return s

    monkeypatch.setattr(socket, "socket", fake_socket_factory)

    status = scanner._scan_single("127.0.0.1", 80, timeout=0.5)
    assert status.port == 80
    assert status.open is False
    assert status.reason == "connection refused"


def test_scan_ports_result_aggregation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scan multiple ports with mixed open, timeout, and closed results, ensuring aggregation and sorting."""
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, port))
        ],
    )

    def fake_socket_factory(family: int, type: int, proto: int = 0) -> FakeSocket:
        # We need to know which port is being connected to.
        # But socket() doesn't receive port directly. We store active port in thread or track via instance.
        # Alternatively, we can patch socket.socket or connect.
        # Let's inspect how connect is called or patch socket.socket to capture connection.
        s = FakeSocket(family, type, proto)
        return s

    # Let's override socket.socket or patch _scan_single behavior by patching socket.socket directly and checking sockaddr[1]
    class PortAwareFakeSocket(FakeSocket):
        def connect(self, addr: Any) -> None:
            self.connected_addr = addr
            port = addr[1]
            if port == 22:
                # Open SSH with banner
                self.recv_data = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu1\r\n"
            elif port == 80:
                # Timeout
                raise socket.timeout("timeout")
            else:
                # Closed / connection refused
                raise OSError("connection refused")

    monkeypatch.setattr(socket, "socket", PortAwareFakeSocket)

    results = scan_ports("127.0.0.1", [80, 22, 443])
    # Should be sorted by port: 22, 80, 443
    assert [r.port for r in results] == [22, 80, 443]

    assert results[0].port == 22
    assert results[0].open is True
    assert results[0].service == "ssh"
    assert results[0].version == "9.6p1"

    assert results[1].port == 80
    assert results[1].open is False
    assert results[1].reason == "timeout"

    assert results[2].port == 443
    assert results[2].open is False
    assert results[2].reason == "connection refused"

"""Offline regression tests for bounded bastion (jump host) connections.

``paramiko.Transport((host, port))`` performs a blocking ``socket.connect``
with no timeout, so an unresponsive bastion could pin a scan worker forever.
The gateway path must use the configured scan timeout for both the TCP
connect and the SSH banner/auth handshakes.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from auditless import ssh_client
from auditless.ssh_client import SSHSession


def test_gateway_connect_and_handshake_use_scan_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TCP connect, banner wait and auth wait all honour the scan timeout."""
    sock = MagicMock()
    transport = MagicMock()
    channel = MagicMock()
    transport.open_channel.return_value = channel
    create_connection = MagicMock(return_value=sock)
    transport_class = MagicMock(return_value=transport)

    monkeypatch.setattr(ssh_client.socket, "create_connection", create_connection)
    monkeypatch.setattr(ssh_client.paramiko, "Transport", transport_class)

    session = SSHSession(
        "inner",
        "u",
        "p",
        timeout=7.5,
        gateway={"hostname": "bastion", "port": 2222, "username": "b"},
    )

    assert session._open_gateway_channel() is channel
    create_connection.assert_called_once_with(("bastion", 2222), timeout=7.5)
    transport_class.assert_called_once_with(sock)
    assert transport.banner_timeout == 7.5
    assert transport.handshake_timeout == 7.5
    assert transport.auth_timeout == 7.5
    transport.set_keepalive.assert_called_once_with(30)
    assert session._gateway_transport is transport


def test_gateway_connect_failure_closes_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed transport setup cannot leak the just-opened socket."""
    sock = MagicMock()
    monkeypatch.setattr(
        ssh_client.socket, "create_connection", MagicMock(return_value=sock)
    )

    def _boom(_sock: object) -> None:
        raise RuntimeError("tls-ish handshake failed")

    monkeypatch.setattr(ssh_client.paramiko, "Transport", _boom)

    session = SSHSession("inner", "u", "p", gateway={"hostname": "bastion", "port": 22})
    with pytest.raises(RuntimeError, match="handshake failed"):
        session._open_gateway_channel()
    sock.close.assert_called_once()
    assert session._gateway_transport is None


def test_gateway_auth_failure_closes_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed SSH handshake closes the transport before re-raising."""
    transport = MagicMock()
    transport.connect.side_effect = RuntimeError("auth timeout")
    monkeypatch.setattr(
        ssh_client.socket, "create_connection", MagicMock(return_value=MagicMock())
    )
    monkeypatch.setattr(
        ssh_client.paramiko, "Transport", MagicMock(return_value=transport)
    )

    session = SSHSession("inner", "u", "p", gateway={"hostname": "bastion", "port": 22})
    with pytest.raises(RuntimeError, match="auth timeout"):
        session._open_gateway_channel()
    transport.close.assert_called_once()
    assert session._gateway_transport is None

"""Offline tests for auditless/ssh_client.py edge cases:
connection errors, timeouts, nonzero exit codes, and output decoding.
"""

from __future__ import annotations

import socket
from unittest.mock import MagicMock, patch

import pytest

from auditless.ssh_client import SSHSession


def test_ssh_session_connection_error() -> None:
    """Connection errors (e.g. socket.error / OSError) during connect raise properly."""
    with patch("auditless.ssh_client.paramiko.SSHClient") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client
        mock_client.connect.side_effect = OSError("Network is unreachable")

        session = SSHSession("target.host", "user", "pass")
        with pytest.raises(OSError, match="Network is unreachable"):
            session.connect()
        assert session._client is None


def test_ssh_session_timeout() -> None:
    """Connection or command timeouts raise expected timeout exceptions."""
    with patch("auditless.ssh_client.paramiko.SSHClient") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client
        mock_client.connect.side_effect = socket.timeout("timed out")

        session = SSHSession("target.host", "user", "pass")
        with pytest.raises(socket.timeout, match="timed out"):
            session.connect()

    # Also test command execution timeout / socket.timeout raised by exec_command or channel
    with patch("auditless.ssh_client.paramiko.SSHClient") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client
        mock_client.connect.return_value = None

        mock_stdout = MagicMock()
        mock_stderr = MagicMock()
        mock_stdout.channel.recv_exit_status.side_effect = socket.timeout(
            "command timed out"
        )
        mock_client.exec_command.return_value = (
            MagicMock(),
            mock_stdout,
            mock_stderr,
        )

        session = SSHSession("target.host", "user", "pass")
        session.connect()
        with pytest.raises(socket.timeout, match="command timed out"):
            session.run("sleep 100")


def test_ssh_session_nonzero_exit_code() -> None:
    """Nonzero exit codes from remote commands are correctly returned along with stdout/stderr."""
    with patch("auditless.ssh_client.paramiko.SSHClient") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client
        mock_client.connect.return_value = None

        mock_stdout = MagicMock()
        mock_stderr = MagicMock()
        mock_stdout.channel.recv_exit_status.return_value = 127
        mock_stdout.read.return_value = b""
        mock_stderr.read.return_value = b"bash: unknown-command: command not found"
        mock_client.exec_command.return_value = (
            MagicMock(),
            mock_stdout,
            mock_stderr,
        )

        session = SSHSession("target.host", "user", "pass")
        session.connect()
        exit_code, stdout, stderr = session.run("unknown-command")

        assert exit_code == 127
        assert stdout == ""
        assert stderr == "bash: unknown-command: command not found"


def test_ssh_session_output_decoding_and_replacement() -> None:
    """Output with invalid UTF-8 bytes is correctly decoded using replacement characters and stripped."""
    with patch("auditless.ssh_client.paramiko.SSHClient") as mock_client_class:
        mock_client = MagicMock()
        mock_client_class.return_value = mock_client
        mock_client.connect.return_value = None

        mock_stdout = MagicMock()
        mock_stderr = MagicMock()
        mock_stdout.channel.recv_exit_status.return_value = 0
        # Include invalid utf-8 byte sequence \xff and surrounding whitespace/newlines
        mock_stdout.read.return_value = b"  Hello \xff World! \n "
        mock_stderr.read.return_value = b"  Warning \x80 error \n "
        mock_client.exec_command.return_value = (
            MagicMock(),
            mock_stdout,
            mock_stderr,
        )

        session = SSHSession("target.host", "user", "pass")
        session.connect()
        exit_code, stdout, stderr = session.run("bad-encoding-cmd")

        assert exit_code == 0
        assert stdout == "Hello \ufffd World!"
        assert stderr == "Warning \ufffd error"

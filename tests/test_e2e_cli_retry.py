"""Offline tests for the e2e one-shot CLI retry helper.

These do not need a docker daemon: they exercise the bounded retry that
keeps a transient SSH transport loss on a loaded runner from failing an
otherwise healthy end-to-end job.
"""

import subprocess

import test_e2e


def _completed(returncode: int, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["auditless"], returncode=returncode, stdout="", stderr=stderr
    )


def test_run_cli_retries_transient_ssh_session_loss(monkeypatch):
    """A lost session is retried; the next clean scan is returned."""
    calls = []
    sleeps = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        if len(calls) == 1:
            return _completed(2, "auditless: error: SSH failed: SSH session not active")
        return _completed(0, "")

    monkeypatch.setattr(test_e2e.subprocess, "run", fake_run)
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    proc = test_e2e.run_cli("host", "user", "pw")

    assert proc.returncode == 0
    assert len(calls) == 2
    assert sleeps == [2.0]


def test_run_cli_does_not_retry_real_scan_failures(monkeypatch):
    """Non-transport failures surface immediately, with no sleep."""
    calls = []
    sleeps = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        return _completed(2, "auditless: error: SSH failed: Authentication failed")

    monkeypatch.setattr(test_e2e.subprocess, "run", fake_run)
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    proc = test_e2e.run_cli("host", "user", "pw")

    assert proc.returncode == 2
    assert len(calls) == 1
    assert sleeps == []


def test_run_cli_returns_last_failure_after_bounded_retries(monkeypatch):
    """Persistent transport loss stays bounded and preserves the last exit."""
    calls = []
    sleeps = []

    def fake_run(*args, **kwargs):
        calls.append((args, kwargs))
        return _completed(2, "SSH failed: SSH session not active")

    monkeypatch.setattr(test_e2e.subprocess, "run", fake_run)
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    proc = test_e2e.run_cli("host", "user", "pw", attempts=2)

    assert proc.returncode == 2
    assert len(calls) == 2
    assert sleeps == [2.0]

"""Offline tests for the e2e registry pull helper.

These do not need a docker daemon: they exercise the bounded retry loop
that keeps a transient registry stall from failing every e2e test during
fixture setup.
"""

import subprocess

import pytest

import test_e2e


def test_docker_pull_retries_transient_timeout(monkeypatch):
    """One timed-out attempt is retried; a later success returns quietly."""
    calls = []
    sleeps = []

    def fake_docker(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise subprocess.TimeoutExpired(cmd=["docker"], timeout=1)
        return subprocess.CompletedProcess(args=args, returncode=0)

    monkeypatch.setattr(test_e2e, "docker", fake_docker)
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    test_e2e.docker_pull("example/target:1", attempts=3, timeout=1)

    assert len(calls) == 2
    assert calls[0] == ("pull", "--quiet", "example/target:1")
    assert sleeps == [test_e2e.PULL_RETRY_DELAY]


def test_docker_pull_retries_nonzero_exit_then_succeeds(monkeypatch):
    """Registry 5xx/rate-limit exits are retried, not fatal on first try."""
    calls = []

    def fake_docker(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise subprocess.CalledProcessError(1, ["docker", "pull"])
        return subprocess.CompletedProcess(args=args, returncode=0)

    monkeypatch.setattr(test_e2e, "docker", fake_docker)
    monkeypatch.setattr(test_e2e.time, "sleep", lambda _delay: None)

    test_e2e.docker_pull("example/target:1", attempts=3, timeout=1)

    assert len(calls) == 2


def test_docker_pull_raises_after_final_attempt(monkeypatch):
    """Persistent failure is bounded: raise on the last attempt, no loop."""
    calls = []
    sleeps = []

    def always_timeout(*args, **kwargs):
        calls.append(args)
        raise subprocess.TimeoutExpired(cmd=["docker"], timeout=1)

    monkeypatch.setattr(test_e2e, "docker", always_timeout)
    monkeypatch.setattr(test_e2e.time, "sleep", sleeps.append)

    with pytest.raises(subprocess.TimeoutExpired):
        test_e2e.docker_pull("example/target:1", attempts=2, timeout=1)

    assert len(calls) == 2
    assert sleeps == [test_e2e.PULL_RETRY_DELAY]

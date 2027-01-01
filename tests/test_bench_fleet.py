"""Offline edge-case tests for ``scripts/bench_fleet.py``.

Covers the ``__main__`` positional-target parsing, tiny and zero-size
fleets, the sequential/parallel speedup summary math with a fixed fake
clock, and error handling (keygen/docker failures, failed scans, fleet
job-count mismatch, health-poll retries and timeout). Every subprocess
(docker, ssh-keygen), SSH and network call is mocked: no daemon, no
containers, no HTTP traffic and no real waiting.
"""

from __future__ import annotations

import importlib.util
import inspect
import runpy
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path
from typing import Any

import pytest

from auditless import client as client_module

ROOT = Path(__file__).resolve().parent.parent
BENCH_SCRIPT = ROOT / "scripts" / "bench_fleet.py"
FAKE_PUB_KEY = "ssh-ed25519 AAAAbench bench"


def _load_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("bench_fleet_edges", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def bench() -> types.ModuleType:
    return _load_module()


class _ListClock:
    """``time.time`` stand-in that replays fixed readings in order."""

    def __init__(self, readings: list[float]) -> None:
        self._readings = iter(readings)
        self.calls = 0

    def __call__(self) -> float:
        self.calls += 1
        return next(self._readings)


class _StepClock:
    """``time.time`` stand-in that advances by ``step`` on every call."""

    def __init__(self, step: float = 1.0, start: float = 0.0) -> None:
        self._value = start
        self._step = step
        self.calls = 0

    def __call__(self) -> float:
        self.calls += 1
        value = self._value
        self._value += self._step
        return value


class _Sleeper:
    """``time.sleep`` stand-in that records requested durations."""

    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


class _FakeSubprocessRun:
    """Replaces ``subprocess.run``: fakes ssh-keygen, records docker calls.

    The ssh-keygen stand-in writes the public key file the benchmark then
    reads; docker stand-ins succeed unless ``fail_ssh_keygen`` or a docker
    command prefix in ``fail_docker`` requests a ``CalledProcessError``.
    """

    def __init__(
        self, *, fail_ssh_keygen: bool = False, fail_docker: tuple[str, ...] = ()
    ) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.fail_ssh_keygen = fail_ssh_keygen
        self.fail_docker = tuple(fail_docker)

    def __call__(
        self, cmd: list[str], *args: Any, **kwargs: Any
    ) -> subprocess.CompletedProcess:
        cmd = [str(part) for part in cmd]
        self.calls.append((cmd, kwargs))
        if cmd[0] == "ssh-keygen":
            if self.fail_ssh_keygen:
                raise subprocess.CalledProcessError(1, cmd)
            key_path = cmd[cmd.index("-f") + 1]
            Path(key_path + ".pub").write_text(FAKE_PUB_KEY + "\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if self.fail_docker and tuple(cmd[: len(self.fail_docker)]) == self.fail_docker:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def docker_calls(self) -> list[list[str]]:
        return [cmd for cmd, _ in self.calls if cmd[0] == "docker"]


def _make_client_class(
    log: list[Any],
    *,
    health_failures: int = 0,
    fail_wait_prefix: str | None = None,
    wait_error: str = "job failed",
    fleet_jobs: list[dict[str, Any]] | None = None,
) -> type:
    """Build an ``ApiClient`` stand-in recording calls into ``log``."""

    class FakeApiClient:
        def __init__(self, base_url: str, timeout: float) -> None:
            self.base_url = base_url
            self.timeout = timeout
            self.health_calls = 0
            self.created_hosts: list[tuple[Any, ...]] = []
            self.scans: list[tuple[str, str]] = []
            self.waited: list[tuple[str, float, float]] = []
            self.fleet_calls: list[tuple[Any, ...]] = []
            log.append(self)

        def health(self) -> dict[str, str]:
            self.health_calls += 1
            if self.health_calls <= health_failures:
                raise ConnectionError("server not ready")
            return {"status": "ok"}

        def create_host(self, name: str, hostname: str, user: str, **kwargs: Any):
            self.created_hosts.append(
                (name, hostname, user, kwargs.get("port"), kwargs.get("auth"))
            )
            return {"id": f"host-{len(self.created_hosts) - 1}"}

        def start_scan(self, host_id: str, password: str) -> dict[str, str]:
            self.scans.append((host_id, password))
            return {"id": f"job-{len(self.scans) - 1}"}

        def wait_for(
            self, job_id: str, deadline: float, interval: float
        ) -> dict[str, str]:
            self.waited.append((job_id, deadline, interval))
            if fail_wait_prefix is not None and job_id.startswith(fail_wait_prefix):
                return {"status": "failed", "error": wait_error}
            return {"status": "done"}

        def fleet_scan(
            self, host_ids: list[str], password: str, max_concurrent: int
        ) -> dict[str, list[dict[str, str]]]:
            self.fleet_calls.append((list(host_ids), password, max_concurrent))
            if fleet_jobs is not None:
                return {"jobs": [dict(job) for job in fleet_jobs]}
            return {
                "jobs": [{"job_id": f"fjob-{index}"} for index in range(len(host_ids))]
            }

    return FakeApiClient


def _install_fakes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    clock: Any,
    runner: _FakeSubprocessRun,
) -> _Sleeper:
    """Swap every external touchpoint of the script for local fakes."""
    monkeypatch.setattr(tempfile, "mkdtemp", lambda **kwargs: str(tmp_path))
    monkeypatch.setattr(subprocess, "run", runner)
    sleeper = _Sleeper()
    monkeypatch.setattr(time, "time", clock)
    monkeypatch.setattr(time, "sleep", sleeper)
    return sleeper


def _run_main(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    targets: int,
    *,
    clock: Any,
    runner: _FakeSubprocessRun,
    **client_options: Any,
) -> tuple[Any, _Sleeper, _FakeSubprocessRun]:
    """Run ``bench.main(targets)`` fully mocked; return client, sleeper, runner."""
    log: list[Any] = []
    client_class = _make_client_class(log, **client_options)
    monkeypatch.setattr(bench, "ApiClient", client_class)
    sleeper = _install_fakes(monkeypatch, tmp_path, clock=clock, runner=runner)
    bench.main(targets)
    return log[-1], sleeper, runner


def _run_entrypoint(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    argv: list[str],
    *,
    clock: Any,
    runner: _FakeSubprocessRun,
    **client_options: Any,
) -> tuple[Any, _Sleeper, _FakeSubprocessRun]:
    """Execute the script like ``python scripts/bench_fleet.py <argv>``."""
    log: list[Any] = []
    client_class = _make_client_class(log, **client_options)
    monkeypatch.setattr(client_module, "ApiClient", client_class)
    sleeper = _install_fakes(monkeypatch, tmp_path, clock=clock, runner=runner)
    monkeypatch.setattr(sys, "argv", list(argv))
    runpy.run_path(str(BENCH_SCRIPT), run_name="__main__")
    return log[-1], sleeper, runner


# --- module import and docker wrapper ----------------------------------------


def test_loading_module_does_not_run_docker_or_benchmark(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Importing the script binds helpers without launching anything."""
    runner = _FakeSubprocessRun()
    _install_fakes(monkeypatch, tmp_path, clock=_ListClock([0.0]), runner=runner)

    module = _load_module()

    assert runner.calls == []
    assert callable(module.main)
    assert inspect.signature(module.main).parameters["targets"].default == 3
    assert module.SSH_IMAGE == "lscr.io/linuxserver/openssh-server:latest"
    assert module.NETWORK == "auditless-bench-net"
    assert module.APP == "auditless-bench-app"


def test_docker_wrapper_runs_checked_captured_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``docker()`` shells out with check/capture/text and returns the result."""
    seen: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen["cmd"] = list(cmd)
        seen["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, 0, "out", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    module = _load_module()

    result = module.docker("network", "create", "net")

    assert seen["cmd"] == ["docker", "network", "create", "net"]
    assert seen["kwargs"] == {"capture_output": True, "text": True, "check": True}
    assert isinstance(result, subprocess.CompletedProcess)
    assert result.stdout == "out"


# --- __main__ argument parsing ------------------------------------------------


def test_entrypoint_without_arguments_uses_three_target_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No argv target defaults to 3 hosts and prints the full summary."""
    runner = _FakeSubprocessRun()
    # end, health-loop check, scan start, sequential end, fleet start, fleet end
    clock = _ListClock([0.0, 100.0, 100.0, 108.0, 108.0, 110.0])
    client, sleeper, _entry_runner = _run_entrypoint(
        monkeypatch, tmp_path, ["bench_fleet.py"], clock=clock, runner=runner
    )

    assert clock.calls == 6
    assert sleeper.calls == []
    assert runner.calls[0][0] == [
        "ssh-keygen",
        "-t",
        "ed25519",
        "-N",
        "",
        "-C",
        "bench",
        "-f",
        str(tmp_path / "key"),
    ]
    assert (client.base_url, client.timeout) == ("http://127.0.0.1:18088", 60.0)
    assert client.created_hosts == [
        ("bench-0", "auditless-bench-0", "tester", 2222, "password"),
        ("bench-1", "auditless-bench-1", "tester", 2222, "password"),
        ("bench-2", "auditless-bench-2", "tester", 2222, "password"),
    ]
    assert client.scans == [
        ("host-0", "benchpw"),
        ("host-1", "benchpw"),
        ("host-2", "benchpw"),
    ]
    assert client.fleet_calls == [(["host-0", "host-1", "host-2"], "benchpw", 3)]
    expected_bench_run = [
        "docker",
        "run",
        "-d",
        "--name",
        "auditless-bench-0",
        "--network",
        "auditless-bench-net",
        "-e",
        "USER_NAME=tester",
        "-e",
        "USER_PASSWORD=benchpw",
        "-e",
        "PASSWORD_ACCESS=true",
        "-e",
        f"PUBLIC_KEY={FAKE_PUB_KEY}",
        "lscr.io/linuxserver/openssh-server:latest",
    ]
    assert expected_bench_run in runner.docker_calls()
    assert runner.docker_calls()[-2:] == [
        [
            "docker",
            "rm",
            "-f",
            "auditless-bench-app",
            "auditless-bench-0",
            "auditless-bench-1",
            "auditless-bench-2",
        ],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]
    assert capsys.readouterr().out == (
        "targets:    3\n" "sequential: 8.0s\n" "parallel:   2.0s\n" "speedup:    4.0x\n"
    )


def test_entrypoint_positional_argument_sizes_the_fleet(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A positional target becomes the fleet size and scan concurrency."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 10.0, 10.0, 14.0, 14.0, 16.0])
    client, _sleeper, _runner = _run_entrypoint(
        monkeypatch, tmp_path, ["bench_fleet.py", "1"], clock=clock, runner=runner
    )

    assert len(client.created_hosts) == 1
    assert client.fleet_calls == [(["host-0"], "benchpw", 1)]
    out = capsys.readouterr().out
    assert "targets:    1\n" in out
    assert "speedup:    2.0x\n" in out


def test_entrypoint_ignores_arguments_beyond_the_first(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Only ``sys.argv[1]`` is parsed; trailing extras do not fail the run."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 0.0, 0.0, 2.0, 2.0, 3.0])
    client, _sleeper, _runner = _run_entrypoint(
        monkeypatch,
        tmp_path,
        ["bench_fleet.py", "2", "extra"],
        clock=clock,
        runner=runner,
    )

    assert len(client.created_hosts) == 2
    assert client.fleet_calls == [(["host-0", "host-1"], "benchpw", 2)]


def test_entrypoint_rejects_non_integer_targets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A non-integer target fails in ``int(sys.argv[1])`` before any work."""
    runner = _FakeSubprocessRun()
    log: list[Any] = []
    client_class = _make_client_class(log)
    monkeypatch.setattr(client_module, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=_ListClock([0.0]), runner=runner)
    monkeypatch.setattr(sys, "argv", ["bench_fleet.py", "many"])

    with pytest.raises(ValueError):
        runpy.run_path(str(BENCH_SCRIPT), run_name="__main__")

    assert runner.calls == []
    assert log == []


# --- main: tiny and zero fleets ----------------------------------------------


def test_main_single_target_runs_one_host_one_scan_pair(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A one-target fleet scans each host exactly once, sequentially and in fleet."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 100.0, 100.0, 101.0, 101.0, 101.5])

    client, sleeper, _runner = _run_main(
        bench, monkeypatch, tmp_path, 1, clock=clock, runner=runner
    )

    assert sleeper.calls == []
    assert client.created_hosts == [
        ("bench-0", "auditless-bench-0", "tester", 2222, "password")
    ]
    assert client.scans == [("host-0", "benchpw")]
    assert client.waited == [("job-0", 600, 5.0), ("fjob-0", 600, 5.0)]
    assert client.fleet_calls == [(["host-0"], "benchpw", 1)]
    assert runner.docker_calls()[-2] == [
        "docker",
        "rm",
        "-f",
        "auditless-bench-app",
        "auditless-bench-0",
    ]
    assert capsys.readouterr().out == (
        "targets:    1\n" "sequential: 1.0s\n" "parallel:   0.5s\n" "speedup:    2.0x\n"
    )


def test_main_zero_targets_never_launches_containers_or_scans(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Zero targets skip bench containers entirely and summarize zeros."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 5.0, 5.0, 5.0, 5.0, 5.0])

    client, _sleeper, _runner = _run_main(
        bench, monkeypatch, tmp_path, 0, clock=clock, runner=runner
    )

    assert client.created_hosts == []
    assert client.scans == []
    assert client.waited == []
    assert client.fleet_calls == [([], "benchpw", 0)]
    assert runner.docker_calls() == [
        ["docker", "network", "create", "auditless-bench-net"],
        ["docker", "pull", "lscr.io/linuxserver/openssh-server:latest"],
        ["docker", "build", "-t", "auditless:bench", "."],
        [
            "docker",
            "run",
            "-d",
            "--name",
            "auditless-bench-app",
            "--network",
            "auditless-bench-net",
            "-p",
            "127.0.0.1:18088:8080",
            "-e",
            "AUDITLESS_DATA_DIR=/app/data",
            "auditless:bench",
            "--serve",
            "--serve-host",
            "0.0.0.0",
        ],
        ["docker", "rm", "-f", "auditless-bench-app"],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]
    assert capsys.readouterr().out == (
        "targets:    0\n" "sequential: 0.0s\n" "parallel:   0.0s\n" "speedup:    0.0x\n"
    )


# --- main: summary math ------------------------------------------------------


def test_main_summary_speedup_clamps_tiny_parallel_durations(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A sub-floor parallel time divides by the 0.01s floor instead of crashing."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 20.0, 20.0, 20.5, 20.5, 20.5])

    _run_main(bench, monkeypatch, tmp_path, 2, clock=clock, runner=runner)

    assert capsys.readouterr().out == (
        "targets:    2\n"
        "sequential: 0.5s\n"
        "parallel:   0.0s\n"
        "speedup:    50.0x\n"
    )


def test_main_summary_rounds_speedup_to_one_decimal(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """8s sequential over 3s parallel reports the 2.7x rounding."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 0.0, 0.0, 8.0, 8.0, 11.0])

    _run_main(bench, monkeypatch, tmp_path, 1, clock=clock, runner=runner)

    out = capsys.readouterr().out
    assert "sequential: 8.0s\n" in out
    assert "parallel:   3.0s\n" in out
    assert "speedup:    2.7x\n" in out


# --- main: error handling ----------------------------------------------------


def test_main_ssh_keygen_failure_aborts_before_any_docker_call(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A keygen failure propagates before the network or containers exist."""
    runner = _FakeSubprocessRun(fail_ssh_keygen=True)
    log: list[Any] = []
    client_class = _make_client_class(log)
    monkeypatch.setattr(bench, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=_ListClock([0.0]), runner=runner)

    with pytest.raises(subprocess.CalledProcessError):
        bench.main(1)

    assert runner.calls[0][0][0] == "ssh-keygen"
    assert runner.docker_calls() == []
    assert log == []


def test_main_docker_pull_failure_still_tears_down_network_and_containers(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A failing pull re-raises but the finally block removes everything."""
    runner = _FakeSubprocessRun(fail_docker=("docker", "pull"))
    log: list[Any] = []
    client_class = _make_client_class(log)
    monkeypatch.setattr(bench, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=_ListClock([0.0]), runner=runner)

    with pytest.raises(subprocess.CalledProcessError):
        bench.main(2)

    assert runner.docker_calls() == [
        ["docker", "network", "create", "auditless-bench-net"],
        ["docker", "pull", "lscr.io/linuxserver/openssh-server:latest"],
        [
            "docker",
            "rm",
            "-f",
            "auditless-bench-app",
            "auditless-bench-0",
            "auditless-bench-1",
        ],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]
    assert log == []


def test_main_failed_sequential_scan_raises_server_error(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A non-done sequential scan asserts with the server-provided error text."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 10.0, 10.0])
    log: list[Any] = []
    client_class = _make_client_class(
        log, fail_wait_prefix="job", wait_error="ssh auth failed"
    )
    monkeypatch.setattr(bench, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=clock, runner=runner)

    with pytest.raises(AssertionError, match="ssh auth failed"):
        bench.main(1)

    client = log[-1]
    assert client.scans == [("host-0", "benchpw")]
    assert client.waited == [("job-0", 600, 5.0)]
    assert runner.docker_calls()[-2:] == [
        ["docker", "rm", "-f", "auditless-bench-app", "auditless-bench-0"],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]


def test_main_fleet_job_count_mismatch_asserts(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Fewer fleet jobs than targets fails the count assertion."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 10.0, 10.0, 12.0, 12.0])
    log: list[Any] = []
    client_class = _make_client_class(log, fleet_jobs=[{"job_id": "only-one"}])
    monkeypatch.setattr(bench, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=clock, runner=runner)

    with pytest.raises(AssertionError):
        bench.main(2)

    client = log[-1]
    assert client.waited == [("job-0", 600, 5.0), ("job-1", 600, 5.0)]
    assert client.fleet_calls == [(["host-0", "host-1"], "benchpw", 2)]
    assert runner.docker_calls()[-2:] == [
        [
            "docker",
            "rm",
            "-f",
            "auditless-bench-app",
            "auditless-bench-0",
            "auditless-bench-1",
        ],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]


def test_main_failed_fleet_job_raises_server_error_and_cleans_up(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """A failed fleet job asserts with its error and still tears down."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 10.0, 10.0, 11.0, 11.0])
    log: list[Any] = []
    client_class = _make_client_class(
        log, fail_wait_prefix="fjob", wait_error="fleet job died"
    )
    monkeypatch.setattr(bench, "ApiClient", client_class)
    _install_fakes(monkeypatch, tmp_path, clock=clock, runner=runner)

    with pytest.raises(AssertionError, match="fleet job died"):
        bench.main(1)

    client = log[-1]
    assert client.waited == [("job-0", 600, 5.0), ("fjob-0", 600, 5.0)]
    assert runner.docker_calls()[-2:] == [
        ["docker", "rm", "-f", "auditless-bench-app", "auditless-bench-0"],
        ["docker", "network", "rm", "auditless-bench-net"],
    ]


def test_main_health_poll_retries_until_server_is_ready(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Health failures are retried once per second until the server answers."""
    runner = _FakeSubprocessRun()
    clock = _ListClock([0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 5.0, 6.0])

    client, sleeper, _runner = _run_main(
        bench,
        monkeypatch,
        tmp_path,
        1,
        clock=clock,
        runner=runner,
        health_failures=2,
    )

    assert client.health_calls == 3
    assert sleeper.calls == [1, 1]
    assert "speedup:    1.0x\n" in capsys.readouterr().out


def test_main_health_poll_gives_up_after_120_seconds(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A never-ready server is abandoned once the 120s window elapses."""
    runner = _FakeSubprocessRun()
    clock = _StepClock(step=1.0)

    client, sleeper, _runner = _run_main(
        bench,
        monkeypatch,
        tmp_path,
        1,
        clock=clock,
        runner=runner,
        health_failures=10**6,
    )

    # Checks at t=1..119 run a retry body; the t=120 check ends the window.
    assert client.health_calls == 119
    assert sleeper.calls == [1] * 119
    out = capsys.readouterr().out
    assert "targets:    1\n" in out
    assert "speedup:    1.0x\n" in out

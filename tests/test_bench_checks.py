"""Offline edge-case tests for ``scripts/bench_checks.py``.

Covers CLI argument parsing, empty and single-check suite inputs, median
timing math with a fixed fake clock, and error handling. No network, SSH
or real benchmarking is exercised.
"""

from __future__ import annotations

import importlib.util
import statistics
import sys
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
BENCH_SCRIPT = ROOT / "scripts" / "bench_checks.py"


def _load_module() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("bench_checks_edges", BENCH_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def bench() -> types.ModuleType:
    return _load_module()


class _FakeClock:
    """Deterministic replacement for ``time.perf_counter``."""

    def __init__(self, readings: list[float]) -> None:
        self._readings = iter(readings)

    def __call__(self) -> float:
        return next(self._readings)


def _stub_main(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    *,
    seq: float,
    par: float,
    results: list[Any],
    argv: list[str] | None = None,
) -> dict[str, Any]:
    """Replace benchmarking dependencies with fixed fakes for ``main()``."""
    captured: dict[str, Any] = {
        "latencies": [],
        "seq_calls": [],
        "time_calls": [],
        "cache_disabled": 0,
    }

    def fake_disable_cache() -> None:
        captured["cache_disabled"] += 1

    class FakeLatencySSH:
        def __init__(self, latency: float) -> None:
            captured["latencies"].append(latency)

    def fake_run_seq(ssh: Any, password: str = "") -> list[Any]:
        captured["seq_calls"].append((ssh, password))
        return list(results)

    def fake_run_parallel(
        ssh: Any, password: str = "", max_workers: int = 8
    ) -> list[Any]:
        return list(results)

    def fake_time(fn: Any, *args: Any, repeats: int = 3) -> float:
        is_parallel = fn is fake_run_parallel
        captured["time_calls"].append(
            {"parallel": is_parallel, "args": args, "repeats": repeats}
        )
        return par if is_parallel else seq

    monkeypatch.setattr(bench, "disable_command_cache", fake_disable_cache)
    monkeypatch.setattr(bench, "LatencySSH", FakeLatencySSH)
    monkeypatch.setattr(bench, "run_all_checks", fake_run_seq)
    monkeypatch.setattr(bench, "run_all_checks_parallel", fake_run_parallel)
    monkeypatch.setattr(bench, "_time", fake_time)
    monkeypatch.setattr(
        sys, "argv", ["bench_checks.py"] if argv is None else list(argv)
    )
    return captured


# --- _time: fixed clock and median math ------------------------------------


def test_time_returns_median_duration_for_odd_repeats(
    bench: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three fixed samples yield their median duration."""
    clock = _FakeClock([1.0, 3.0, 10.0, 11.0, 20.0, 24.0])
    monkeypatch.setattr(bench.time, "perf_counter", clock)
    calls: list[tuple[Any, ...]] = []

    def fake_suite(*args: Any) -> list[str]:
        calls.append(args)
        return ["result"]

    elapsed = bench._time(fake_suite, "arg", 2, repeats=3)
    assert elapsed == statistics.median([2.0, 1.0, 4.0]) == 2.0
    assert calls == [("arg", 2)] * 3


def test_time_returns_mean_of_middle_samples_for_even_repeats(
    bench: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two fixed samples collapse to their mean."""
    clock = _FakeClock([0.0, 1.0, 2.0, 6.0])
    monkeypatch.setattr(bench.time, "perf_counter", clock)
    elapsed = bench._time(lambda: ["one"], repeats=2)
    assert elapsed == statistics.median([1.0, 4.0]) == 2.5


def test_time_accepts_single_check_result(
    bench: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A one-check suite result is truthy and timed normally."""
    clock = _FakeClock([5.0, 5.5])
    monkeypatch.setattr(bench.time, "perf_counter", clock)
    assert bench._time(lambda: ["only-check"], repeats=1) == 0.5


def test_time_rejects_empty_suite_result(
    bench: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty result fails fast with the documented assertion."""
    clock = _FakeClock([0.0, 1.0])
    monkeypatch.setattr(bench.time, "perf_counter", clock)
    with pytest.raises(AssertionError, match="suite returned no results"):
        bench._time(lambda: [], repeats=3)


def test_time_propagates_runner_errors(
    bench: types.ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exceptions from the measured suite are not swallowed."""
    clock = _FakeClock([0.0, 1.0])
    monkeypatch.setattr(bench.time, "perf_counter", clock)

    def failing_suite() -> list[str]:
        raise RuntimeError("suite failed")

    with pytest.raises(RuntimeError, match="suite failed"):
        bench._time(failing_suite, repeats=1)


# --- meets_speedup edge values ---------------------------------------------


def test_meets_speedup_handles_boundary_infinity_and_nan(
    bench: types.ModuleType,
) -> None:
    assert bench.meets_speedup(2.0, 2.0) is True
    assert bench.meets_speedup(0.0, 0.0) is True
    assert bench.meets_speedup(float("inf"), 2.0) is True
    assert bench.meets_speedup(1.999, 2.0) is False
    assert bench.meets_speedup(float("nan"), 2.0) is False


# --- main: argument parsing and summary math -------------------------------


def test_main_default_arguments_single_check_summary(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Defaults wire latency/jobs/repeats and print single-check summary."""
    captured = _stub_main(bench, monkeypatch, seq=2.5, par=1.25, results=["only"])

    assert bench.main() == 0
    out = capsys.readouterr().out

    assert captured["cache_disabled"] == 1
    assert captured["latencies"] == [0.05, 0.05, 0.0]
    assert [call["parallel"] for call in captured["time_calls"]] == [False, True]
    assert [call["repeats"] for call in captured["time_calls"]] == [3, 3]
    parallel_args = captured["time_calls"][1]["args"]
    assert parallel_args[1:] == ("", 8)
    assert len(captured["seq_calls"]) == 1
    assert out == (
        "checks in suite : 1\n"
        "per-call latency: 50ms (simulated RTT)\n"
        "sequential      : 2.50s\n"
        "parallel(8)   : 1.25s\n"
        "speedup         : 2.0x\n"
    )


def test_main_empty_check_suite_reports_zero(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An empty suite computes a zero check count without crashing."""
    captured = _stub_main(bench, monkeypatch, seq=2.0, par=1.0, results=[])

    assert bench.main() == 0
    out = capsys.readouterr().out

    assert captured["cache_disabled"] == 1
    assert "checks in suite : 0\n" in out
    assert "speedup         : 2.0x\n" in out


def test_main_custom_arguments_and_gate_boundary_pass(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Custom flags reach the runner and an exact threshold passes."""
    captured = _stub_main(
        bench,
        monkeypatch,
        seq=4.0,
        par=2.0,
        results=["only"],
        argv=[
            "bench_checks.py",
            "--latency",
            "0.125",
            "--jobs",
            "2",
            "--repeats",
            "5",
            "--check",
            "2.0",
        ],
    )

    assert bench.main() == 0
    out = capsys.readouterr().out

    assert captured["latencies"] == [0.125, 0.125, 0.0]
    assert [call["repeats"] for call in captured["time_calls"]] == [5, 5]
    assert captured["time_calls"][1]["args"][1:] == ("", 2)
    assert "per-call latency: 125ms (simulated RTT)\n" in out
    assert "parallel(2)   : 2.00s\n" in out
    assert "gate: speedup 2.0x >= 2x: PASS\n" in out


def test_main_gate_failure_returns_nonzero(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A speedup below the requested ratio exits with status 1."""
    _stub_main(
        bench,
        monkeypatch,
        seq=3.0,
        par=2.0,
        results=["only"],
        argv=["bench_checks.py", "--check", "2.0"],
    )

    assert bench.main() == 1
    out = capsys.readouterr().out

    assert "speedup         : 1.5x\n" in out
    assert "gate: speedup 1.5x < 2x: FAIL\n" in out


def test_main_zero_parallel_time_reports_infinite_speedup(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A zero parallel duration saturates at infinity and passes the gate."""
    _stub_main(
        bench,
        monkeypatch,
        seq=3.0,
        par=0.0,
        results=["only"],
        argv=["bench_checks.py", "--check", "2.0"],
    )

    assert bench.main() == 0
    out = capsys.readouterr().out

    assert "speedup         : infx\n" in out
    assert "gate: speedup infx >= 2x: PASS\n" in out


# --- main: argument and runtime errors -------------------------------------


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["bench_checks.py", "--jobs", "many"], "invalid int value"),
        (["bench_checks.py", "--latency", "fast"], "invalid float value"),
        (["bench_checks.py", "--check", "nope"], "invalid float value"),
        (["bench_checks.py", "--bogus"], "unrecognized arguments"),
        (["bench_checks.py", "--latency"], "expected one argument"),
    ],
)
def test_main_invalid_arguments_exit_two_before_benchmarking(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    message: str,
) -> None:
    """Malformed CLI input exits 2 via argparse with no benchmarking."""
    captured = _stub_main(bench, monkeypatch, seq=1.0, par=1.0, results=[], argv=argv)

    with pytest.raises(SystemExit) as excinfo:
        bench.main()

    assert excinfo.value.code == 2
    assert message in capsys.readouterr().err
    assert captured["cache_disabled"] == 0
    assert captured["latencies"] == []
    assert captured["seq_calls"] == []


def test_main_help_exits_zero_without_benchmarking(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--help documents every flag and exits before touching the suite."""
    captured = _stub_main(
        bench,
        monkeypatch,
        seq=1.0,
        par=1.0,
        results=[],
        argv=["bench_checks.py", "--help"],
    )

    with pytest.raises(SystemExit) as excinfo:
        bench.main()

    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--latency", "--jobs", "--repeats", "--check"):
        assert flag in out
    assert captured["cache_disabled"] == 0
    assert captured["latencies"] == []


def test_main_propagates_benchmark_errors(
    bench: types.ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A failure while timing the suite surfaces instead of being swallowed."""
    captured = _stub_main(bench, monkeypatch, seq=1.0, par=1.0, results=["only"])

    def failing_time(*args: Any, **kwargs: Any) -> float:
        raise RuntimeError("timer failed")

    monkeypatch.setattr(bench, "_time", failing_time)

    with pytest.raises(RuntimeError, match="timer failed"):
        bench.main()
    assert captured["cache_disabled"] == 1
    assert capsys.readouterr().out == ""

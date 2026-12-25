"""Tests for the (host, command) output cache with TTL (ROADMAP item 28)."""

from collections.abc import Iterator
from types import SimpleNamespace

import pytest

from auditless import checks as checks_mod
from auditless.checks import (
    _run,
    disable_command_cache,
    enable_command_cache,
    get_command_cache_ttl,
    get_max_output_bytes,
    is_command_cache_enabled,
    reset_command_cache,
    set_command_cache_ttl,
    set_max_output_bytes,
    truncate_output,
)
from auditless.ssh_client import SSHSession


class CountingSSH(SSHSession):
    """Session double counting real executions (cache bypass visible)."""

    def __init__(self, hostname: str) -> None:
        super().__init__(hostname, "user", "")
        self.calls = 0

    def run(self, command: str, timeout: float = 10.0) -> tuple[int, str, str]:
        self.calls += 1
        return 0, f"out-{self.hostname}", ""


class AnonymousSSH:
    """Session double without a hostname attribute (empty-key edge case)."""

    def __init__(self) -> None:
        self.calls = 0

    def run(self, command: str, timeout: float = 10.0) -> tuple[int, str, str]:
        self.calls += 1
        return 0, "anon-out", ""


class FakeClock:
    """Deterministic monotonic clock replacing ``time`` inside checks.py."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def sleep(self, seconds: float) -> None:
        """No-op: no production path under test may sleep."""


@pytest.fixture()
def cache_env() -> Iterator[None]:
    """Isolate global cache state (enabled + 300s TTL baseline)."""
    was_enabled = is_command_cache_enabled()
    was_ttl = get_command_cache_ttl()
    enable_command_cache()
    set_command_cache_ttl(300.0)
    reset_command_cache()
    try:
        yield
    finally:
        reset_command_cache()
        set_command_cache_ttl(was_ttl)
        if was_enabled:
            enable_command_cache()
        else:
            disable_command_cache()


@pytest.fixture()
def fake_clock(cache_env: None, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeClock]:
    """Freeze checks.py time source for deterministic TTL boundary tests."""
    clock = FakeClock()
    monkeypatch.setattr(checks_mod, "time", clock)
    return clock


def test_cache_hits_same_host_command(cache_env: None) -> None:
    """Repeat commands on one host execute once."""
    ssh = CountingSSH("web-01")
    assert _run(ssh, "hostname") == (0, "out-web-01", "")
    assert _run(ssh, "hostname") == (0, "out-web-01", "")
    assert ssh.calls == 1


def test_cache_isolates_hosts(cache_env: None) -> None:
    """Same command on different hosts never shares entries (fleet-safe)."""
    first, second = CountingSSH("web-01"), CountingSSH("web-02")
    assert _run(first, "hostname") == (0, "out-web-01", "")
    assert _run(second, "hostname") == (0, "out-web-02", "")
    assert (first.calls, second.calls) == (1, 1)
    assert _run(first, "hostname") == (0, "out-web-01", "")
    assert first.calls == 1


def test_ttl_zero_disables_hits(cache_env: None) -> None:
    """TTL 0 expires entries immediately (always re-executes)."""
    set_command_cache_ttl(0.0)
    ssh = CountingSSH("web-01")
    _run(ssh, "hostname")
    _run(ssh, "hostname")
    assert ssh.calls == 2


def test_reset_clears_entries(cache_env: None) -> None:
    """reset_command_cache drops stored results."""
    ssh = CountingSSH("web-01")
    _run(ssh, "hostname")
    reset_command_cache()
    _run(ssh, "hostname")
    assert ssh.calls == 2


def test_use_cache_false_bypasses(cache_env: None) -> None:
    """Per-call use_cache=False skips read and write."""
    ssh = CountingSSH("web-01")
    _run(ssh, "hostname", use_cache=False)
    _run(ssh, "hostname", use_cache=False)
    assert ssh.calls == 2
    _run(ssh, "hostname")
    assert ssh.calls == 3  # bypassing writes nothing, so this misses too


def test_enable_disable_getter_roundtrip(cache_env: None) -> None:
    """Enabled flag and TTL accessors round-trip."""
    assert is_command_cache_enabled() is True
    disable_command_cache()
    assert is_command_cache_enabled() is False
    ssh = CountingSSH("web-01")
    _run(ssh, "hostname")
    _run(ssh, "hostname")
    assert ssh.calls == 2
    enable_command_cache()
    assert is_command_cache_enabled() is True
    set_command_cache_ttl(60.0)
    assert get_command_cache_ttl() == 60.0
    assert checks_mod._CACHE_TTL_S == 60.0


def test_no_cache_flag_parser_default() -> None:
    """--no-cache exists and defaults off."""
    from auditless.cli import build_parser

    assert build_parser().parse_args(["h", "u", "p"]).no_cache is False
    assert build_parser().parse_args(["h", "u", "p", "--no-cache"]).no_cache is True


def test_truncate_output_bounds() -> None:
    """Short text passes through; long text caps with a marker."""
    assert truncate_output("abc", 1024) == "abc"
    capped = truncate_output("x" * 200, 100)
    assert len(capped.encode("utf-8")) <= 100 + 64
    assert "truncated" in capped
    assert truncate_output("x" * 200, 0) == "x" * 200
    assert truncate_output("héllo-wörld", 5).startswith("h")


def test_max_output_bytes_accessors() -> None:
    """Cap getter/setter round-trip (restored afterwards)."""
    previous = get_max_output_bytes()
    try:
        set_max_output_bytes(1234)
        assert get_max_output_bytes() == 1234
    finally:
        set_max_output_bytes(previous)


def test_run_caps_huge_output(cache_env: None) -> None:
    """A 2MB command output is stored truncated, never whole."""
    previous = get_max_output_bytes()
    set_max_output_bytes(1024)
    try:
        ssh = CountingSSH("big-host")

        def huge(command: str, timeout: float = 10.0) -> tuple[int, str, str]:
            ssh.calls += 1
            return 0, "y" * (2 * 1024 * 1024), ""

        ssh.run = huge  # type: ignore[method-assign]
        code, out, _ = _run(ssh, "generate-massive-output")
        assert code == 0
        assert len(out.encode("utf-8")) < 2048
        assert "truncated" in out
    finally:
        set_max_output_bytes(previous)


def test_run_uncapped_when_disabled(cache_env: None) -> None:
    """Non-positive caps preserve full output for special callers."""
    previous = get_max_output_bytes()
    set_max_output_bytes(0)
    try:
        ssh = CountingSSH("full-host")

        def huge(command: str, timeout: float = 10.0) -> tuple[int, str, str]:
            ssh.calls += 1
            return 0, "y" * 5000, ""

        ssh.run = huge  # type: ignore[method-assign]
        _, out, _ = _run(ssh, "generate-massive-output")
        assert out == "y" * 5000
    finally:
        set_max_output_bytes(previous)


def test_max_output_bytes_flag() -> None:
    """--max-output-bytes defaults to 1MB and parses explicit values."""
    from auditless.cli import build_parser

    assert build_parser().parse_args(["h", "u", "p"]).max_output_bytes == 1048576
    args = build_parser().parse_args(["h", "u", "p", "--max-output-bytes", "0"])
    assert args.max_output_bytes == 0


# ---------------------------------------------------------------------------
# Edge cases (issue #313): empty keys, whitespace handling, TTL boundaries,
# repeated hits/evictions. These pin down existing behaviour only.
# ---------------------------------------------------------------------------


def test_cache_key_falsy_hostnames_normalize_to_empty() -> None:
    """Missing, None, empty and zero hostnames all yield the "" component."""
    assert checks_mod._cache_key(object(), "cmd") == ("", "cmd")
    assert checks_mod._cache_key(SimpleNamespace(hostname=None), "cmd") == ("", "cmd")
    assert checks_mod._cache_key(SimpleNamespace(hostname=""), "cmd") == ("", "cmd")
    assert checks_mod._cache_key(SimpleNamespace(hostname=0), "cmd") == ("", "cmd")


def test_cache_key_stringifies_non_string_hostname() -> None:
    """Non-string hostnames coerce via str() instead of raising."""
    assert checks_mod._cache_key(SimpleNamespace(hostname=42), "cmd") == ("42", "cmd")


def test_anonymous_sessions_share_empty_hostname_key(cache_env: None) -> None:
    """Sessions without hostnames collide on the "" key (documented edge)."""
    first, second = AnonymousSSH(), AnonymousSSH()
    assert _run(first, "id") == (0, "anon-out", "")
    assert _run(second, "id") == (0, "anon-out", "")  # served from the hit
    assert first.calls == 1  # executed once...
    assert second.calls == 0  # ...never re-executed for the second session


def test_empty_command_is_cached_per_host(cache_env: None) -> None:
    """An empty command string is a normal key, isolated per host."""
    ssh = CountingSSH("web-01")
    _run(ssh, "")
    _run(ssh, "")
    assert ssh.calls == 1  # repeat hits the stored empty-command entry
    other = CountingSSH("web-02")
    _run(other, "")
    assert other.calls == 1  # no cross-host sharing of the empty-command entry


def test_command_whitespace_variants_are_distinct_keys(cache_env: None) -> None:
    """Command strings are not normalized: spacing changes create entries."""
    ssh = CountingSSH("web-01")
    variants = ("uptime", "uptime ", " uptime", "up time")
    for command in variants:
        _run(ssh, command)
    assert ssh.calls == 4  # every variant executed exactly once
    for command in variants:
        _run(ssh, command)
    assert ssh.calls == 4  # and each repeat hits its own entry


def test_all_whitespace_command_cached_like_any_other(cache_env: None) -> None:
    """An all-whitespace command is a regular non-empty cache key."""
    ssh = CountingSSH("web-01")
    _run(ssh, "   ")
    _run(ssh, "   ")
    assert ssh.calls == 1


def test_hostname_whitespace_normalized_before_caching(cache_env: None) -> None:
    """SSHSession strips host whitespace, so padded hosts share entries."""
    tight, padded = CountingSSH("web-01"), CountingSSH("web-01 ")
    assert (tight.hostname, padded.hostname) == ("web-01", "web-01")
    _run(tight, "id")
    _run(padded, "id")  # same normalized key: cache hit
    assert (tight.calls, padded.calls) == (1, 0)


def test_bracketed_ipv6_hostname_shares_bare_key(cache_env: None) -> None:
    """RFC 3986 bracketed IPv6 literals normalize to the bare address."""
    bracketed, bare = CountingSSH("[::1]"), CountingSSH("::1")
    assert (bracketed.hostname, bare.hostname) == ("::1", "::1")
    _run(bracketed, "id")
    _run(bare, "id")  # same normalized key: cache hit
    assert (bracketed.calls, bare.calls) == (1, 0)


def test_ttl_expiry_boundary_is_inclusive(fake_clock: FakeClock) -> None:
    """Entry expires at exactly TTL (>=), fresh just before it."""
    set_command_cache_ttl(1.0)
    ssh = CountingSSH("web-01")
    _run(ssh, "id")  # stored at t=1000.0
    assert ssh.calls == 1
    fake_clock.now = 1000.999999999  # 1ns inside the window
    _run(ssh, "id")
    assert ssh.calls == 1  # still a hit
    fake_clock.now = 1001.0  # exactly at TTL
    _run(ssh, "id")  # >= TTL expires it
    assert ssh.calls == 2
    fake_clock.now = 1001.999999999  # refreshed entry gets a new window
    _run(ssh, "id")
    assert ssh.calls == 2
    fake_clock.now = 1002.0
    _run(ssh, "id")
    assert ssh.calls == 3


def test_expired_entry_is_evicted_on_read(fake_clock: FakeClock) -> None:
    """An expired read drops the key from the cache dict (no leak)."""
    set_command_cache_ttl(1.0)
    ssh = CountingSSH("web-01")
    _run(ssh, "id")
    key = checks_mod._cache_key(ssh, "id")
    assert key in checks_mod._COMMAND_CACHE
    fake_clock.now = 1001.0  # exactly at TTL
    assert checks_mod._cache_get(key) is None
    assert key not in checks_mod._COMMAND_CACHE


def test_ttl_change_reevaluated_on_every_read(fake_clock: FakeClock) -> None:
    """TTL edits apply to existing entries at read time."""
    set_command_cache_ttl(10.0)
    ssh = CountingSSH("web-01")
    _run(ssh, "id")  # stored at t=1000.0
    key = checks_mod._cache_key(ssh, "id")
    fake_clock.now = 1008.0
    assert checks_mod._cache_get(key) is not None  # 8s < 10s TTL: fresh
    set_command_cache_ttl(5.0)
    assert checks_mod._cache_get(key) is None  # 8s >= 5s: expired, evicted
    assert key not in checks_mod._COMMAND_CACHE
    _run(ssh, "id")  # re-executes under the new TTL
    assert ssh.calls == 2
    set_command_cache_ttl(60.0)
    fake_clock.now = 1038.0  # 30s after the refresh
    _run(ssh, "id")  # raised TTL makes it fresh again
    assert ssh.calls == 2


def test_negative_ttl_clamps_to_zero() -> None:
    """Negative TTL setters clamp to 0 (entries never live)."""
    previous = get_command_cache_ttl()
    try:
        set_command_cache_ttl(-5.0)
        assert get_command_cache_ttl() == 0.0
    finally:
        set_command_cache_ttl(previous)


def test_repeated_hits_keep_exactly_one_entry(cache_env: None) -> None:
    """Many hits never re-execute or grow the cache."""
    ssh = CountingSSH("web-01")
    for _ in range(5):
        assert _run(ssh, "id") == (0, "out-web-01", "")
    assert ssh.calls == 1
    assert len(checks_mod._COMMAND_CACHE) == 1


def test_interleaved_commands_cache_independently(cache_env: None) -> None:
    """Alternating commands each hit their own entry (A B A B A -> 2 runs)."""
    ssh = CountingSSH("web-01")
    for command in ("id", "uptime", "id", "uptime", "id"):
        _run(ssh, command)
    assert ssh.calls == 2


def test_repeated_reset_cycles_repopulate_cleanly(cache_env: None) -> None:
    """Reset empties the dict; later hits repopulate after re-executing."""
    ssh = CountingSSH("web-01")
    _run(ssh, "id")
    reset_command_cache()
    assert checks_mod._COMMAND_CACHE == {}
    _run(ssh, "id")
    assert ssh.calls == 2  # reset forced a re-execution
    reset_command_cache()
    assert checks_mod._COMMAND_CACHE == {}
    _run(ssh, "id")
    _run(ssh, "id")
    assert ssh.calls == 3  # cache active again after the second reset

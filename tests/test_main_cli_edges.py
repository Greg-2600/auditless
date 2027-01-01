"""Offline edge-case tests for the ``python -m auditless`` entry point.

``auditless/__main__.py`` is a thin dispatcher: it binds ``cli.main`` and
raises ``SystemExit(main())`` only under the ``__main__`` guard. These
tests execute the module through ``runpy`` exactly like ``python -m
auditless`` with the heavy work mocked or blocked (SSH sessions raise on
any use), so no test opens a network connection or shells out.
"""

import runpy
import sys
from typing import Any

import pytest

from auditless import cli


class _BlockedSSH:
    """SSH stand-in that fails loudly if the entry point tries to connect."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        raise AssertionError("offline entry-point tests must not open SSH")


def _block_ssh(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any SSH session construction or pooling attempt raise."""
    monkeypatch.setattr(cli, "SSHSession", _BlockedSSH)

    def _blocked_pool(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("offline entry-point tests must not pool SSH")

    monkeypatch.setattr(cli, "pooled_session", _blocked_pool)


def _run_entrypoint(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Any:
    """Run ``auditless/__main__.py`` like ``python -m auditless <argv>``.

    Args:
        monkeypatch: fixture used to rewrite ``sys.argv`` for the run.
        argv: arguments passed after the program name.

    Returns:
        The ``SystemExit`` code raised by the entry point, or ``None``
        when the module finished without exiting.
    """
    monkeypatch.setattr(sys, "argv", ["auditless", *argv])
    try:
        runpy.run_module("auditless", run_name="__main__")
    except SystemExit as exc:
        return exc.code
    return None


def test_help_exits_zero_and_prints_usage(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--help`` prints the usage block and exits 0 without any SSH."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["--help"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless" in out
    assert "hostname" in out
    assert "--serve" in out


def test_unknown_flag_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unrecognized option is rejected with argparse's exit status 2."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["--no-such-flag"]) == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments: --no-such-flag" in err


def test_extra_positional_argument_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A fourth positional (no subcommand exists) is an unrecognized arg."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["h", "u", "pw", "extra"]) == 2
    assert "unrecognized arguments: extra" in capsys.readouterr().err


def test_invalid_option_value_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A value outside an option's choices fails with status 2."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["--format", "bogus", "h", "u", "pw"]) == 2
    err = capsys.readouterr().err
    assert "argument --format: invalid choice: 'bogus'" in err


def test_missing_connection_target_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No hostname/username asks for them and exits 2 (no scan starts)."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, []) == 2
    err = capsys.readouterr().err
    assert "hostname and username are required" in err


def test_missing_password_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A target without password or key file fails fast with status 2."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["h", "u"]) == 2
    err = capsys.readouterr().err
    assert "password is required" in err


@pytest.mark.parametrize("status", [0, 1, 2, 130])
def test_cli_main_return_value_becomes_exit_status(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    """``raise SystemExit(main())`` propagates cli.main()'s code verbatim."""
    monkeypatch.setattr(cli, "main", lambda: status)
    assert _run_entrypoint(monkeypatch, []) == status


def test_dispatch_forwards_full_argv_to_cli_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The entry point hands cli.main() the untouched sys.argv[1:]."""
    seen: list[list[str]] = []

    def fake_main(argv: list[str] | None = None, **kwargs: Any) -> int:
        seen.append(list(sys.argv[1:]))
        return 3

    monkeypatch.setattr(cli, "main", fake_main)
    assert _run_entrypoint(monkeypatch, ["checks", "list", "--format", "json"]) == 3
    assert seen == [["checks", "list", "--format", "json"]]


def test_entrypoint_main_is_cli_main() -> None:
    """The module binds the live cli.main (no private duplicate).

    Executed under a non-``__main__`` name so the import stays side-effect
    free (no scan runs, no ``sys.modules`` pollution for later runpy runs).
    """
    namespace = runpy.run_module("auditless", run_name="auditless._idle")
    assert namespace["main"] is cli.main


def test_completions_subcommand_renders_offline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``completions bash`` dispatches to its handler and exits 0."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["completions", "bash"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# bash completion for auditless")


def test_completions_without_shell_prints_usage(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``completions`` alone prints the subcommand usage and exits 0."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["completions"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless completions SHELL" in out


def test_completions_unknown_shell_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unsupported shell name is rejected with status 2."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["completions", "powershell"]) == 2
    err = capsys.readouterr().err
    assert "usage: auditless completions {bash,zsh,fish}" in err


def test_checks_list_subcommand_exits_zero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``checks list`` dispatches to the offline catalog handler."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["checks", "list", "--format", "json"]) == 0
    assert '"test_id"' in capsys.readouterr().out


def test_checks_show_unknown_test_id_exits_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``checks show`` with an unknown ID reports it and exits 2."""
    _block_ssh(monkeypatch)
    assert _run_entrypoint(monkeypatch, ["checks", "show", "NOPE-9999"]) == 2
    err = capsys.readouterr().err
    assert "unknown test id: NOPE-9999" in err


def test_module_body_skips_main_outside_main_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Executing the module under another name never invokes cli.main."""

    def explode() -> int:
        raise AssertionError("cli.main must not run outside __main__")

    monkeypatch.setattr(cli, "main", explode)
    namespace = runpy.run_module("auditless", run_name="auditless._idle")
    assert namespace["main"] is cli.main


def test_cli_main_exceptions_are_not_swallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A raising cli.main() surfaces instead of becoming an exit status."""

    def explode() -> int:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "main", explode)
    with pytest.raises(RuntimeError, match="boom"):
        _run_entrypoint(monkeypatch, [])

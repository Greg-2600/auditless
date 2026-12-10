"""Tests for generated shell completions (offline, no shell required)."""

import argparse

import pytest

from auditless.cli import build_parser, main
from auditless.completions import SHELLS, render_completion
from auditless.completions import test_ids as completion_test_ids
from auditless.test_ids import CHECK_TEST_IDS


def test_test_ids_cover_registry() -> None:
    """Every registered test ID is offered, sorted and de-duplicated."""
    ids = completion_test_ids()
    assert ids == sorted(set(CHECK_TEST_IDS.values()))
    assert "SSH-7408" in ids
    assert "PKGS-7380" in ids


@pytest.mark.parametrize("shell", SHELLS)
def test_completion_contains_flags_and_test_ids(shell: str) -> None:
    """Each shell script includes live parser flags and canonical test IDs."""
    out = render_completion(shell, build_parser())
    flag_prefix = "-l " if shell == "fish" else "--"
    assert f"{flag_prefix}only-tests" in out
    assert f"{flag_prefix}skip-tests" in out
    assert f"{flag_prefix}serve" in out
    assert f"{flag_prefix}no-strict-host-key-checking" in out
    assert "SSH-7408" in out
    assert "PKGS-7380" in out


def test_bash_completion_registers_function() -> None:
    """Bash output wires the completion function to the command."""
    out = render_completion("bash", build_parser())
    assert "complete -F _auditless_completion auditless" in out
    assert "compgen -W" in out
    assert "compgen -f" in out


def test_zsh_completion_header_and_arguments() -> None:
    """Zsh output declares a compdef and completes test IDs via state."""
    out = render_completion("zsh", build_parser())
    assert out.startswith("#compdef auditless")
    assert "_arguments" in out
    assert "_describe" in out


def test_fish_completion_registers_command() -> None:
    """Fish output registers long options and file arguments."""
    out = render_completion("fish", build_parser())
    assert "complete -c auditless" in out
    assert "-l only-tests" in out
    assert "-l profile -r -F" in out


def test_completion_includes_every_parser_option() -> None:
    """New parser flags are exposed automatically by the generator."""
    parser = build_parser()
    out = render_completion("bash", parser)
    for action in parser._actions:
        for option in action.option_strings:
            assert option in out


def test_format_choices_fall_back_when_parser_has_no_format() -> None:
    """Parsers without --format still get the documented default formats."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--hostname")

    out = render_completion("bash", parser)

    assert "--hostname" in out
    assert "'md text json'" in out


def test_completion_options_deduplicate_repeated_option_strings() -> None:
    """An option exposed twice is listed once in the generated script."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--duplicate", "--duplicate")

    out = render_completion("bash", parser)

    assert "local opts='--duplicate'" in out
    assert "--duplicate --duplicate" not in out


def test_cli_prints_completion(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless completions bash` prints a usable script and exits 0."""
    assert main(["completions", "bash"]) == 0
    out = capsys.readouterr().out
    assert "complete -F _auditless_completion auditless" in out


def test_cli_completions_help(capsys: pytest.CaptureFixture[str]) -> None:
    """`auditless completions` documents every supported shell."""
    assert main(["completions"]) == 0
    out = capsys.readouterr().out
    assert "usage: auditless completions SHELL" in out
    for shell in SHELLS:
        assert shell in out


def test_cli_rejects_unknown_shell(capsys: pytest.CaptureFixture[str]) -> None:
    """Unsupported shells fail with usage on stderr and exit 2."""
    assert main(["completions", "tcsh"]) == 2
    err = capsys.readouterr().err
    assert "usage: auditless completions" in err
    assert "bash" in err


def test_unknown_shell_raises_value_error() -> None:
    """The renderer guards unsupported shells as well."""
    with pytest.raises(ValueError, match="unsupported shell"):
        render_completion("tcsh", build_parser())

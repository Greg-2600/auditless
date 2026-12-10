"""Tests for the check-authoring scaffold (ROADMAP item 149)."""

import pathlib

import pytest

from auditless import cli
from auditless.check_authoring import (
    build_scaffold,
    normalize_check_name,
    normalize_test_id,
    render_check_function,
    render_scaffold,
    render_test_stub,
)
from auditless.checks import CheckResult, _fail, _pass, _warn
from auditless.test_ids import CHECK_TEST_IDS

NEW_ID = "ZZ-9001"


def _scaffold():
    return build_scaffold("disk pressure", NEW_ID, title="Disk pressure")


class FakeClient:
    """Minimal SSH client double; no network is ever opened."""

    def __init__(self, result=None, error: BaseException | None = None) -> None:
        self.result = result
        self.error = error

    def run(self, command: str, timeout: int = 60):
        assert command
        assert timeout > 0
        if self.error is not None:
            raise self.error
        return self.result


def test_new_id_is_not_already_registered():
    assert NEW_ID not in CHECK_TEST_IDS.values()


def test_normalize_check_name_accepts_common_spellings():
    assert normalize_check_name("disk usage") == "check_disk_usage"
    assert normalize_check_name("check-disk-usage") == "check_disk_usage"
    assert normalize_check_name("check_disk_usage") == "check_disk_usage"
    assert normalize_check_name("  Foo__Bar  ") == "check_foo_bar"


@pytest.mark.parametrize("bad", ["", "   ", "123abc", "!!!", "--"])
def test_normalize_check_name_rejects_bad_names(bad: str):
    with pytest.raises(ValueError):
        normalize_check_name(bad)


def test_normalize_check_name_rejects_overlong_names():
    with pytest.raises(ValueError, match="longer than"):
        normalize_check_name("a" * 65)


def test_normalize_test_id_upper_cases_and_validates():
    assert normalize_test_id(" auth-9328 ") == "AUTH-9328"
    for bad in ("AUTH", "AUTH-12", "AUTH-123456", "AUTH_9328", "aut h-1234"):
        with pytest.raises(ValueError):
            normalize_test_id(bad)


def test_build_scaffold_derives_title_and_category():
    scaffold = build_scaffold("disk pressure", "ZZ-9002")
    assert scaffold.function_name == "check_disk_pressure"
    assert scaffold.title == "Disk pressure"
    assert scaffold.category == "Custom"


def test_build_scaffold_rejects_duplicate_function_and_id():
    existing_fn = next(iter(CHECK_TEST_IDS))
    with pytest.raises(ValueError, match="already registered"):
        build_scaffold(existing_fn, NEW_ID)
    existing_id = next(iter(CHECK_TEST_IDS.values()))
    with pytest.raises(ValueError, match="already used"):
        build_scaffold("brand new probe", existing_id)


@pytest.mark.parametrize("field", ["line one\nline two", 'bad """ title'])
def test_build_scaffold_rejects_unsafe_titles(field: str):
    with pytest.raises(ValueError):
        build_scaffold("probe", NEW_ID, title=field)


@pytest.mark.parametrize("field", ["title", "category"])
def test_build_scaffold_rejects_blank_metadata(field: str):
    kwargs = {field: "   "}
    with pytest.raises(ValueError, match=f"{field} must not be empty"):
        build_scaffold("probe", NEW_ID, **kwargs)


def test_rendered_function_is_valid_python_and_classifies_results():
    scaffold = _scaffold()
    namespace: dict[str, object] = {
        "CheckResult": CheckResult,
        "_pass": _pass,
        "_warn": _warn,
        "_fail": _fail,
    }
    exec(compile(render_check_function(scaffold), "<scaffold>", "exec"), namespace)
    check = namespace[scaffold.function_name]
    assert callable(check)

    passed = check(FakeClient((0, "secure", "")))  # type: ignore[operator]
    assert passed.status == "pass"
    assert passed.test_id == NEW_ID
    failed = check(FakeClient((0, "<vulnerable indicator>", "")))  # type: ignore[operator]
    assert failed.status == "fail"
    warned = check(FakeClient((1, "", "permission denied")))  # type: ignore[operator]
    assert warned.status == "warn"
    errored = check(FakeClient(error=RuntimeError("boom")))  # type: ignore[operator]
    assert errored.status == "fail"


def test_rendered_test_stub_compiles():
    compile(render_test_stub(_scaffold()), "<tests>", "exec")


def test_render_scaffold_contains_every_wiring_step():
    text = render_scaffold(_scaffold())
    assert "def check_disk_pressure(" in text
    assert '"check_disk_pressure": "ZZ-9001"' in text
    assert '("check_disk_pressure", lambda: check_disk_pressure(ssh))' in text
    assert '"ZZ-9001": [("1.1", "partial")]' in text
    assert "test_check_disk_pressure_passes_when_secure" in text
    assert "auditless/compliance.py" in text


def test_new_check_cli_prints_scaffold(capsys: pytest.CaptureFixture[str]):
    assert cli.main(["new-check", "disk pressure", "--test-id", NEW_ID]) == 0
    out = capsys.readouterr().out
    assert "def check_disk_pressure(" in out
    assert "ZZ-9001" in out


def test_new_check_cli_help_is_offline(capsys: pytest.CaptureFixture[str]):
    assert cli.main(["new-check", "--help"]) == 0
    assert "docs/CHECK_AUTHORING.md" in capsys.readouterr().out


def test_new_check_cli_rejects_invalid_id(capsys: pytest.CaptureFixture[str]):
    assert cli.main(["new-check", "probe", "--test-id", "nope"]) == 2
    assert "test ID must look like" in capsys.readouterr().err


def test_new_check_cli_rejects_duplicate_id(capsys: pytest.CaptureFixture[str]):
    existing = next(iter(CHECK_TEST_IDS.values()))
    assert cli.main(["new-check", "probe", "--test-id", existing]) == 2
    assert "already used" in capsys.readouterr().err


def test_new_check_cli_output_refuses_overwrite_without_force(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
):
    target = tmp_path / "scaffold.txt"
    args = [
        "new-check",
        "disk pressure",
        "--test-id",
        NEW_ID,
        "--output",
        str(target),
    ]
    assert cli.main(args) == 0
    first = target.read_text(encoding="utf-8")
    assert "def check_disk_pressure(" in first
    assert cli.main(args) == 1
    assert "already exists" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == first
    assert cli.main(args + ["--force"]) == 0

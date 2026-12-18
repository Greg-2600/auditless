"""Tests for dual config-path discovery (ROADMAP item 10)."""

import warnings
from pathlib import Path
from typing import Any

import pytest

from auditless.config import (
    DEFAULT_FIM_MAX_AGE_DAYS,
    DEFAULT_TLS_CERT_WARN_DAYS,
    MAX_FIM_MAX_AGE_DAYS,
    MAX_TLS_CERT_WARN_DAYS,
    ScanProfile,
    get_config_dirs,
    get_default_profile_paths,
    load_profile_auto,
    merge_cli_test_filters,
    normalize_fim_max_age_days,
    normalize_tls_cert_warn_days,
    parse_test_id_list,
)


def _write(path: Path, name: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"name: {name}\ndescription: test\n", encoding="utf-8")


def _isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point cwd and home at an empty dir so real user files can't leak in."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    # Windows resolves Path.home() from USERPROFILE, not HOME.
    monkeypatch.setenv("USERPROFILE", str(tmp_path))


def test_default_profile_paths_shape() -> None:
    """Profile search covers cwd spellings, then every config dir."""
    paths = get_default_profile_paths()
    cwd = Path.cwd()
    assert paths[:2] == [cwd / "auditless.yaml", cwd / ".auditless.yaml"]
    assert [p.parent for p in paths if p.name == "profile.yaml"] == get_config_dirs()


def test_cwd_profile_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A profile in the working directory is discovered silently."""
    _isolate(tmp_path, monkeypatch)
    _write(tmp_path / "auditless.yaml", "cwd-profile")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        profile = load_profile_auto()
    assert profile is not None
    assert profile.name == "cwd-profile"


def test_no_profile_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty search locations yield no profile (and no warning)."""
    _isolate(tmp_path, monkeypatch)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert load_profile_auto() is None


def test_get_config_dirs_exact() -> None:
    """Config dirs are the three canonical auditless locations."""
    home = Path.home()
    assert get_config_dirs() == [
        home / ".config" / "auditless",
        home / ".auditless",
        Path("/etc/auditless"),
    ]


def test_default_paths_built_from_config_dirs() -> None:
    """Non-cwd profile paths are exactly config_dirs + profile.yaml."""
    dirs = get_config_dirs()
    tails = [p.parent for p in get_default_profile_paths() if p.name == "profile.yaml"]
    assert tails == dirs


def test_list_profiles_uses_shared_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dashboard discovers profiles in the cwd and user profile dirs."""
    from auditless.dashboard import list_profiles

    _isolate(tmp_path, monkeypatch)
    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles" / "quick.yaml").write_text("name: quick\n", encoding="utf-8")
    user_dir = tmp_path / ".config" / "auditless" / "profiles"
    user_dir.mkdir(parents=True)
    (user_dir / "old.yaml").write_text("name: old\n", encoding="utf-8")
    found = {entry["name"]: entry for entry in list_profiles()}
    assert found["quick"]["source"] == "profiles-dir"
    assert found["old"]["source"] == "profiles-dir"


def test_default_fim_max_age_days() -> None:
    """Profiles keep the historical 90-day FIM threshold by default."""
    assert ScanProfile().fim_max_age_days == DEFAULT_FIM_MAX_AGE_DAYS == 90


def test_load_profile_custom_fim_max_age_days(tmp_path: Path) -> None:
    """A profile can tune the FIM database-age threshold."""
    from auditless.config import load_profile

    profile = tmp_path / "fim.yaml"
    profile.write_text("name: fim\nfim_max_age_days: 30\n", encoding="utf-8")
    assert load_profile(profile).fim_max_age_days == 30


def test_load_profile_bad_fim_max_age_days_falls_back(tmp_path: Path) -> None:
    """Invalid freshness thresholds warn and fall back instead of crashing."""
    from auditless.config import load_profile

    profile = tmp_path / "fim.yaml"
    profile.write_text("name: fim\nfim_max_age_days: soon\n", encoding="utf-8")
    with pytest.warns(UserWarning, match="fim_max_age_days"):
        assert load_profile(profile).fim_max_age_days == 90
    profile.write_text("name: fim\nfim_max_age_days: 0\n", encoding="utf-8")
    with pytest.warns(UserWarning, match="fim_max_age_days must be"):
        assert load_profile(profile).fim_max_age_days == 90


@pytest.mark.parametrize(
    "bad", [0, -1, MAX_FIM_MAX_AGE_DAYS + 1, 30.0, "30", True, None]
)
def test_normalize_fim_max_age_days_rejects_bad_input(bad: object) -> None:
    """Only positive ints within the sane bound are accepted."""
    assert normalize_fim_max_age_days(bad) == 90
    assert normalize_fim_max_age_days(MAX_FIM_MAX_AGE_DAYS) == MAX_FIM_MAX_AGE_DAYS


def test_lint_fim_max_age_days_range() -> None:
    """Profile linting flags out-of-range thresholds, not valid ones."""
    from auditless.config import lint_profile

    assert lint_profile({"fim_max_age_days": 30}) == ([], [])
    for bad in (0, -1, MAX_FIM_MAX_AGE_DAYS + 1, "soon"):
        errors, _ = lint_profile({"fim_max_age_days": bad})
        assert any("fim_max_age_days" in error for error in errors)


def test_default_tls_cert_warn_days() -> None:
    """Profiles keep a 30-day TLS certificate warning window by default."""
    assert ScanProfile().tls_cert_warn_days == DEFAULT_TLS_CERT_WARN_DAYS == 30


def test_load_profile_custom_tls_cert_warn_days(tmp_path: Path) -> None:
    """A profile can tune the TLS certificate expiry warning threshold."""
    from auditless.config import load_profile

    profile = tmp_path / "tls.yaml"
    profile.write_text("name: tls\ntls_cert_warn_days: 45\n", encoding="utf-8")
    assert load_profile(profile).tls_cert_warn_days == 45


def test_load_profile_bad_tls_cert_warn_days_falls_back(tmp_path: Path) -> None:
    """Invalid TLS thresholds warn and fall back instead of crashing."""
    from auditless.config import load_profile

    profile = tmp_path / "tls.yaml"
    profile.write_text("name: tls\ntls_cert_warn_days: soon\n", encoding="utf-8")
    with pytest.warns(UserWarning, match="tls_cert_warn_days"):
        assert load_profile(profile).tls_cert_warn_days == 30


@pytest.mark.parametrize(
    "bad", [0, -1, MAX_TLS_CERT_WARN_DAYS + 1, 30.0, "30", True, None]
)
def test_normalize_tls_cert_warn_days_rejects_bad_input(bad: object) -> None:
    """Only positive ints within the sane bound are accepted."""
    assert normalize_tls_cert_warn_days(bad) == 30
    assert (
        normalize_tls_cert_warn_days(MAX_TLS_CERT_WARN_DAYS) == MAX_TLS_CERT_WARN_DAYS
    )


def test_lint_tls_cert_warn_days_range() -> None:
    """Profile linting flags out-of-range TLS thresholds, not valid ones."""
    from auditless.config import lint_profile

    assert lint_profile({"tls_cert_warn_days": 30}) == ([], [])
    for bad in (0, -1, MAX_TLS_CERT_WARN_DAYS + 1, "soon"):
        errors, _ = lint_profile({"tls_cert_warn_days": bad})
        assert any("tls_cert_warn_days" in error for error in errors)


def test_lint_accepts_tls_cert_expiry_id() -> None:
    """The local service certificate check is usable in profiles."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile(
        {"skip_tests": ["TLS-4500"], "only_tests": ["TLS-4500"]}
    )
    assert not any("TLS-4500" in e and "unknown" in e for e in errors)
    assert any("skip wins" in w for w in warnings)


def test_parse_test_id_list() -> None:
    """Comma-separated IDs parse with whitespace tolerance."""
    assert parse_test_id_list(None) == set()
    assert parse_test_id_list("") == set()
    assert parse_test_id_list("STOR-6310") == {"STOR-6310"}
    assert parse_test_id_list("STOR-6310, AUTH-9328 ,,") == {"STOR-6310", "AUTH-9328"}


def test_merge_no_flags_returns_profile_untouched() -> None:
    """Without CLI flags the YAML profile passes through by identity."""
    profile = ScanProfile(name="prod")
    assert merge_cli_test_filters(profile) is profile
    assert merge_cli_test_filters(None) is None


def test_merge_cli_only_builds_profile() -> None:
    """CLI flags alone produce an effective profile from defaults."""
    merged = merge_cli_test_filters(None, {"A-1"}, {"B-2"})
    assert merged is not None
    assert merged.only_tests == {"A-1"}
    assert merged.skip_tests == {"B-2"}


def test_merge_intersects_only_unions_skip() -> None:
    """only_tests narrows, skip_tests accumulates across YAML + CLI."""
    profile = ScanProfile(name="prod", only_tests={"A-1", "A-2"}, skip_tests={"B-1"})
    merged = merge_cli_test_filters(profile, {"A-2", "A-3"}, {"B-2"})
    assert merged is not None
    assert merged.only_tests == {"A-2"}
    assert merged.skip_tests == {"B-1", "B-2"}
    assert merged.name == "prod"


def test_lint_valid_profile(tmp_path: Path) -> None:
    """A well-formed profile lints clean."""
    from auditless.config import lint_profile_file

    profile = tmp_path / "good.yaml"
    profile.write_text(
        "name: test\nskip_tests: [STOR-6310]\ntimeout: 10\nverbose: false\n",
        encoding="utf-8",
    )
    assert lint_profile_file(profile) == ([], [])


def test_lint_catches_schema_problems() -> None:
    """Unknown keys and wrong types are errors naming the culprit."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile(
        {"name": "t", "skip_test": ["STOR-6310"], "timeout": "soon"}
    )
    assert any("skip_test" in e for e in errors)
    assert any("timeout" in e for e in errors)
    assert warnings == []


def test_lint_unknown_ids_suggest(tmp_path: Path) -> None:
    """Unknown test IDs error, with did-you-mean for close matches."""
    from auditless.config import lint_profile

    errors, _ = lint_profile(
        {
            "skip_tests": ["STOR-6310"],
            "only_tests": ["STOR-6310", "STOR-631", "stor-6310", "NOPE-0"],
        }
    )
    assert not any("STOR-6310'" in e and "unknown" in e for e in errors)
    suggest = next(e for e in errors if "'STOR-631'" in e)
    assert "STOR-6310" in suggest and "did you mean" in suggest
    lowered = next(e for e in errors if "'stor-6310'" in e)
    assert "STOR-6310" in lowered
    assert any("skip wins" in w for w in _warnings_for_overlap())
    assert any("'NOPE-0'" in e and "did you mean" not in e for e in errors)


def test_lint_accepts_time_sync_extended_id() -> None:
    """The extended time sync check is usable in profiles."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile(
        {"skip_tests": ["TIME-3105"], "only_tests": ["TIME-3105"]}
    )
    assert not any("TIME-3105" in e and "unknown" in e for e in errors)
    assert any("skip wins" in w for w in warnings)


def test_lint_accepts_container_runtime_socket_id() -> None:
    """The new runtime socket check is usable in profiles."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile(
        {"skip_tests": ["CONT-8107"], "only_tests": ["CONT-8107"]}
    )
    assert not any("CONT-8107" in e and "unknown" in e for e in errors)
    assert any("skip wins" in w for w in warnings)


def test_lint_accepts_datastore_auth_id() -> None:
    """The datastore bind/auth check is usable in profiles."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile(
        {"skip_tests": ["DBS-1008"], "only_tests": ["DBS-1008"]}
    )
    assert not any("DBS-1008" in e and "unknown" in e for e in errors)
    assert any("skip wins" in w for w in warnings)


def _warnings_for_overlap() -> list:
    """Overlap warning helper sharing the overlap fixture profile."""
    from auditless.config import lint_profile

    _, warnings = lint_profile(
        {"skip_tests": ["STOR-6310"], "only_tests": ["STOR-6310"]}
    )
    return warnings


def test_lint_file_problems(tmp_path: Path) -> None:
    """Missing files and broken YAML are errors, never tracebacks."""
    from auditless.config import lint_profile_file

    errors, _ = lint_profile_file(tmp_path / "missing.yaml")
    assert any("not found" in e for e in errors)
    broken = tmp_path / "broken.yaml"
    broken.write_text("name: [unclosed\n", encoding="utf-8")
    errors, _ = lint_profile_file(broken)
    assert any("invalid YAML" in e for e in errors)


def test_profile_lint_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """auditless profile lint exits 0/1/2 for clean/bad/misuse."""
    from auditless import cli

    good = tmp_path / "good.yaml"
    good.write_text("name: t\nskip_tests: [STOR-6310]\n", encoding="utf-8")
    assert cli.main(["profile", "lint", str(good)]) == 0
    assert "profile OK" in capsys.readouterr().out

    bad = tmp_path / "bad.yaml"
    bad.write_text("name: t\nskip_test: [STOR-6310]\n", encoding="utf-8")
    assert cli.main(["profile", "lint", str(bad)]) == 1
    assert "skip_test" in capsys.readouterr().err

    assert cli.main(["profile", "lint"]) == 2
    assert cli.main(["profile", "--help"]) == 0
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["profile", "bogus"])
    assert exc_info.value.code == 2


def test_load_profile_empty_file_uses_defaults(tmp_path: Path) -> None:
    """An empty YAML document loads as the default profile."""
    from auditless.config import load_profile

    profile = tmp_path / "empty.yaml"
    profile.write_text("", encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert load_profile(profile) == ScanProfile()


@pytest.mark.parametrize(
    "body",
    ["- STOR-6310\n", "just a string\n", "42\n", "true\n", "[]\n"],
)
def test_load_profile_rejects_non_mapping(tmp_path: Path, body: str) -> None:
    """A YAML list or scalar is a ValueError, not an AttributeError."""
    from auditless.config import load_profile

    profile = tmp_path / "bad.yaml"
    profile.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match="mapping of settings"):
        load_profile(profile)


@pytest.mark.parametrize("field", ["skip_tests", "only_tests", "skip_categories"])
def test_load_profile_rejects_string_list_fields(tmp_path: Path, field: str) -> None:
    """A string list field is rejected instead of becoming a character set."""
    from auditless.config import load_profile

    profile = tmp_path / "lists.yaml"
    profile.write_text(f"{field}: STOR-6310\n", encoding="utf-8")
    with pytest.raises(ValueError, match=f"'{field}'"):
        load_profile(profile)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ("timeout: soon\n", "'timeout'"),
        ("timeout: 1.5\n", "'timeout'"),
        ("timeout: true\n", "'timeout'"),
        ("timeout: 0\n", "timeout must be a positive"),
        ("timeout: -3\n", "timeout must be a positive"),
        ("command_timeout: soon\n", "'command_timeout'"),
        ("command_timeout: 2.5\n", "'command_timeout'"),
        ("command_timeout: true\n", "'command_timeout'"),
        ("command_timeout: 0\n", "command_timeout must be a positive"),
        ("command_timeout: -1\n", "command_timeout must be a positive"),
    ],
)
def test_load_profile_rejects_invalid_timeouts(
    tmp_path: Path, body: str, match: str
) -> None:
    """Non-integer and non-positive timeouts are not stored on the profile."""
    from auditless.config import load_profile

    profile = tmp_path / "timeout.yaml"
    profile.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match=match):
        load_profile(profile)


def test_lint_timeout_must_be_positive() -> None:
    """Profile lint rejects zero and negative timeouts, not 1."""
    from auditless.config import lint_profile

    errors, warnings = lint_profile({"timeout": 0, "command_timeout": -1})
    assert "timeout must be a positive number of seconds" in errors
    assert "command_timeout must be a positive number of seconds" in errors
    assert warnings == []
    assert lint_profile({"timeout": 1, "command_timeout": 1}) == ([], [])


def test_load_profile_valid_profile(tmp_path: Path) -> None:
    """A well-typed profile loads its filters and timeouts unchanged."""
    from auditless.config import load_profile

    profile = tmp_path / "good.yaml"
    profile.write_text(
        "name: prod\n"
        "description: production\n"
        "skip_tests: [STOR-6310, MEM-2914]\n"
        "skip_categories: ['Malware Detection']\n"
        "timeout: 15\n"
        "command_timeout: 90\n"
        "verbose: true\n",
        encoding="utf-8",
    )
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        loaded = load_profile(profile)
    assert loaded.name == "prod"
    assert loaded.description == "production"
    assert loaded.skip_tests == {"STOR-6310", "MEM-2914"}
    assert "S" not in loaded.skip_tests
    assert loaded.skip_categories == {"Malware Detection"}
    assert loaded.timeout == 15
    assert loaded.command_timeout == 90
    assert loaded.verbose is True


def test_load_profile_warns_on_overlap_and_unknown_id(tmp_path: Path) -> None:
    """Unknown test IDs and only/skip overlap warn, and the profile loads."""
    from auditless.config import load_profile

    profile = tmp_path / "warn.yaml"
    profile.write_text(
        "skip_tests: [STOR-6310, NOPE-0]\nonly_tests: [STOR-6310]\n",
        encoding="utf-8",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = load_profile(profile)
    messages = [str(item.message) for item in caught]
    assert any("NOPE-0" in message for message in messages)
    assert any("skip wins" in message for message in messages)
    assert loaded.skip_tests == {"STOR-6310", "NOPE-0"}
    assert loaded.only_tests == {"STOR-6310"}


def test_load_profile_rejects_unknown_setting(tmp_path: Path) -> None:
    """A mistyped field name is a readable ValueError."""
    from auditless.config import load_profile

    profile = tmp_path / "typo.yaml"
    profile.write_text("name: t\nskip_test: [STOR-6310]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="skip_test"):
        load_profile(profile)


def test_load_profile_malformed_yaml_raises_yaml_error(tmp_path: Path) -> None:
    """Broken YAML stays a YAMLError so callers can catch it."""
    import yaml

    from auditless.config import load_profile

    profile = tmp_path / "broken.yaml"
    profile.write_text("name: [unclosed\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_profile(profile)


def test_default_profile_template_loads(tmp_path: Path) -> None:
    """The generated template is a valid profile with empty filters."""
    from auditless.config import create_default_profile, load_profile

    profile = tmp_path / "default.yaml"
    create_default_profile(profile)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        loaded = load_profile(profile)
    assert loaded.name == "custom"
    assert loaded.skip_tests == set()
    assert loaded.timeout == 10
    assert loaded.command_timeout == 60


def test_load_profile_auto_skips_invalid_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A broken candidate is skipped so a later valid profile can load."""
    _isolate(tmp_path, monkeypatch)
    (tmp_path / "auditless.yaml").write_text("name: [broken\n", encoding="utf-8")
    _write(tmp_path / ".auditless.yaml", "fallback")
    profile = load_profile_auto()
    assert profile is not None
    assert profile.name == "fallback"


def test_should_skip_test_without_profile() -> None:
    """No profile means nothing is filtered out."""
    from auditless.config import should_skip_test

    assert should_skip_test("AUTH-9328", "Authentication", None) is False


def test_lint_profile_requires_mapping() -> None:
    """Non-mapping YAML documents are rejected with a clear error."""
    from auditless.config import lint_profile

    assert lint_profile(["not", "a", "mapping"]) == (
        ["profile must be a mapping of settings"],
        [],
    )


def test_lint_rejects_non_string_list_entries() -> None:
    """List fields must contain strings, including skip_categories."""
    from auditless.config import lint_profile

    errors, _ = lint_profile(
        {
            "skip_tests": [123],
            "only_tests": [None],
            "skip_categories": [42],
        }
    )
    assert "'skip_tests' entries must be strings" in errors
    assert "'only_tests' entries must be strings" in errors
    assert "'skip_categories' entries must be strings" in errors


def test_lint_profile_file_empty_document(tmp_path: Path) -> None:
    """An empty profile file is valid and produces no findings."""
    from auditless.config import lint_profile_file

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert lint_profile_file(empty) == ([], [])


def test_config_import_without_pyyaml(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed optional import leaves profile support disabled, not broken."""
    import builtins
    import importlib.util
    import sys

    from auditless import config

    real_import = builtins.__import__

    def blocked_import(
        name: str,
        globals: Any = None,
        locals: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name == "yaml":
            raise ImportError("simulated missing PyYAML")
        return real_import(name, globals, locals, fromlist, level)

    probe_name = "auditless._config_without_pyyaml_probe"
    spec = importlib.util.spec_from_file_location(probe_name, Path(config.__file__))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[probe_name] = module
    monkeypatch.setattr(builtins, "__import__", blocked_import)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(probe_name, None)

    assert module.YAML_AVAILABLE is False
    with pytest.raises(ImportError, match="PyYAML is required"):
        module.load_profile("profile.yaml")


def test_pyyaml_missing_behaviour(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without PyYAML, loaders fail clearly and lint reports a requirement."""
    import auditless.config as config

    monkeypatch.setattr(config, "YAML_AVAILABLE", False)
    with pytest.raises(ImportError, match="PyYAML is required"):
        config.load_profile(tmp_path / "profile.yaml")
    with pytest.raises(ImportError, match="PyYAML is required"):
        config.create_default_profile(tmp_path / "profile.yaml")
    assert config.load_profile_auto() is None
    existing = tmp_path / "profile.yaml"
    existing.write_text("name: x\n", encoding="utf-8")
    assert config.lint_profile_file(existing) == (
        ["PyYAML is required for profile support"],
        [],
    )

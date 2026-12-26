"""Artifact filename prefix locks (ROADMAP item 17).

Every generated artifact (report copies, DB backups/snapshots, tempfiles,
downloads) uses the auditless-* prefix. Audit 2026-11-05 found zero
legacy-prefixed builders; these tests keep it that way.

Edge-case coverage (issue #314): hostile hostnames -- special characters,
path-traversal sequences, very long, empty and unicode inputs -- must
flatten into a single safe filename component inside reports/.
"""

import re
from pathlib import Path

import pytest

from auditless.dashboard import _save_report_copy
from auditless.store import Store

# Matches auditless-<host>-<YYYYmmdd-HHMMSS>.json and captures the host part.
_ARTIFACT_NAME_RE = re.compile(r"auditless-(?P<host>.*)-\d{8}-\d{6}\.json")


def _only_report_copy(tmp_path: Path) -> Path:
    """Return the single report copy written under reports/."""
    copies = list((tmp_path / "reports").glob("*.json"))
    assert len(copies) == 1, f"expected exactly one report copy, got {copies}"
    return copies[0]


def _artifact_host(name: str) -> str:
    """Extract the sanitized-host segment of an artifact filename."""
    match = _ARTIFACT_NAME_RE.fullmatch(name)
    assert match is not None, f"unexpected artifact name: {name}"
    return match.group("host")


def test_backup_uses_auditless_prefix(tmp_path: Path) -> None:
    """DB snapshots are auditless-*.db and pruning keeps the newest."""
    store = Store(tmp_path / "data")
    store.upsert_host("web", "10.0.0.1", "admin")
    first = store.backup(keep=2)
    second = store.backup(keep=2)
    assert first.name.startswith("auditless-")
    assert second.name.endswith(".db")
    third = store.backup(keep=2)
    remaining = sorted((tmp_path / "data" / "backups").glob("*.db"))
    assert len(remaining) == 2
    assert third in remaining
    assert all(p.name.startswith("auditless-") for p in remaining)


def test_report_copy_uses_auditless_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Report copies sanitize the hostname under the auditless- prefix."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy("web 01/x", {"summary": {"hardening_index": 50}})
    copies = list((tmp_path / "reports").glob("*.json"))
    assert len(copies) == 1
    assert copies[0].name.startswith("auditless-web_01_x-")


@pytest.mark.parametrize(
    ("hostname", "expected_host"),
    [
        ('a*b?c:d<e>f|g"h', "a_b_c_d_e_f_g_h"),
        (r"web@host:8080/path\to?", "web_host_8080_path_to_"),
        ("fe80::1", "fe80__1"),
        ("a;b&c$d`e", "a_b_c_d_e"),
        ("host[1](x)", "host_1__x_"),
    ],
)
def test_report_copy_flattens_special_characters(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hostname: str, expected_host: str
) -> None:
    """Shell globbing, redirection and Windows-illegal punctuation flatten."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy(hostname, {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert _artifact_host(copy.name) == expected_host


@pytest.mark.parametrize(
    ("hostname", "expected_host"),
    [
        ("../../etc/passwd", ".._.._etc_passwd"),
        (r"..\..\windows\system32", ".._.._windows_system32"),
    ],
)
def test_report_copy_blocks_path_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hostname: str, expected_host: str
) -> None:
    """POSIX and Windows traversal flatten into one component in reports/."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy(hostname, {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert copy.parent == tmp_path / "reports"
    assert _artifact_host(copy.name) == expected_host
    escaped = [p for p in tmp_path.rglob("*.json") if p.parent != tmp_path / "reports"]
    assert escaped == []


@pytest.mark.parametrize("hostname", [".", "..", "...", "...."])
def test_report_copy_dots_only_hostname_stays_in_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hostname: str
) -> None:
    """Dot-only names are legal characters and cannot escape reports/."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy(hostname, {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert copy.parent == tmp_path / "reports"
    assert _artifact_host(copy.name) == hostname


@pytest.mark.parametrize("length", [1, 63, 64, 100])
def test_report_copy_preserves_long_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, length: int
) -> None:
    """Long-but-legal hostnames round-trip inside the 255-byte name cap."""
    monkeypatch.chdir(tmp_path)
    hostname = "h" * length
    _save_report_copy(hostname, {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert _artifact_host(copy.name) == hostname
    assert len(copy.name.encode("utf-8")) <= 255


def test_report_copy_skips_hostname_past_name_max(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name past the 255-byte component cap is dropped, never fatal.

    Every filesystem Auditless targets (ext4, NTFS, APFS) caps component
    names at 255 bytes; the resulting OSError is swallowed so the scan
    continues without a report copy.
    """
    monkeypatch.chdir(tmp_path)
    _save_report_copy("x" * 5000, {"summary": {"hardening_index": 50}})
    assert (tmp_path / "reports").is_dir()  # directory was created
    assert list((tmp_path / "reports").glob("*.json")) == []


def test_report_copy_empty_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty hostname still yields one flat auditless-- artifact."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy("", {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert re.fullmatch(r"auditless--\d{8}-\d{6}\.json", copy.name)


def test_report_copy_whitespace_only_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Whitespace-only input flattens to underscores like any other char."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy("   ", {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert _artifact_host(copy.name) == "___"


@pytest.mark.parametrize(
    ("hostname", "expected_host"),
    [
        ("café-01", "café-01"),  # accented Latin is alnum, kept as-is
        ("srv日本—01", "srv日本_01"),  # CJK kept; em dash flattened
        ("μ-host", "μ-host"),  # Greek letters kept
        ("wéb-日本_01", "wéb-日本_01"),  # mixed scripts kept verbatim
        ("host🔥", "host_"),  # emoji is not alnum, flattened
    ],
)
def test_report_copy_unicode_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hostname: str, expected_host: str
) -> None:
    """Unicode letters survive; unicode punctuation and symbols flatten."""
    monkeypatch.chdir(tmp_path)
    _save_report_copy(hostname, {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert _artifact_host(copy.name) == expected_host


def test_report_copy_replaces_control_and_null_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NUL and ANSI escapes are flattened before they can reach the OS.

    A surviving NUL would raise ValueError on Linux -- not OSError -- so
    it would escape the best-effort guard and fail the whole scan.
    """
    monkeypatch.chdir(tmp_path)
    _save_report_copy("host\x00name\x1b[0m", {"summary": {"hardening_index": 50}})
    copy = _only_report_copy(tmp_path)
    assert _artifact_host(copy.name) == "host_name__0m"


def test_no_legacy_artifact_prefixes_in_source() -> None:
    """Tripwire: pre-4.0 filename builders are gone from code.

    The legacy prefix is assembled from parts so this guard itself never
    contains a live legacy token.
    """
    legacy_underscore = "linux" + "_health-"
    legacy_dash = "linux" + "-health-"
    offenders: list[str] = []
    for root in (Path("auditless"), Path("scripts")):
        for path in sorted(root.glob("*.py")):
            text = path.read_text(encoding="utf-8")
            if legacy_underscore in text or legacy_dash in text:
                offenders.append(str(path))
    assert offenders == []

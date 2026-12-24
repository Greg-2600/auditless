"""Tests for the remediation catalog, propose/approve flow, and apply."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from auditless.client import ApiError
from auditless.remediations import (
    APPROVAL_POLICIES,
    PREFLIGHT_DISK,
    PREFLIGHT_SSHD_SYNTAX,
    REMEDIATIONS,
    RISK_BADGES,
    Remediation,
    dangerous_commands,
    preview_fetch_command,
    preview_remediation,
    propose_for_report,
    remediation_history,
    remediation_metrics,
    rollback_commands,
    rollback_remove_command,
    rollback_restore_command,
)

SENTINEL = "apply-pw-SENTINEL"


def _report(*checks):
    return {
        "summary": {"hardening_index": 60},
        "checks": [
            {
                "test_id": tid,
                "item": item,
                "category": "C",
                "status": status,
                "details": "",
                "recommendation": "",
            }
            for tid, item, status in checks
        ],
    }


def test_catalog_has_five_safe_starting_fixes():
    assert len(REMEDIATIONS) == 5
    assert {r.risk for r in REMEDIATIONS} <= {"safe", "service"}
    assert all(r.script and r.preconditions for r in REMEDIATIONS)
    assert all(r.id and r.title for r in REMEDIATIONS)


def _badge_fix(risk: str, *, risk_badges: list[str] | None = None) -> Remediation:
    return Remediation(
        id="badge-test",
        title="Badge test fix",
        risk=risk,
        risk_badges=list(risk_badges or []),
        description="Exercises the risk-badge approval policy.",
        preconditions="None.",
        test_ids=["USB-1000"],
        match_item="USB storage",
        script=["sudo -S true"],
    )


def test_risk_badge_taxonomy_and_approval_policies():
    """Each badge has a policy; higher-risk badges escalate approvals."""
    assert RISK_BADGES == (
        "safe",
        "service",
        "reboot",
        "data-loss-risk",
        "irreversible",
    )
    assert set(APPROVAL_POLICIES) == set(RISK_BADGES)
    for badge in ("safe", "service"):
        fix = _badge_fix(badge)
        assert fix.badges == [badge]
        assert fix.requires_confirmation is False
        assert fix.approval_policy["approval"] == "operator"
        assert fix.approval_policy["config_export"] is True
    for badge in ("reboot", "data-loss-risk", "irreversible"):
        fix = _badge_fix(badge)
        assert fix.badges == [badge]
        assert fix.requires_confirmation is True
        assert fix.approval_policy["approval"] == "typed-confirmation"
        assert fix.approval_policy["escalations"] == [badge]
        assert fix.approval_policy["config_export"] is False


def test_secondary_risk_badges_escalate_and_deduplicate():
    """A secondary badge is enough to escalate and is reported only once."""
    fix = _badge_fix("service", risk_badges=["reboot", "service"])
    assert fix.badges == ["service", "reboot"]
    assert fix.requires_confirmation is True
    assert fix.approval_policy["escalations"] == ["reboot"]
    assert fix.approval_policy["config_export"] is False


def test_invalid_risk_badges_are_rejected():
    """Typos cannot silently fall back to a weaker approval policy."""
    with pytest.raises(ValueError, match="unknown risk badge"):
        _badge_fix("safe", risk_badges=["reboot-ish"])
    with pytest.raises(ValueError, match="unknown risk badge"):
        _badge_fix("routine")


_IDEMPOTENCE_INITIAL = {
    "/etc/ssh/sshd_config": (
        "#PasswordAuthentication yes\nPermitRootLogin yes\nUsePAM yes\n"
    ),
    "/etc/profile": "export PATH=/usr/bin\n",
    "/etc/sysctl.d/99-auditless.conf": "old=1\n",
}


def _snapshot(root: Path) -> dict[str, bytes]:
    """Map every file below ``root`` to its bytes for change detection."""
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _write_fake_binaries(bindir: Path) -> None:
    """Stub privileged commands so fix scripts run offline as a normal user."""
    scripts = {
        "sudo": '#!/bin/sh\n[ "$1" = "-S" ] && shift\nexec "$@"\n',
        "sshd": "#!/bin/sh\nexit 0\n",
        "systemctl": "#!/bin/sh\nexit 0\n",
        "service": "#!/bin/sh\nexit 0\n",
        "sysctl": "#!/bin/sh\nexit 0\n",
    }
    for name, body in scripts.items():
        exe = bindir / name
        exe.write_text(body, encoding="utf-8")
        exe.chmod(0o755)


def _has_gnu_sed() -> bool:
    """Whether ``sed`` on PATH is GNU sed (what the remediation scripts use)."""
    sed = shutil.which("sed")
    if not sed:
        return False
    try:
        completed = subprocess.run(
            [sed, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0 and "GNU sed" in completed.stdout


@pytest.mark.skipif(
    os.name == "nt" or not hasattr(os, "geteuid") or not _has_gnu_sed(),
    reason="POSIX shell harness with GNU sed",
)
@pytest.mark.parametrize("entry", REMEDIATIONS, ids=lambda entry: entry.id)
def test_every_remediation_script_is_idempotent(entry, tmp_path):
    """Re-applying each shipped fix script is a real no-op in a sandbox.

    Roadmap item 92: execute the catalog's actual shell lines twice against
    files under a temporary root, with root-only commands stubbed in PATH.
    The first pass must change the target files and match the dry-run preview
    transform; the second pass must leave the entire tree byte-identical.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_fake_binaries(bindir)
    for directory in ("etc/ssh", "etc/sysctl.d", "etc/modprobe.d"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    for absolute, content in _IDEMPOTENCE_INITIAL.items():
        target = tmp_path / absolute.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "LC_ALL": "C",
    }
    commands = [line.replace("/etc/", f"{tmp_path}/etc/") for line in entry.script]

    def run_script() -> None:
        for original, command in zip(entry.script, commands):
            completed = subprocess.run(
                ["sh", "-c", command],
                env=env,
                cwd=tmp_path,
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert completed.returncode == 0, (
                entry.id,
                original,
                completed.stdout,
                completed.stderr,
            )

    before = _snapshot(tmp_path)
    run_script()
    after_first = _snapshot(tmp_path)
    assert after_first != before, f"{entry.id} did not change any files"
    for spec in entry.preview:
        target = tmp_path / spec.path.lstrip("/")
        actual = target.read_text(encoding="utf-8")
        expected = spec.transform(_IDEMPOTENCE_INITIAL.get(spec.path, ""))
        assert actual == expected, f"{entry.id} script drifted from preview {spec.path}"

    run_script()
    assert _snapshot(tmp_path) == after_first, f"{entry.id} second apply changed files"


def test_catalog_declares_read_only_preflight_checks():
    """Every fix has a disk go/no-go; service fixes validate sshd first."""
    for entry in REMEDIATIONS:
        assert PREFLIGHT_DISK in entry.preflight, entry.id
        assert not dangerous_commands(entry.preflight), entry.id
    service = [entry for entry in REMEDIATIONS if entry.risk == "service"]
    assert service
    for entry in service:
        assert PREFLIGHT_SSHD_SYNTAX in entry.preflight, entry.id


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell quoting")
def test_disk_preflight_passes_fourth_column_through_nested_shell(tmp_path):
    """The disk probe survives the ``sudo -S sh -c`` layer.

    Regression: the awk program is double-quoted inside the sudo command,
    so an unescaped ``$4`` was expanded by the inner shell to an empty
    positional parameter and busybox awk aborted before checking the disk.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "sudo").write_text(
        '#!/bin/sh\n[ "$1" = "-S" ] && shift\nexec "$@"\n', encoding="utf-8"
    )
    (bindir / "df").write_text(
        "#!/bin/sh\n"
        'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
        'echo "overlay 1000 1 ${FAKE_AVAILABLE_KB} 10% /"\n',
        encoding="utf-8",
    )
    for name in ("sudo", "df"):
        (bindir / name).chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
    }

    env["FAKE_AVAILABLE_KB"] = str(60 * 1024)
    enough = subprocess.run(
        ["sh", "-c", PREFLIGHT_DISK], env=env, capture_output=True, timeout=10
    )
    assert enough.returncode == 0, enough.stderr

    env["FAKE_AVAILABLE_KB"] = "1024"
    too_little = subprocess.run(
        ["sh", "-c", PREFLIGHT_DISK], env=env, capture_output=True, timeout=10
    )
    assert too_little.returncode == 1, too_little.stderr


def test_catalog_conforms_to_authoring_guide():
    """Every fix documents risk, idempotence proof and its verify mapping."""
    from auditless.test_ids import CHECK_TEST_IDS

    known_ids = set(CHECK_TEST_IDS.values())
    catalog_ids = [entry.id for entry in REMEDIATIONS]
    assert len(catalog_ids) == len(set(catalog_ids))
    for entry in REMEDIATIONS:
        assert entry.risk in {"safe", "service"}, entry.id
        assert entry.title.strip(), entry.id
        assert entry.description.strip(), entry.id
        assert entry.preconditions.strip(), entry.id
        assert entry.idempotence.strip(), entry.id
        assert entry.preview, entry.id
        assert entry.test_ids, entry.id
        assert set(entry.test_ids) <= known_ids, entry.id
        assert entry.match_item.strip(), entry.id
        assert entry.script, entry.id


def test_service_fixes_reload_only_declared_services():
    """Service fixes declare every touched service and never restart."""
    import re

    service_fixes = [entry for entry in REMEDIATIONS if entry.risk == "service"]
    assert service_fixes
    for entry in service_fixes:
        assert entry.services, entry.id
        joined = "\n".join(entry.script)
        assert "restart" not in joined.lower(), entry.id
        systemctl = set(re.findall(r"\bsystemctl\s+reload\s+([\w@.-]+)", joined))
        legacy = set(re.findall(r"\bservice\s+([\w@.-]+)\s+reload", joined))
        assert systemctl | legacy, entry.id
        assert systemctl | legacy <= set(entry.services), entry.id
        assert set(entry.services) <= systemctl | legacy, entry.id
        for line in entry.script:
            if "systemctl reload" in line and "service " in line:
                assert line.index("systemctl reload") < line.index("service "), entry.id

    for entry in REMEDIATIONS:
        if entry.risk == "safe":
            assert not entry.services, entry.id


def test_authoring_guide_documents_reload_discipline():
    """The guide tells authors to declare services, reload, and never restart."""
    from pathlib import Path

    guide = (
        Path(__file__).resolve().parent.parent / "docs" / "REMEDIATION_AUTHORING.md"
    ).read_text(encoding="utf-8")
    assert "services" in guide
    assert "systemctl reload" in guide
    assert "never restart" in guide


def test_render_joins_script_lines_for_dry_run():
    entry = Remediation(
        id="x",
        title="t",
        risk="safe",
        description="d",
        preconditions="p",
        script=["sudo -S true", "echo done"],
    )
    assert entry.render() == "sudo -S true\necho done"


def test_render_empty_script_is_empty():
    entry = Remediation(
        id="x",
        title="t",
        risk="safe",
        description="d",
        preconditions="p",
    )
    assert entry.render() == ""


def test_dangerous_commands_finds_recursion_in_separate_short_flags():
    """rm -f -r is still recursive and must require typed confirmation."""
    assert dangerous_commands(["rm -f -r /var/tmp/x"]) == ["recursive delete"]
    assert dangerous_commands(["sudo rm -f -R /var/tmp/x"]) == ["recursive delete"]


def test_dangerous_commands_ignores_non_recursive_long_options():
    """Long options containing an 'r' are not recursive on their own."""
    assert dangerous_commands(["rm --force /var/tmp/x"]) == []
    assert dangerous_commands(["rm --interactive /var/tmp/x"]) == []
    assert dangerous_commands(["rm --force --recursive /var/tmp/x"]) == [
        "recursive delete"
    ]


def test_match_is_case_insensitive():
    entry = Remediation(
        id="x",
        title="t",
        risk="safe",
        description="d",
        preconditions="p",
        test_ids=["SSH-7408"],
        match_item="passwordauthentication",
        script=["true"],
    )
    assert entry.matches("SSH-7408", "PasswordAuthentication") is True
    assert entry.matches("SSH-7408", "PermitRootLogin") is False
    assert entry.matches("OTHER-1", "PasswordAuthentication") is False


def test_propose_flags_dangerous_fix(monkeypatch):
    """Dangerous scripts carry a typed-confirmation requirement."""
    dangerous = Remediation(
        id="danger-wipe",
        title="Dangerous test fix",
        risk="service",
        description="Exercises the guardrail only.",
        preconditions="None.",
        test_ids=["TEST-0001"],
        match_item="Dangerous",
        script=["sudo rm -rf /var/tmp/auditless-test"],
    )
    monkeypatch.setattr("auditless.remediations.REMEDIATIONS", [dangerous])
    proposals = propose_for_report(_report(("TEST-0001", "Dangerous", "fail")))
    assert proposals[0]["requires_confirmation"] is True
    assert proposals[0]["dangerous_patterns"] == ["recursive delete"]


def test_apply_rejects_unconfirmed_dangerous_proposal(client):
    """The API refuses to run a dangerous fix without the exact typed id."""
    from auditless import dashboard as dash

    proposal_id = "danger-proposal-1"
    dash._proposals[proposal_id] = {
        "script": ["true"],
        "remediation_id": "danger-wipe",
        "requires_confirmation": True,
    }
    try:
        with pytest.raises(ApiError) as exc_info:
            client.apply_remediation(proposal_id, "missing")
        assert exc_info.value.status == 400
        assert "requires typed confirmation: danger-wipe" in exc_info.value.body

        with pytest.raises(ApiError) as exc_info:
            client.apply_remediation(proposal_id, "missing", confirmation="wrong")
        assert exc_info.value.status == 400

        # The correct id clears the guard, then the unknown host is reported.
        with pytest.raises(ApiError) as exc_info:
            client.apply_remediation(proposal_id, "missing", confirmation="danger-wipe")
        assert exc_info.value.status == 404
    finally:
        dash._proposals.pop(proposal_id, None)


def test_propose_exposes_badges_and_approval_policy(monkeypatch):
    """Proposals carry the effective badges and approval policy metadata."""
    entry = _badge_fix("reboot", risk_badges=["service"])
    monkeypatch.setattr("auditless.remediations.REMEDIATIONS", [entry])
    proposals = propose_for_report(_report(("USB-1000", "USB storage", "warn")))
    assert len(proposals) == 1
    proposal = proposals[0]
    assert proposal["risk"] == "reboot"
    assert proposal["risk_badges"] == ["reboot", "service"]
    assert proposal["approval_policy"]["approval"] == "typed-confirmation"
    assert proposal["approval_policy"]["config_export"] is False
    assert proposal["requires_confirmation"] is True
    assert proposal["dangerous_patterns"] == []


def test_apply_rejects_unconfirmed_high_risk_badge_proposal(client, monkeypatch):
    """A high-risk badge requires the exact id even without a dangerous line."""
    from auditless import dashboard as dash

    monkeypatch.setattr("auditless.remediations.REMEDIATIONS", [_badge_fix("reboot")])
    report = _report(("USB-1000", "USB storage", "warn"))
    stored_id = "remediation-reboot-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    assert proposal["requires_confirmation"] is True
    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation(proposal["proposal_id"], "missing")
    assert exc_info.value.status == 400
    assert "requires typed confirmation: badge-test" in exc_info.value.body
    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation(
            proposal["proposal_id"], "missing", confirmation="badge-test"
        )
    assert exc_info.value.status == 404


def test_propose_skips_passing_checks():
    proposals = propose_for_report(
        _report(
            ("SSH-7408", "PasswordAuthentication", "warn"),
            ("SSH-7408", "PermitRootLogin", "pass"),
            ("STOR-6310", "Disk", "fail"),
        )
    )
    assert [(p["remediation_id"], p["item"]) for p in proposals] == [
        ("ssh-password-auth", "PasswordAuthentication")
    ]
    assert proposals[0]["script"][0].startswith("sudo -S cp -n")
    assert proposals[0]["risk"] == "service"
    assert proposals[0]["services"] == ["sshd", "ssh"]


def test_propose_unknown_report_states(client):
    from auditless.client import ApiError

    with pytest.raises(ApiError) as exc_info:
        client.propose_remediations("missing")
    assert exc_info.value.status == 404


def test_catalog_endpoint_lists_scripts(client):
    catalog = client.list_remediations()
    assert len(catalog) == 5
    by_id = {c["id"]: c for c in catalog}
    assert "sshd -t" in " ".join(by_id["ssh-password-auth"]["script"])
    assert by_id["ssh-password-auth"]["services"] == ["sshd", "ssh"]
    assert by_id["ssh-password-auth"]["risk_badges"] == ["service"]
    assert by_id["ssh-password-auth"]["approval_policy"]["approval"] == "operator"
    assert PREFLIGHT_SSHD_SYNTAX in by_id["ssh-password-auth"]["preflight"]
    assert PREFLIGHT_DISK in by_id["usb-storage"]["preflight"]


def test_propose_and_apply_flow(client, monkeypatch):
    """End-to-end approve flow with a stubbed SSH session."""
    import auditless.dashboard as dash

    report = _report(
        ("USB-1000", "USB storage", "warn"),
        ("SSH-7408", "PasswordAuthentication", "warn"),
    )
    stored_id = "remediation-flow-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposals = client.propose_remediations(stored_id)
    assert {p["remediation_id"] for p in proposals} == {
        "usb-storage",
        "ssh-password-auth",
    }
    usb = next(p for p in proposals if p["remediation_id"] == "usb-storage")
    assert "sudo -S sh -c" in usb["script"][0]
    assert "install usb-storage /bin/true" in usb["script"][0]

    propose_events = [
        (row["action"], row["target_id"], row["detail"])
        for row in dash.get_store().list_audit(limit=50)
    ]
    for proposal in proposals:
        assert (
            "remediation.propose",
            proposal["proposal_id"],
            proposal["remediation_id"],
        ) in propose_events

    host = client.create_host("apply-target", "10.9.9.9", "root", auth="password")
    commands = []

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_run(ssh, command, password="", **kwargs):
        assert kwargs.get("use_cache") is False  # never poison the cache
        commands.append(command)
        return 0, "ok", ""

    def fake_scan(params):
        params["password"] = None
        return None

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    # api_apply_remediation imports _run lazily from auditless.checks.
    monkeypatch.setattr("auditless.checks._run", fake_run)
    monkeypatch.setattr(dash, "run_scan", fake_scan)
    result = client.apply_remediation(usb["proposal_id"], host["id"], password=SENTINEL)
    snapshot_fetch = preview_fetch_command(usb["preview_files"][0])
    assert commands == usb["preflight"] + [snapshot_fetch] + usb["script"]
    assert [row["command"] for row in result["preflight"]] == usb["preflight"]
    assert result["results"][0]["exit_code"] == 0
    assert result["verification_job_id"]
    assert result["rollback_available"] is True
    assert result["snapshot_files"] == usb["preview_files"]
    client.wait_for(result["verification_job_id"])

    events = [
        (row["action"], row["target_id"], row["detail"])
        for row in dash.get_store().list_audit(limit=50)
    ]
    assert (
        "remediation.approve",
        usb["proposal_id"],
        usb["remediation_id"],
    ) in events
    assert (
        "remediation.apply",
        usb["proposal_id"],
        usb["remediation_id"],
    ) in events
    assert (
        "remediation.verify",
        usb["proposal_id"],
        result["verification_job_id"],
    ) in events
    assert dash.get_store().verify_audit()["ok"] is True

    history = client.host_remediation_history(host["id"])
    usb_history = next(
        row for row in history if row["proposal_id"] == usb["proposal_id"]
    )
    assert usb_history["remediation_id"] == "usb-storage"
    assert usb_history["title"] == "Disable USB storage via modprobe"
    assert usb_history["report_id"] == stored_id
    assert usb_history["status"] == "verified"
    assert usb_history["actor"] == "anonymous"
    assert usb_history["before_index"] == 60
    assert usb_history["after_index"] is None
    assert usb_history["verification_job_id"] == result["verification_job_id"]
    assert client.host_remediation_history(host["id"], limit=1) == history[:1]
    empty_host = client.create_host("no-history", "10.9.9.6", "root", auth="password")
    assert client.host_remediation_history(empty_host["id"]) == []
    with pytest.raises(ApiError) as exc_info:
        client.host_remediation_history("missing")
    assert exc_info.value.status == 404

    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation("missing", host["id"], password="x")
    assert exc_info.value.status == 404


def test_rollback_commands_restore_and_remove_files(tmp_path):
    """Restore writes exact bytes and remove deletes files absent pre-apply."""
    if os.name == "nt" or not shutil.which("sh") or not shutil.which("base64"):
        pytest.skip("POSIX shell and base64 required")
    existing = tmp_path / "config with space.conf"
    existing.write_text("changed by fix\n", encoding="utf-8")
    missing = tmp_path / "created-by-fix.conf"
    missing.write_text("new file\n", encoding="utf-8")
    original = "line 1\nquoted '$HOME' \\ end\n"
    snapshot = {str(existing): original, str(missing): None}
    commands = rollback_commands(snapshot)
    assert commands == [
        rollback_restore_command(str(existing), original),
        rollback_remove_command(str(missing)),
    ]
    for command in commands:
        assert command.startswith("sudo -S ")
        completed = subprocess.run(
            ["sh", "-c", command[len("sudo -S ") :]],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert completed.returncode == 0, completed.stderr
    assert existing.read_text(encoding="utf-8") == original
    assert not missing.exists()


def test_apply_snapshots_files_and_rolls_back_with_verify(client, monkeypatch):
    """Apply captures pre-fix contents; rollback restores them and rescans."""
    import auditless.dashboard as dash

    report = _report(("USB-1000", "USB storage", "warn"))
    stored_id = "remediation-rollback-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    path = proposal["preview_files"][0]
    fetch_cmd = preview_fetch_command(path)
    host = client.create_host("rollback-target", "10.9.9.5", "root", auth="password")
    other = client.create_host("other-target", "10.9.9.4", "root", auth="password")
    commands: list[str] = []

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_run(ssh, command, password="", **kwargs):
        assert kwargs.get("use_cache") is False
        commands.append(command)
        if command == fetch_cmd:
            return 0, "original line\n", ""
        return 0, "ok", ""

    def fake_scan(params):
        params["password"] = None
        return None

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    monkeypatch.setattr("auditless.checks._run", fake_run)
    monkeypatch.setattr(dash, "run_scan", fake_scan)

    fresh = client.propose_remediations(stored_id)[0]
    with pytest.raises(ApiError) as exc_info:
        client.rollback_remediation(fresh["proposal_id"], host["id"])
    assert exc_info.value.status == 409
    with pytest.raises(ApiError) as exc_info:
        client.rollback_remediation("missing", host["id"])
    assert exc_info.value.status == 404

    applied = client.apply_remediation(
        proposal["proposal_id"], host["id"], password=SENTINEL
    )
    assert applied["rollback_available"] is True
    assert commands == proposal["preflight"] + [fetch_cmd] + proposal["script"]
    client.wait_for(applied["verification_job_id"])

    with pytest.raises(ApiError) as exc_info:
        client.rollback_remediation(proposal["proposal_id"], other["id"])
    assert exc_info.value.status == 400

    commands.clear()
    rolled = client.rollback_remediation(
        proposal["proposal_id"], host["id"], password=SENTINEL
    )
    assert rolled["proposal_id"] == proposal["proposal_id"]
    assert rolled["reverted_files"] == [path]
    assert rolled["results"][0]["command"] == rollback_restore_command(
        path, "original line\n"
    )
    assert commands == [rollback_restore_command(path, "original line\n")]
    assert rolled["verification_job_id"]
    client.wait_for(rolled["verification_job_id"])

    events = [
        (row["action"], row["target_id"], row["detail"])
        for row in dash.get_store().list_audit(limit=50)
    ]
    assert (
        "remediation.rollback",
        proposal["proposal_id"],
        proposal["remediation_id"],
    ) in events
    assert (
        "remediation.rollback_verify",
        proposal["proposal_id"],
        rolled["verification_job_id"],
    ) in events
    assert dash.get_store().verify_audit()["ok"] is True


def test_apply_aborts_when_rollback_snapshot_fails(client, monkeypatch):
    """A failed backup blocks the fix before any script line executes."""
    import auditless.dashboard as dash

    report = _report(("USB-1000", "USB storage", "warn"))
    stored_id = "remediation-snapshot-fail-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    fetch_cmd = preview_fetch_command(proposal["preview_files"][0])
    host = client.create_host("snapshot-target", "10.9.9.3", "root", auth="password")
    commands: list[str] = []

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_run(ssh, command, password="", **kwargs):
        assert kwargs.get("use_cache") is False
        commands.append(command)
        if command == fetch_cmd:
            return 1, "", "permission denied"
        return 0, "ok", ""

    def fail_scan(_params):
        raise AssertionError("verification scan must not start")

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    monkeypatch.setattr("auditless.checks._run", fake_run)
    monkeypatch.setattr(dash, "run_scan", fail_scan)
    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation(proposal["proposal_id"], host["id"], password=SENTINEL)
    assert exc_info.value.status == 409
    assert "snapshot failed" in exc_info.value.body
    assert commands == proposal["preflight"] + [fetch_cmd]
    events = [
        (row["action"], row["target_id"])
        for row in dash.get_store().list_audit(limit=50)
    ]
    assert ("remediation.snapshot_failed", proposal["proposal_id"]) in events
    assert ("remediation.apply", proposal["proposal_id"]) not in events


def test_apply_aborts_when_preflight_fails(client, monkeypatch):
    """A failing preflight (for example a full disk) runs no fix commands."""
    import auditless.dashboard as dash

    report = _report(("USB-1000", "USB storage", "warn"))
    stored_id = "remediation-preflight-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    host = client.create_host("preflight-target", "10.9.9.7", "root", auth="password")
    commands = []

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_run(ssh, command, password="", **kwargs):
        assert kwargs.get("use_cache") is False
        commands.append(command)
        if command in proposal["preflight"]:
            return 1, "", "not enough free space"
        return 0, "ok", ""

    def fail_scan(_params):
        raise AssertionError("verification scan must not start")

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    monkeypatch.setattr("auditless.checks._run", fake_run)
    monkeypatch.setattr(dash, "run_scan", fail_scan)
    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation(proposal["proposal_id"], host["id"], password=SENTINEL)
    assert exc_info.value.status == 409
    assert "preflight failed" in exc_info.value.body
    assert commands == [proposal["preflight"][0]]

    events = [
        (row["action"], row["target_id"])
        for row in dash.get_store().list_audit(limit=50)
    ]
    assert ("remediation.preflight_failed", proposal["proposal_id"]) in events
    assert ("remediation.verify", proposal["proposal_id"]) not in events


def test_remediation_metrics_tracks_mttr_and_success_rate(tmp_path, monkeypatch):
    """Audit records aggregate MTTR, success rate, pending and preflight fails."""
    from auditless.store import Store

    store = Store(tmp_path / "data")
    ticks = iter(
        [
            100.0,
            101.0,
            110.0,
            111.0,
            130.0,
            200.0,
            205.0,
            206.0,
            220.0,
            300.0,
            305.0,
            400.0,
            410.0,
            411.0,
        ]
    )
    monkeypatch.setattr("auditless.store.time.time", lambda: next(ticks))
    events = [
        ("remediation.propose", "remediation", "p1", "ssh-password-auth"),
        ("remediation.approve", "remediation", "p1", "ssh-password-auth"),
        ("remediation.apply", "remediation", "p1", "ssh-password-auth"),
        ("remediation.verify", "remediation", "p1", "job1"),
        ("scan.completed", "scan", "job1", "index=90"),
        ("remediation.propose", "remediation", "p2", "ssh-password-auth"),
        ("remediation.apply", "remediation", "p2", "ssh-password-auth"),
        ("remediation.verify", "remediation", "p2", "job2"),
        ("scan.failed", "scan", "job2", "boom"),
        ("remediation.propose", "remediation", "p3", "usb-storage"),
        ("remediation.preflight_failed", "remediation", "p3", "usb-storage"),
        ("remediation.propose", "remediation", "p4", "usb-storage"),
        ("remediation.apply", "remediation", "p4", "usb-storage"),
        ("remediation.verify", "remediation", "p4", "job3"),
    ]
    for action, target_type, target_id, detail in events:
        store.audit("operator", action, target_type, target_id, detail)

    metrics = remediation_metrics(store)
    rows = {row["remediation_id"]: row for row in metrics["by_remediation"]}
    ssh = rows["ssh-password-auth"]
    assert ssh["test_ids"] == ["SSH-7408"]
    assert ssh["proposed"] == 2
    assert ssh["approved"] == 1
    assert ssh["applied"] == 2
    assert ssh["verification_succeeded"] == 1
    assert ssh["verification_failed"] == 1
    assert ssh["verification_pending"] == 0
    assert ssh["success_rate"] == 50.0
    assert ssh["mttr_seconds"] == 20.0  # successful apply 110 -> scan 130

    usb = rows["usb-storage"]
    assert usb["proposed"] == 2
    assert usb["applied"] == 1
    assert usb["preflight_failed"] == 1
    assert usb["verification_pending"] == 1
    assert usb["success_rate"] is None
    assert usb["mttr_seconds"] is None

    assert metrics["audit_records"] == len(events)
    assert metrics["totals"]["proposed"] == 4
    assert metrics["totals"]["applied"] == 3
    assert metrics["totals"]["preflight_failed"] == 1
    assert metrics["totals"]["verification_succeeded"] == 1
    assert metrics["totals"]["verification_failed"] == 1
    assert metrics["totals"]["verification_pending"] == 1
    assert metrics["totals"]["success_rate"] == 50.0
    assert metrics["totals"]["mttr_seconds"] == 20.0
    # Catalog entries with no activity are still listed with zero counts.
    assert rows["kernel-sysctl"]["proposed"] == 0
    assert rows["kernel-sysctl"]["success_rate"] is None


def test_remediation_metrics_handles_orphans_and_blank_details(tmp_path):
    """Orphan verification records map to unknown; blank details are ignored."""
    from auditless.store import Store

    store = Store(tmp_path / "data")
    store.audit("operator", "remediation.propose", "remediation", "p0", "")
    store.audit("operator", "remediation.verify", "remediation", "orphan", "jobx")
    store.audit("scheduler", "scan.completed", "scan", "jobx", "index=10")

    metrics = remediation_metrics(store)
    rows = {row["remediation_id"]: row for row in metrics["by_remediation"]}
    assert metrics["audit_records"] == 3
    assert rows["unknown"]["title"] == "unknown"
    assert rows["unknown"]["test_ids"] == []
    assert rows["unknown"]["verification_succeeded"] == 1
    assert rows["ssh-password-auth"]["proposed"] == 0
    assert metrics["totals"]["proposed"] == 0
    assert metrics["totals"]["success_rate"] == 100.0
    assert metrics["totals"]["mttr_seconds"] is None


def test_remediation_metrics_endpoint_and_ui(client):
    """The metrics endpoint and dashboard card expose remediation outcomes."""
    import urllib.request

    from auditless import dashboard

    store = dashboard.get_store()
    for action, target_type, target_id, detail in (
        ("remediation.propose", "remediation", "p1", "usb-storage"),
        ("remediation.apply", "remediation", "p1", "usb-storage"),
        ("remediation.verify", "remediation", "p1", "job1"),
        ("scan.completed", "scan", "job1", "index=90"),
    ):
        store.audit("operator", action, target_type, target_id, detail)

    metrics = client.remediation_metrics()
    rows = {row["remediation_id"]: row for row in metrics["by_remediation"]}
    assert rows["usb-storage"]["applied"] == 1
    assert rows["usb-storage"]["verification_succeeded"] == 1
    assert rows["usb-storage"]["success_rate"] == 100.0
    assert metrics["totals"]["success_rate"] == 100.0

    with urllib.request.urlopen(client.base_url + "/", timeout=10) as resp:
        html = resp.read().decode()
    assert 'id="remmetrics"' in html
    assert 'api("/api/remediation/metrics")' in html
    assert "loadRemediationMetrics();" in html
    assert "(p.risk_badges||[p.risk])" in html
    assert "Preview diff" in html
    assert "async function previewFix(pid)" in html
    assert "async function rollbackFix(pid)" in html
    assert "/rollback" in html
    assert "Rollback fix" in html
    assert (
        "propose a fix from a saved report to start tracking MTTR and success rate"
        in html
    )


def test_apply_needs_credential_for_password_host(client):
    host = client.create_host("needpw", "10.9.9.8", "u", auth="password")
    report = _report(("USB-1000", "USB storage", "warn"))
    dash_store_id = "remediation-cred-r1"
    from auditless import dashboard as dash

    dash.get_store().save_report(
        dash_store_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(dash_store_id)[0]
    from auditless.client import ApiError

    with pytest.raises(ApiError) as exc_info:
        client.apply_remediation(proposal["proposal_id"], host["id"])
    assert exc_info.value.status == 400


def test_remediation_history_builds_before_after_and_preflight(tmp_path, monkeypatch):
    """History links host, actor, timestamps, index delta and statuses."""
    from auditless.store import Store

    store = Store(tmp_path / "data")
    store.save_report(
        "before-r1",
        "h",
        "u",
        "done",
        {"summary": {"hardening_index": 55}},
        None,
        None,
        1.0,
        2.0,
    )
    store.save_report(
        "verify-job",
        "h",
        "u",
        "done",
        {"summary": {"hardening_index": 90}},
        None,
        "host-1",
        20.0,
        21.0,
    )
    ticks = iter([float(100 + offset) for offset in range(13)])
    monkeypatch.setattr("auditless.store.time.time", lambda: next(ticks))
    events = [
        ("alice", "remediation.propose", "p1", "ssh-password-auth"),
        ("alice", "remediation.context", "p1", "before-r1"),
        ("bob", "remediation.host", "p1", "host-1"),
        ("bob", "remediation.approve", "p1", "ssh-password-auth"),
        ("bob", "remediation.apply", "p1", "ssh-password-auth"),
        ("bob", "remediation.verify", "p1", "verify-job"),
        ("carol", "remediation.propose", "p2", "usb-storage"),
        ("carol", "remediation.context", "p2", "before-r1"),
        ("carol", "remediation.host", "p2", "host-1"),
        ("carol", "remediation.approve", "p2", "usb-storage"),
        ("carol", "remediation.preflight_failed", "p2", "usb-storage"),
        ("dave", "remediation.propose", "p3", "usb-storage"),
        ("dave", "remediation.host", "p3", "other-host"),
    ]
    for actor, action, proposal_id, detail in events:
        store.audit(actor, action, "remediation", proposal_id, detail)

    history = remediation_history(store, "host-1")
    assert [row["proposal_id"] for row in history] == ["p2", "p1"]
    applied = history[1]
    assert applied["status"] == "verified"
    assert applied["actor"] == "bob"
    assert applied["report_id"] == "before-r1"
    assert applied["before_index"] == 55
    assert applied["after_index"] == 90
    assert applied["delta"] == 35
    assert applied["proposed_at"] == 100.0
    assert applied["applied_at"] == 104.0
    assert applied["verification_job_id"] == "verify-job"
    failed = history[0]
    assert failed["status"] == "preflight_failed"
    assert failed["actor"] == "carol"
    assert failed["before_index"] == 55
    assert failed["after_index"] is None
    assert failed["delta"] is None
    assert remediation_history(store, "host-1", limit=1) == history[:1]


def test_remediation_history_marks_pending_and_failed_verification(tmp_path):
    """Missing/failed verification rows become pending/failed states."""
    from auditless.store import Store

    store = Store(tmp_path / "data")
    store.save_report("failed-job", "h", "u", "error", None, "boom", "host-1", 1.0, 2.0)
    for proposal_id, job_id in (("pending", "missing-job"), ("failed", "failed-job")):
        store.audit(
            "a", "remediation.propose", "remediation", proposal_id, "usb-storage"
        )
        store.audit("a", "remediation.host", "remediation", proposal_id, "host-1")
        store.audit("a", "remediation.apply", "remediation", proposal_id, "usb-storage")
        store.audit("a", "remediation.verify", "remediation", proposal_id, job_id)
    history = remediation_history(store, "host-1")
    by_id = {row["proposal_id"]: row for row in history}
    assert by_id["pending"]["status"] == "verification_pending"
    assert by_id["failed"]["status"] == "verification_failed"


def test_catalog_declares_preview_files():
    """Every shipped fix lists the target files its dry-run diff fetches."""
    catalog = {entry.id: entry for entry in REMEDIATIONS}
    assert catalog["ssh-password-auth"].preview_files == ["/etc/ssh/sshd_config"]
    assert catalog["ssh-root-login"].preview_files == ["/etc/ssh/sshd_config"]
    assert catalog["shell-timeout"].preview_files == ["/etc/profile"]
    assert catalog["kernel-sysctl"].preview_files == ["/etc/sysctl.d/99-auditless.conf"]
    assert catalog["usb-storage"].preview_files == [
        "/etc/modprobe.d/disable-usb-storage.conf"
    ]
    assert preview_fetch_command("/etc/ssh/sshd_config").startswith("sudo -S sh -c")


def test_preview_remediation_renders_unified_diff_and_is_idempotent():
    """The SSH preview mirrors sed+append output and a second pass is a no-op."""
    ssh = next(entry for entry in REMEDIATIONS if entry.id == "ssh-password-auth")
    before = "#PasswordAuthentication yes\nUsePAM yes\n"
    result = preview_remediation(ssh, {"/etc/ssh/sshd_config": before})
    assert result["remediation_id"] == "ssh-password-auth"
    assert result["dry_run"] is True
    assert result["changed"] is True
    file_result = result["files"][0]
    assert file_result["path"] == "/etc/ssh/sshd_config"
    assert file_result["exists"] is True
    assert file_result["changed"] is True
    assert "--- a/etc/ssh/sshd_config" in result["diff"]
    assert "+++ b/etc/ssh/sshd_config" in result["diff"]
    assert "-#PasswordAuthentication yes" in result["diff"]
    assert "+PasswordAuthentication no" in result["diff"]
    after = ssh.preview[0].transform(before)
    assert after == "PasswordAuthentication no\nUsePAM yes\n"
    assert ssh.preview[0].transform(after) == after
    unchanged = preview_remediation(ssh, {"/etc/ssh/sshd_config": after})
    assert unchanged["changed"] is False
    assert unchanged["diff"] == ""
    # Missing final newline still appends cleanly when no directive matches.
    appended = ssh.preview[0].transform("UsePAM yes")
    assert appended == "UsePAM yes\nPasswordAuthentication no\n"

    root = next(entry for entry in REMEDIATIONS if entry.id == "ssh-root-login")
    root_result = preview_remediation(root, {"/etc/ssh/sshd_config": "UsePAM yes\n"})
    assert "+PermitRootLogin prohibit-password" in root_result["diff"]


def test_preview_remediation_covers_profile_sysctl_and_new_files():
    """Appends are guarded, overwrites diff old content, and new files show."""
    catalog = {entry.id: entry for entry in REMEDIATIONS}
    profile = catalog["shell-timeout"]
    profile_before = "export PATH=/usr/bin"
    result = preview_remediation(profile, {"/etc/profile": profile_before})
    assert "+TMOUT=900; export TMOUT" in result["diff"]
    assert "+HISTSIZE=5000; HISTFILESIZE=10000; export HISTSIZE HISTFILESIZE" in (
        result["diff"]
    )
    after = profile.preview[0].transform(profile_before)
    assert after.startswith("export PATH=/usr/bin\nTMOUT=900")
    assert profile.preview[0].transform(after) == after
    assert preview_remediation(profile, {"/etc/profile": after})["changed"] is False

    sysctl = catalog["kernel-sysctl"]
    sysctl_result = preview_remediation(
        sysctl, {"/etc/sysctl.d/99-auditless.conf": "old=1\n"}
    )
    assert "-old=1" in sysctl_result["diff"]
    assert "+net.ipv4.conf.all.rp_filter=1" in sysctl_result["diff"]
    after_sysctl = sysctl.preview[0].transform("old=1\n")
    assert sysctl.preview[0].transform(after_sysctl) == after_sysctl

    usb = catalog["usb-storage"]
    missing = preview_remediation(usb, {})
    assert missing["files"][0]["exists"] is False
    assert "--- a/etc/modprobe.d/disable-usb-storage.conf" in missing["diff"]
    assert "+install usb-storage /bin/true" in missing["diff"]

    plain = Remediation(
        id="plain",
        title="Plain",
        risk="safe",
        description="d",
        preconditions="p",
        script=["true"],
    )
    assert preview_remediation(plain, {}) == {
        "remediation_id": "plain",
        "dry_run": True,
        "changed": False,
        "files": [],
        "diff": "",
    }


def test_preview_endpoint_fetches_readonly_and_returns_diff(client, monkeypatch):
    """The preview route fetches files read-only and never runs fix commands."""
    import auditless.dashboard as dash

    report = _report(("SSH-7408", "PasswordAuthentication", "warn"))
    stored_id = "remediation-preview-r1"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    assert proposal["preview_files"] == ["/etc/ssh/sshd_config"]
    host = client.create_host("preview-target", "10.9.9.10", "root", auth="password")
    commands = []
    config = "#PasswordAuthentication yes\nUsePAM yes\n"

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_run(ssh, command, password="", **kwargs):
        assert kwargs.get("use_cache") is False
        assert password == SENTINEL
        commands.append(command)
        return 0, config, ""

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    monkeypatch.setattr("auditless.checks._run", fake_run)
    result = client.preview_remediation(
        proposal["proposal_id"], host["id"], password=SENTINEL
    )
    assert commands == [preview_fetch_command("/etc/ssh/sshd_config")]
    assert result["proposal_id"] == proposal["proposal_id"]
    assert result["host_id"] == host["id"]
    assert result["dry_run"] is True
    assert result["changed"] is True
    assert "-#PasswordAuthentication yes" in result["diff"]
    assert "+PasswordAuthentication no" in result["diff"]
    assert not any(command in proposal["script"] for command in commands)
    events = [row["action"] for row in dash.get_store().list_audit(limit=50)]
    assert "remediation.apply" not in events


def test_preview_endpoint_missing_file_and_error_paths(client, monkeypatch):
    """Absent files preview as new files; fetch/validation failures are clear."""
    from auditless import dashboard as dash
    from auditless.client import ApiError

    report = _report(("USB-1000", "USB storage", "warn"))
    stored_id = "remediation-preview-r2"
    dash.get_store().save_report(
        stored_id, "h", "u", "done", report, None, None, 1.0, 2.0
    )
    proposal = client.propose_remediations(stored_id)[0]
    host = client.create_host("preview-target-2", "10.9.9.11", "root", auth="password")

    class FakeSession:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr("auditless.ssh_client.SSHSession", FakeSession)
    monkeypatch.setattr(
        "auditless.checks._run", lambda *args, **kwargs: (3, "", "missing")
    )
    result = client.preview_remediation(
        proposal["proposal_id"], host["id"], password=SENTINEL
    )
    assert result["files"][0]["exists"] is False
    assert "+install usb-storage /bin/true" in result["diff"]

    with pytest.raises(ApiError) as exc_info:
        client.preview_remediation("missing", host["id"], password=SENTINEL)
    assert exc_info.value.status == 404
    dash._proposals["preview-unknown-entry"] = {"remediation_id": "not-a-fix"}
    try:
        with pytest.raises(ApiError) as exc_info:
            client.preview_remediation("preview-unknown-entry", host["id"])
        assert exc_info.value.status == 404
        assert "unknown remediation" in exc_info.value.body
    finally:
        dash._proposals.pop("preview-unknown-entry", None)
    with pytest.raises(ApiError) as exc_info:
        client.preview_remediation(proposal["proposal_id"], "missing")
    assert exc_info.value.status == 404
    with pytest.raises(ApiError) as exc_info:
        client.preview_remediation(proposal["proposal_id"], host["id"])
    assert exc_info.value.status == 400

    monkeypatch.setattr(
        "auditless.checks._run", lambda *args, **kwargs: (1, "", "permission denied")
    )
    with pytest.raises(ApiError) as exc_info:
        client.preview_remediation(
            proposal["proposal_id"], host["id"], password=SENTINEL
        )
    assert exc_info.value.status == 502
    assert "preview fetch failed" in exc_info.value.body

    class BrokenSession:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            raise RuntimeError("ssh unavailable")

        def __exit__(self, *args):
            return False

    monkeypatch.setattr("auditless.ssh_client.SSHSession", BrokenSession)
    with pytest.raises(ApiError) as exc_info:
        client.preview_remediation(
            proposal["proposal_id"], host["id"], password=SENTINEL
        )
    assert exc_info.value.status == 502
    assert "ssh unavailable" in exc_info.value.body

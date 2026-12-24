"""Remediation catalog: failed checks become reviewable fix scripts.

Each entry maps (test_id, item text) to an idempotent shell script.
Nothing executes on proposal — dry-run rendering only. Execution happens
exclusively through the approve step (API/UI): read-only preflight probes
run first, then the fix line by line over the target SSH session, followed
by an automatic verification rescan.

Risk badges:
    safe             file writes with no service impact (verified by rescan).
    service          touches a running service config (sshd reload).
    reboot           requires (or schedules) a host reboot to take effect.
    data-loss-risk   can destroy or overwrite data if preconditions are wrong.
    irreversible     cannot be undone by re-running or restoring a backup.

An entry has a primary ``risk`` badge and may add secondary ``risk_badges``
(such as a ``service`` fix that also needs a ``reboot``). The per-badge
approval policy in :data:`APPROVAL_POLICIES` decides whether approval needs
typed confirmation and whether config-management exports may carry the fix.
Safe and service fixes use explicit operator approval. The reboot,
data-loss-risk and irreversible badges escalate to typed confirmation and are
refused by non-interactive Ansible/Puppet/Chef exports (the shell export
prompts instead).

Guardrails: scripts are scanned against a blocklist of destructive
operations (recursive deletes, raw device writes, firewall flushes, and
similar). A matching fix stays visible for review, but the API requires
the approver to type its exact id and the shell export prompts for the
same confirmation before running any line.
"""

from __future__ import annotations

import base64
import difflib
import json
import re
import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import yaml  # type: ignore[import-untyped]

# Non-exhaustive blocklist for operations that can destroy data or access.
# A fix that matches any of these is still reviewable but never runs without
# the approver typing its id, both in the API and in the shell export.
DANGEROUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "recursive delete",
        re.compile(r"\brm\b[^;\n|]*?\s(?:-[A-Za-z]*r[A-Za-z]*|--recursive)\b", re.I),
    ),
    ("filesystem format", re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.I)),
    ("raw device write", re.compile(r"\bdd\b[^;\n]*\bof=/dev/", re.I)),
    (
        "raw device redirect",
        re.compile(r">\s*/dev/(?:sd|hd|vd|nvme|xvd)[a-z0-9]*", re.I),
    ),
    ("device wipe", re.compile(r"\b(?:wipefs|shred)\b", re.I)),
    ("world-writable chmod", re.compile(r"\bchmod\s+(?:-[^\s]+\s+)*0?777\b", re.I)),
    (
        "pipe to shell",
        re.compile(r"\b(?:curl|wget)\b[^;\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", re.I),
    ),
    (
        "host power change",
        re.compile(r"\b(?:shutdown|reboot|poweroff|halt|init\s+[06])\b", re.I),
    ),
    ("account deletion", re.compile(r"\b(?:userdel|groupdel)\b", re.I)),
    (
        "firewall flush",
        re.compile(r"\b(?:iptables|ip6tables|nft)\b[^;\n]*\s(?:-F|flush)\b", re.I),
    ),
    ("firewall disable", re.compile(r"\bufw\s+disable\b", re.I)),
    ("fork bomb", re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:", re.I)),
)


#: Risk badges carried by remediation entries (primary ``risk`` plus any
#: secondary ``risk_badges``).
RISK_BADGES: tuple[str, ...] = (
    "safe",
    "service",
    "reboot",
    "data-loss-risk",
    "irreversible",
)

#: Per-badge approval policy. Every fix still needs an explicit operator
#: approval; higher-risk badges escalate to typing the exact remediation id
#: and cannot be exported to non-interactive configuration management.
APPROVAL_POLICIES: dict[str, dict[str, Any]] = {
    "safe": {
        "approval": "operator",
        "requires_confirmation": False,
        "config_export": True,
    },
    "service": {
        "approval": "operator",
        "requires_confirmation": False,
        "config_export": True,
    },
    "reboot": {
        "approval": "typed-confirmation",
        "requires_confirmation": True,
        "config_export": False,
    },
    "data-loss-risk": {
        "approval": "typed-confirmation",
        "requires_confirmation": True,
        "config_export": False,
    },
    "irreversible": {
        "approval": "typed-confirmation",
        "requires_confirmation": True,
        "config_export": False,
    },
}


# Pre-flight probes run before any approved fix. A non-zero exit aborts the
# apply without touching the host, so a full disk or a broken sshd config is
# reported instead of making the target worse. Keep these read-only.
DISK_SPACE_MIN_KB = 50 * 1024
# The awk program sits in double quotes inside the nested ``sh -c``, so the
# backslash before ``$4`` is required: without it the inner shell expands the
# field reference to an empty positional parameter and awk aborts instead of
# checking the disk.
PREFLIGHT_DISK = (
    f"sudo -S sh -c 'df -Pk / | awk \"NR==2 {{exit (\\$4 < {DISK_SPACE_MIN_KB})}}\"'"
)
PREFLIGHT_SSHD_BINARY = "sudo -S sh -c 'command -v sshd >/dev/null'"
PREFLIGHT_SSHD_SYNTAX = "sudo -S sshd -t"


def dangerous_commands(script: Iterable[str]) -> list[str]:
    """Return the blocklist labels matched by a remediation script."""
    found: set[str] = set()
    for line in script:
        for label, pattern in DANGEROUS_PATTERNS:
            if pattern.search(line):
                found.add(label)
    return sorted(found)


@dataclass(frozen=True)
class PreviewSpec:
    """One file a fix would change, with a pure before/after transform."""

    path: str
    transform: Callable[[str], str]


@dataclass(frozen=True)
class Remediation:
    """One reviewable fix for a class of failed findings."""

    id: str
    title: str
    risk: str  # one of RISK_BADGES
    description: str
    preconditions: str
    idempotence: str = ""  # how a re-apply stays a no-op
    services: list[str] = field(default_factory=list)  # services the fix reloads
    test_ids: list[str] = field(default_factory=list)
    match_item: str = ""  # case-insensitive substring of the check item
    script: list[str] = field(default_factory=list)
    preflight: list[str] = field(default_factory=list)  # read-only go/no-go probes
    risk_badges: list[str] = field(default_factory=list)  # extra badges
    preview: list[PreviewSpec] = field(default_factory=list)  # dry-run file diffs

    def __post_init__(self) -> None:
        unknown = [badge for badge in self.badges if badge not in RISK_BADGES]
        if unknown:
            raise ValueError(
                f"unknown risk badge(s): {', '.join(unknown)}; "
                f"expected one of {', '.join(RISK_BADGES)}"
            )

    @property
    def badges(self) -> list[str]:
        """Primary risk plus any secondary badges, deduplicated and ordered."""
        ordered = [self.risk, *self.risk_badges]
        return [badge for badge in dict.fromkeys(ordered) if badge]

    def matches(self, test_id: str, item: str) -> bool:
        """Whether this remediation addresses the given finding."""
        return test_id in self.test_ids and self.match_item.lower() in item.lower()

    def render(self) -> str:
        """Dry-run text: the exact commands approval would execute."""
        return "\n".join(self.script)

    @property
    def dangerous_patterns(self) -> list[str]:
        """Blocklist labels matched by this fix's script."""
        return dangerous_commands(self.script)

    @property
    def approval_policy(self) -> dict[str, Any]:
        """Effective per-badge approval policy for this fix.

        The most restrictive badge wins: any badge that requires typed
        confirmation, or any dangerous script pattern, escalates the fix.
        Config-management export is allowed only when every badge permits it
        and the script matches no dangerous pattern.
        """
        policies = [APPROVAL_POLICIES[badge] for badge in self.badges]
        escalations = [
            badge
            for badge in self.badges
            if APPROVAL_POLICIES[badge]["requires_confirmation"]
        ]
        hazards = self.dangerous_patterns
        requires_confirmation = bool(escalations or hazards)
        return {
            "approval": ("typed-confirmation" if requires_confirmation else "operator"),
            "badges": self.badges,
            "escalations": escalations,
            "dangerous_patterns": hazards,
            "requires_confirmation": requires_confirmation,
            "config_export": (
                all(policy["config_export"] for policy in policies) and not hazards
            ),
        }

    @property
    def requires_confirmation(self) -> bool:
        """Dangerous or high-risk fixes require typing the exact id."""
        return bool(self.approval_policy["requires_confirmation"])

    @property
    def preview_files(self) -> list[str]:
        """Target files whose current contents drive the dry-run diff."""
        return [spec.path for spec in self.preview]


def _set_sshd_directive(directive: str, value: str) -> Callable[[str], str]:
    """Mirror the fix's sed replacement plus grep-guarded append."""
    pattern = re.compile(rf"^#?\s*{re.escape(directive)}\s+.*")
    replacement = f"{directive} {value}"

    def transform(content: str) -> str:
        lines = content.splitlines()
        if any(pattern.search(line) for line in lines):
            updated = [replacement if pattern.search(line) else line for line in lines]
            result = "\n".join(updated)
            return result + "\n" if content.endswith("\n") else result
        if content and not content.endswith("\n"):
            content += "\n"
        return content + replacement + "\n"

    return transform


def _append_if_missing(content: str, guard: str, line: str) -> str:
    """Mirror a grep -q guard followed by an echo append."""
    if re.search(guard, content, re.MULTILINE):
        return content
    if content and not content.endswith("\n"):
        content += "\n"
    return content + line + "\n"


def _preview_profile(content: str) -> str:
    """Preview both guarded appends to /etc/profile."""
    content = _append_if_missing(content, r"^TMOUT=900\b", "TMOUT=900; export TMOUT")
    return _append_if_missing(
        content,
        r"^HISTSIZE=",
        "HISTSIZE=5000; HISTFILESIZE=10000; export HISTSIZE HISTFILESIZE",
    )


KERNEL_SYSCTL_VALUES: tuple[str, ...] = (
    "net.ipv4.conf.all.rp_filter=1",
    "net.ipv4.conf.default.rp_filter=1",
    "net.ipv4.conf.all.accept_source_route=0",
    "net.ipv4.conf.default.accept_source_route=0",
    "net.ipv4.conf.all.send_redirects=0",
    "net.ipv4.conf.default.send_redirects=0",
    "net.ipv4.icmp_echo_ignore_broadcasts=1",
    "net.ipv4.icmp_ignore_bogus_error_responses=1",
    "fs.suid_dumpable=0",
    "kernel.dmesg_restrict=1",
    "kernel.kptr_restrict=2",
    "kernel.yama.ptrace_scope=1",
)


def _preview_kernel_sysctl(_content: str) -> str:
    """Persistent sysctl file is overwritten with the fixed value list."""
    return "\n".join(KERNEL_SYSCTL_VALUES) + "\n"


def _preview_usb_storage(_content: str) -> str:
    """modprobe rule is overwritten with the same single line."""
    return "install usb-storage /bin/true\n"


def unified_diff(path: str, before: str, after: str) -> str:
    """Return a deterministic unified diff (empty string when unchanged)."""
    if before == after:
        return ""
    label = path.lstrip("/")
    lines = difflib.unified_diff(
        before.splitlines(),
        after.splitlines(),
        fromfile=f"a/{label}",
        tofile=f"b/{label}",
        lineterm="",
    )
    return "\n".join(lines)


def preview_fetch_command(path: str) -> str:
    """Read-only command printing a file, exiting 3 when it is absent."""
    return (
        'sudo -S sh -c \'if [ -e "$1" ]; then cat -- "$1"; else exit 3; fi\' _ '
        + shlex.quote(path)
    )


def rollback_restore_command(path: str, content: str) -> str:
    """Write snapshot content back to ``path`` as root.

    The payload is base64-encoded and passed as an argument rather than on
    stdin so the sudo password read by ``sudo -S`` never competes with the
    file data. ``path`` stays a positional argument to avoid shell quoting.
    """
    payload = base64.b64encode(content.encode("utf-8")).decode("ascii")
    return (
        'sudo -S sh -c \'printf %s "$1" | base64 -d > "$2"\' _ '
        + shlex.quote(payload)
        + " "
        + shlex.quote(path)
    )


def rollback_remove_command(path: str) -> str:
    """Remove a file that did not exist before the fix was applied."""
    return 'sudo -S sh -c \'if [ -e "$1" ]; then rm -f -- "$1"; fi\' _ ' + shlex.quote(
        path
    )


def rollback_commands(snapshot: dict[str, str | None]) -> list[str]:
    """Commands restoring a pre-apply snapshot (``None`` means absent).

    Paths are ordered deterministically so rollback diffs and tests never
    depend on dict insertion order.
    """
    commands: list[str] = []
    for path in sorted(snapshot):
        content = snapshot[path]
        if content is None:
            commands.append(rollback_remove_command(path))
        else:
            commands.append(rollback_restore_command(path, content))
    return commands


def preview_remediation(entry: Remediation, files: dict[str, str]) -> dict[str, Any]:
    """Compute the unified diff ``entry`` would produce from fetched files.

    ``files`` maps target paths to their current contents. A path missing
    from the mapping is treated as a new file (empty current content).
    Nothing is executed or written.
    """
    rendered: list[dict[str, Any]] = []
    for spec in entry.preview:
        before = files.get(spec.path, "")
        after = spec.transform(before)
        rendered.append(
            {
                "path": spec.path,
                "exists": spec.path in files,
                "changed": before != after,
                "diff": unified_diff(spec.path, before, after),
            }
        )
    combined = "\n".join(item["diff"] for item in rendered if item["diff"])
    return {
        "remediation_id": entry.id,
        "dry_run": True,
        "changed": any(item["changed"] for item in rendered),
        "files": rendered,
        "diff": combined,
    }


REMEDIATIONS: list[Remediation] = [
    Remediation(
        id="ssh-password-auth",
        title="Disable SSH password authentication",
        risk="service",
        description=(
            "Sets PasswordAuthentication no in sshd_config, validates with "
            "sshd -t, and reloads sshd. Findings flip on the next scan."
        ),
        preconditions="Key-based auth already works for at least one account.",
        idempotence=(
            "cp -n keeps the first backup, sed replaces any existing directive, "
            "and grep -q prevents a duplicate append."
        ),
        services=["sshd", "ssh"],
        test_ids=["SSH-7408"],
        match_item="PasswordAuthentication",
        script=[
            "sudo -S cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.auditless.bak",
            "sudo -S sed -i -E 's/^#?\\s*PasswordAuthentication\\s+.*/PasswordAuthentication no/' /etc/ssh/sshd_config",
            "sudo -S sh -c \"grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config || echo 'PasswordAuthentication no' >> /etc/ssh/sshd_config\"",
            "sudo -S sh -c 'command -v sshd >/dev/null && sshd -t && echo VALIDATED || echo VALIDATION-SKIPPED'",
            "sudo -S sh -c 'systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || kill -HUP $(cat /run/sshd.pid 2>/dev/null) 2>/dev/null || true'",
        ],
        preflight=[
            PREFLIGHT_DISK,
            PREFLIGHT_SSHD_BINARY,
            PREFLIGHT_SSHD_SYNTAX,
        ],
        preview=[
            PreviewSpec(
                "/etc/ssh/sshd_config",
                _set_sshd_directive("PasswordAuthentication", "no"),
            )
        ],
    ),
    Remediation(
        id="ssh-root-login",
        title="Disable SSH root login",
        risk="service",
        description=(
            "Sets PermitRootLogin prohibit-password, validates, reloads sshd. "
            "Root keeps key-only access; use sudo from user accounts."
        ),
        preconditions="A non-root sudo-capable account exists.",
        idempotence=(
            "cp -n keeps the first backup, sed replaces any existing directive, "
            "and grep -q prevents a duplicate append."
        ),
        services=["sshd", "ssh"],
        test_ids=["SSH-7408"],
        match_item="PermitRootLogin",
        script=[
            "sudo -S cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.auditless.bak",
            "sudo -S sed -i -E 's/^#?\\s*PermitRootLogin\\s+.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config",
            "sudo -S sh -c \"grep -q '^PermitRootLogin prohibit-password' /etc/ssh/sshd_config || echo 'PermitRootLogin prohibit-password' >> /etc/ssh/sshd_config\"",
            "sudo -S sh -c 'command -v sshd >/dev/null && sshd -t && echo VALIDATED || echo VALIDATION-SKIPPED'",
            "sudo -S sh -c 'systemctl reload sshd 2>/dev/null || service ssh reload 2>/dev/null || kill -HUP $(cat /run/sshd.pid 2>/dev/null) || true'",
        ],
        preflight=[
            PREFLIGHT_DISK,
            PREFLIGHT_SSHD_BINARY,
            PREFLIGHT_SSHD_SYNTAX,
        ],
        preview=[
            PreviewSpec(
                "/etc/ssh/sshd_config",
                _set_sshd_directive("PermitRootLogin", "prohibit-password"),
            )
        ],
    ),
    Remediation(
        id="shell-timeout",
        title="Set shell timeout and history controls",
        risk="safe",
        description=(
            "Appends TMOUT=900 plus history controls to /etc/profile "
            "(idempotent: skipped when already present)."
        ),
        preconditions="None.",
        idempotence="grep -q guards both appends, so each setting is written once.",
        test_ids=["SHLL-6202"],
        match_item="Shell security",
        script=[
            "sudo -S sh -c \"grep -q '^TMOUT=900' /etc/profile || echo 'TMOUT=900; export TMOUT' >> /etc/profile\"",
            "sudo -S sh -c \"grep -q '^HISTSIZE=' /etc/profile || echo 'HISTSIZE=5000; HISTFILESIZE=10000; export HISTSIZE HISTFILESIZE' >> /etc/profile\"",
        ],
        preflight=[PREFLIGHT_DISK],
        preview=[PreviewSpec("/etc/profile", _preview_profile)],
    ),
    Remediation(
        id="kernel-sysctl",
        title="Apply secure kernel networking parameters",
        risk="safe",
        description=(
            "Writes expected values with sysctl -w and persists them to "
            "/etc/sysctl.d/99-auditless.conf. Per-parameter results are "
            "reported; read-only keys (common in containers) are reported, "
            "not fatal."
        ),
        preconditions="None. Some keys are read-only under container runtimes.",
        idempotence=(
            "sysctl -w reapplies the same values and the persistent file is "
            "overwritten, not appended."
        ),
        test_ids=["KERN-5820"],
        match_item="Kernel hardening",
        script=[
            "sudo -S sh -c 'for kv in "
            + " ".join(KERNEL_SYSCTL_VALUES)
            + '; do if sysctl -w "$kv" >/dev/null 2>&1; then echo "OK $kv"; else echo "SKIP $kv (read-only?)"; fi; done\'',
            "sudo -S sh -c \"printf '%s\\n' "
            + " ".join(f"'{value}'" for value in KERNEL_SYSCTL_VALUES)
            + ' > /etc/sysctl.d/99-auditless.conf"',
        ],
        preflight=[PREFLIGHT_DISK],
        preview=[
            PreviewSpec("/etc/sysctl.d/99-auditless.conf", _preview_kernel_sysctl)
        ],
    ),
    Remediation(
        id="usb-storage",
        title="Disable USB storage via modprobe",
        risk="safe",
        description=(
            "Installs a modprobe rule so usb-storage can never load. "
            "Takes effect for future module loads; no reboot, no services."
        ),
        preconditions="None.",
        idempotence="the modprobe file is overwritten with the same line each run.",
        test_ids=["USB-1000"],
        match_item="USB storage",
        script=[
            "sudo -S sh -c \"echo 'install usb-storage /bin/true' > /etc/modprobe.d/disable-usb-storage.conf\"",
        ],
        preflight=[PREFLIGHT_DISK],
        preview=[
            PreviewSpec(
                "/etc/modprobe.d/disable-usb-storage.conf",
                _preview_usb_storage,
            )
        ],
    ),
]


def _comment(text: str) -> str:
    """Collapse newlines so catalog text cannot break the exported script."""
    return " ".join(text.split())


def fix_catalog(
    entries: Iterable[Remediation] | None = None,
) -> list[Remediation]:
    """Return remediation catalog entries sorted by id."""
    selected = list(REMEDIATIONS if entries is None else entries)
    return sorted(selected, key=lambda entry: entry.id)


def fix_catalog_as_dicts(
    entries: Iterable[Remediation] | None = None,
) -> list[dict[str, Any]]:
    """JSON-ready view of the catalog (metadata only, never scripts)."""
    return [
        {
            "id": entry.id,
            "title": entry.title,
            "risk": entry.risk,
            "risk_badges": entry.badges,
            "approval_policy": entry.approval_policy,
            "description": entry.description,
            "preconditions": entry.preconditions,
            "idempotence": entry.idempotence,
            "services": list(entry.services),
            "test_ids": list(entry.test_ids),
            "preview_files": entry.preview_files,
            "requires_confirmation": entry.requires_confirmation,
        }
        for entry in fix_catalog(entries)
    ]


def remediation_metrics(store: Any) -> dict[str, Any]:
    """Aggregate remediation outcomes from the audit trail.

    MTTR is the elapsed time from ``remediation.apply`` to the terminal
    verification audit record for successful fixes. Fix success rate is
    successful verification scans divided by terminal verification scans;
    pending verifications are tracked separately. Counts cover the latest
    1000 audit records (matching ``Store.list_audit``'s cap).
    """
    records = sorted(
        store.list_audit(limit=1000), key=lambda row: int(row.get("id", 0))
    )
    counts: dict[str, dict[str, int]] = {}

    def bucket(remediation_id: str) -> dict[str, int]:
        if remediation_id not in counts:
            counts[remediation_id] = {
                "proposed": 0,
                "approved": 0,
                "applied": 0,
                "preflight_failed": 0,
                "verification_succeeded": 0,
                "verification_failed": 0,
                "verification_pending": 0,
            }
        return counts[remediation_id]

    for catalog_entry in REMEDIATIONS:
        bucket(catalog_entry.id)

    proposal_remediation: dict[str, str] = {}
    apply_ts: dict[str, float] = {}
    verify_jobs: dict[str, str] = {}
    scan_terminal: dict[str, tuple[str, float]] = {}
    action_counts = {
        "remediation.propose": "proposed",
        "remediation.approve": "approved",
        "remediation.apply": "applied",
        "remediation.preflight_failed": "preflight_failed",
    }

    for row in records:
        action = str(row.get("action", ""))
        target_id = str(row.get("target_id", ""))
        detail = str(row.get("detail", ""))
        timestamp = float(row.get("ts", 0.0))
        if action in ("scan.completed", "scan.failed"):
            scan_terminal[target_id] = (
                "succeeded" if action == "scan.completed" else "failed",
                timestamp,
            )
            continue
        if action == "remediation.verify":
            if target_id:
                verify_jobs[target_id] = detail
            continue
        if action not in action_counts:
            continue
        if not detail:
            continue
        proposal_remediation[target_id] = detail
        bucket(detail)[action_counts[action]] += 1
        if action == "remediation.apply":
            apply_ts[target_id] = timestamp

    mttr_samples: dict[str, list[float]] = {}
    for proposal_id, job_id in verify_jobs.items():
        remediation_id = proposal_remediation.get(proposal_id, "unknown")
        bucket(remediation_id)
        outcome = scan_terminal.get(job_id)
        if outcome is None:
            bucket(remediation_id)["verification_pending"] += 1
        elif outcome[0] == "succeeded":
            bucket(remediation_id)["verification_succeeded"] += 1
            if proposal_id in apply_ts:
                elapsed = max(0.0, outcome[1] - apply_ts[proposal_id])
                mttr_samples.setdefault(remediation_id, []).append(elapsed)
        else:
            bucket(remediation_id)["verification_failed"] += 1

    catalog = {entry.id: entry for entry in fix_catalog()}
    rows: list[dict[str, Any]] = []
    for remediation_id in sorted(counts):
        values = counts[remediation_id]
        entry = catalog.get(remediation_id)
        completed = values["verification_succeeded"] + values["verification_failed"]
        samples = mttr_samples.get(remediation_id, [])
        rows.append(
            {
                "remediation_id": remediation_id,
                "title": entry.title if entry is not None else remediation_id,
                "test_ids": list(entry.test_ids) if entry is not None else [],
                **values,
                "success_rate": (
                    round(values["verification_succeeded"] / completed * 100, 1)
                    if completed
                    else None
                ),
                "mttr_seconds": (
                    round(sum(samples) / len(samples), 1) if samples else None
                ),
            }
        )

    totals = {
        key: sum(row[key] for row in rows)
        for key in (
            "proposed",
            "approved",
            "applied",
            "preflight_failed",
            "verification_succeeded",
            "verification_failed",
            "verification_pending",
        )
    }
    terminal = totals["verification_succeeded"] + totals["verification_failed"]
    all_samples = [sample for samples in mttr_samples.values() for sample in samples]
    totals["success_rate"] = (
        round(totals["verification_succeeded"] / terminal * 100, 1)
        if terminal
        else None
    )
    totals["mttr_seconds"] = (
        round(sum(all_samples) / len(all_samples), 1) if all_samples else None
    )
    return {
        "audit_records": len(records),
        "totals": totals,
        "by_remediation": rows,
    }


def remediation_history(
    store: Any, host_id: str, limit: int = 50
) -> list[dict[str, Any]]:
    """Per-host remediation outcomes reconstructed from the audit trail.

    The API writes ``remediation.context`` (source report id) and
    ``remediation.host`` (target host id) next to the existing propose,
    approve, apply and verify records, so metrics stay unchanged while the
    history can still link a proposal to its host. Verification job ids are
    stored report ids, which supply the before/after hardening index.
    Newest activity is returned first.
    """
    records = sorted(
        store.list_audit(limit=1000), key=lambda row: int(row.get("id", 0))
    )
    entries: dict[str, dict[str, Any]] = {}

    def entry_for(proposal_id: str) -> dict[str, Any]:
        if proposal_id not in entries:
            entries[proposal_id] = {
                "proposal_id": proposal_id,
                "host_id": "",
                "remediation_id": "",
                "report_id": "",
                "proposed_at": None,
                "proposed_by": "",
                "approved_at": None,
                "approved_by": "",
                "applied_at": None,
                "applied_by": "",
                "preflight_failed_at": None,
                "preflight_failed_by": "",
                "verify_started_at": None,
                "verify_started_by": "",
                "verification_job_id": "",
                "_last_ts": 0.0,
            }
        return entries[proposal_id]

    for row in records:
        action = str(row.get("action", ""))
        proposal_id = str(row.get("target_id", ""))
        detail = str(row.get("detail", ""))
        actor = str(row.get("actor", ""))
        timestamp = float(row.get("ts", 0.0))
        if action == "remediation.propose" and proposal_id:
            entry = entry_for(proposal_id)
            entry["remediation_id"] = detail or entry["remediation_id"]
            entry["proposed_at"] = timestamp
            entry["proposed_by"] = actor
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.context" and proposal_id:
            entry = entry_for(proposal_id)
            entry["report_id"] = detail
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.host" and proposal_id:
            entry = entry_for(proposal_id)
            entry["host_id"] = detail
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.approve" and proposal_id:
            entry = entry_for(proposal_id)
            entry["approved_at"] = timestamp
            entry["approved_by"] = actor
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.apply" and proposal_id:
            entry = entry_for(proposal_id)
            entry["applied_at"] = timestamp
            entry["applied_by"] = actor
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.preflight_failed" and proposal_id:
            entry = entry_for(proposal_id)
            entry["preflight_failed_at"] = timestamp
            entry["preflight_failed_by"] = actor
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)
        elif action == "remediation.verify" and proposal_id:
            entry = entry_for(proposal_id)
            entry["verification_job_id"] = detail
            entry["verify_started_at"] = timestamp
            entry["verify_started_by"] = actor
            entry["_last_ts"] = max(entry["_last_ts"], timestamp)

    catalog = {entry.id: entry for entry in fix_catalog()}
    history: list[dict[str, Any]] = []
    for proposal_id, entry in sorted(
        entries.items(), key=lambda item: (-item[1]["_last_ts"], item[0])
    ):
        if entry["host_id"] != host_id:
            continue
        report_id = entry["report_id"]
        before_row = store.get_report(report_id) if report_id else None
        before_index = (
            before_row.get("hardening_index") if before_row is not None else None
        )
        job_id = entry["verification_job_id"]
        after_row = store.get_report(job_id) if job_id else None
        after_index = (
            after_row.get("hardening_index") if after_row is not None else None
        )
        verify_status: str | None = None
        if job_id:
            if after_row is None:
                verify_status = "verification_pending"
            elif after_row.get("status") == "done":
                verify_status = "verified"
            elif after_row.get("status") == "error":
                verify_status = "verification_failed"
            else:
                verify_status = "verification_pending"
        if entry["preflight_failed_at"] is not None:
            status = "preflight_failed"
            actor = entry["preflight_failed_by"]
            timestamp = entry["preflight_failed_at"]
        elif entry["applied_at"] is not None:
            status = verify_status or "applied"
            actor = entry["applied_by"]
            timestamp = entry["applied_at"]
        elif entry["approved_at"] is not None:
            status = "approved"
            actor = entry["approved_by"]
            timestamp = entry["approved_at"]
        else:
            status = "proposed"
            actor = entry["proposed_by"]
            timestamp = entry["proposed_at"]
        remediation_id = entry["remediation_id"]
        fix = catalog.get(remediation_id)
        delta = (
            after_index - before_index
            if isinstance(after_index, int) and isinstance(before_index, int)
            else None
        )
        history.append(
            {
                "proposal_id": proposal_id,
                "host_id": host_id,
                "remediation_id": remediation_id,
                "title": fix.title if fix is not None else remediation_id,
                "risk": fix.risk if fix is not None else "",
                "test_ids": list(fix.test_ids) if fix is not None else [],
                "report_id": report_id,
                "status": status,
                "actor": actor,
                "timestamp": timestamp,
                "proposed_at": entry["proposed_at"],
                "approved_at": entry["approved_at"],
                "applied_at": entry["applied_at"],
                "preflight_failed_at": entry["preflight_failed_at"],
                "verify_started_at": entry["verify_started_at"],
                "verification_job_id": job_id,
                "before_index": before_index,
                "after_index": after_index,
                "delta": delta,
            }
        )
    return history[: max(1, min(limit, 500))]


def render_fix_catalog_text(entries: Iterable[Remediation] | None = None) -> str:
    """Render the remediation catalog as a deterministic plain-text table."""
    selected = fix_catalog(entries)
    headers = ("ID", "RISK", "SERVICES", "TEST IDS", "TITLE", "PRECONDITIONS")
    rows = [
        (
            entry.id,
            ", ".join(entry.badges),
            ", ".join(entry.services) or "-",
            ", ".join(entry.test_ids) or "-",
            _comment(entry.title),
            _comment(entry.preconditions),
        )
        for entry in selected
    ]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        for index in range(len(headers))
    ]
    lines = [
        "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)),
        "  ".join("-" * width for width in widths),
    ]
    lines.extend(
        "  ".join(
            value.ljust(widths[index]) for index, value in enumerate(row)
        ).rstrip()
        for row in rows
    )
    return "\n".join(lines)


EXPORT_FORMATS = ("sh", "ansible", "puppet", "chef")


def _strip_sudo(line: str) -> str:
    """Drop the interactive sudo prefix for root-run config management."""
    prefix = "sudo -S "
    return line[len(prefix) :] if line.startswith(prefix) else line


def _config_script(entry: Remediation) -> str:
    """Root-run shell program for one fix, with the preflight guard."""
    lines = ["set -e"]
    for check in entry.preflight:
        lines.append(
            f"{_strip_sudo(check)} || "
            '{ echo "auditless: preflight failed; aborted" >&2; exit 1; }'
        )
    lines.extend(_strip_sudo(line) for line in entry.script)
    return "\n".join(lines) + "\n"


def _config_export_entries(
    entries: Iterable[Remediation] | None,
) -> list[Remediation]:
    """Select config-managed fixes, refusing ones needing typed confirmation."""
    selected = list(REMEDIATIONS if entries is None else entries)
    dangerous = [entry.id for entry in selected if entry.requires_confirmation]
    if dangerous:
        raise ValueError(
            "high-risk remediation requires interactive confirmation "
            f"({', '.join(dangerous)}); use --format sh"
        )
    return selected


def _export_metadata_lines(entry: Remediation, prefix: str) -> list[str]:
    """Comment lines with the same review metadata as the shell export."""
    return [
        f"{prefix} --- {entry.id}: {_comment(entry.title)} ---",
        f"{prefix} risk: {entry.risk}",
        f"{prefix} risk badges: {', '.join(entry.badges) or 'none'}",
        f"{prefix} approval: {entry.approval_policy['approval']}",
        f"{prefix} test IDs: {', '.join(entry.test_ids) or 'none'}",
        f"{prefix} preconditions: {_comment(entry.preconditions)}",
        f"{prefix} services: {', '.join(entry.services) or 'none'}",
    ]


def _puppet_quote(text: str) -> str:
    """Single-quoted Puppet string literal without interpolation."""
    return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"


def render_ansible_export(entries: Iterable[Remediation] | None = None) -> str:
    """Render remediations as a reviewable Ansible playbook.

    Tasks run with ``become: true`` and the approved fix lines without the
    interactive ``sudo -S`` prefix. Preflight probes still gate every task;
    dangerous fixes are refused because config management cannot prompt for
    typed confirmation.
    """
    selected = _config_export_entries(entries)
    tasks: list[dict[str, Any]] = [
        {
            "name": f"{entry.id}: {_comment(entry.title)}",
            "ansible.builtin.shell": {
                "cmd": _config_script(entry),
                "executable": "/bin/sh",
            },
            "changed_when": True,
        }
        for entry in selected
    ]
    playbook = [
        {
            "name": "Apply Auditless remediation fixes",
            "hosts": "all",
            "become": True,
            "gather_facts": False,
            "tasks": tasks,
        }
    ]
    lines = [
        "---",
        "# Auditless remediation export for Ansible (offline; nothing has run yet).",
        "# Review each task, then apply: ansible-playbook -i INVENTORY <this-file>",
        "# Commands are the approved fix lines without interactive 'sudo -S';",
        "# privilege escalation uses become (root).",
    ]
    for entry in selected:
        lines.extend(_export_metadata_lines(entry, "#"))
    body = str(
        yaml.safe_dump(
            playbook,
            sort_keys=False,
            default_flow_style=False,
            allow_unicode=True,
            width=4096,
        )
    )
    return "\n".join(lines) + "\n" + body


def render_puppet_export(entries: Iterable[Remediation] | None = None) -> str:
    """Render remediations as a reviewable Puppet manifest.

    Apply as root. Each fix becomes an ``exec`` with preflight guards in a
    ``/bin/sh -c`` program; dangerous fixes are refused.
    """
    selected = _config_export_entries(entries)
    lines = [
        "# Auditless remediation export for Puppet (offline; nothing has run yet).",
        "# Review each exec, then apply as root: puppet apply <this-file>",
        "# Commands are the approved fix lines without interactive 'sudo -S';",
        "# run with root privileges.",
        "",
        "class auditless_fixes {",
    ]
    for entry in selected:
        lines.append("")
        lines.extend(_export_metadata_lines(entry, "  #"))
        command = "/bin/sh -c " + shlex.quote(_config_script(entry))
        lines.extend(
            [
                f"  exec {{ 'auditless-{entry.id}':",
                f"    command   => {_puppet_quote(command)},",
                "    logoutput => true,",
                "    provider  => 'shell',",
                "  }",
            ]
        )
    lines.extend(["}", "", "include auditless_fixes"])
    return "\n".join(lines) + "\n"


def render_chef_export(entries: Iterable[Remediation] | None = None) -> str:
    """Render remediations as a reviewable Chef recipe.

    Converge as root. Each fix becomes an ``execute`` resource with its
    preflight guards; dangerous fixes are refused.
    """
    selected = _config_export_entries(entries)
    lines = [
        "# Auditless remediation export for Chef (offline; nothing has run yet).",
        "# Review each resource, then converge as root: chef-apply <this-file>",
        "# Commands are the approved fix lines without interactive 'sudo -S';",
        "# run with root privileges.",
    ]
    for entry in selected:
        lines.append("")
        lines.extend(_export_metadata_lines(entry, "#"))
        program = json.dumps(_config_script(entry))
        lines.extend(
            [
                f"execute 'auditless-{entry.id}' do",
                f"  command ['/bin/sh', '-c', {program}]",
                "  live_stream true",
                "end",
            ]
        )
    return "\n".join(lines) + "\n"


def render_fix_export(
    entries: Iterable[Remediation] | None = None,
    fmt: str = "sh",
) -> str:
    """Render remediations in the requested offline export format."""
    renderers = {
        "sh": render_shell_export,
        "ansible": render_ansible_export,
        "puppet": render_puppet_export,
        "chef": render_chef_export,
    }
    try:
        renderer = renderers[fmt]
    except KeyError as exc:
        supported = ", ".join(EXPORT_FORMATS)
        raise ValueError(
            f"unsupported export format: {fmt} (supported: {supported})"
        ) from exc
    return renderer(entries)


def render_shell_export(entries: Iterable[Remediation] | None = None) -> str:
    """Render remediations as one reviewable POSIX shell script.

    The output is exactly what an approval would execute, grouped per fix
    with risk and preconditions in comments. Nothing runs at export time.
    Run the script as root on the air-gapped host (for example
    ``sudo sh auditless-fixes.sh``); individual lines keep their own
    ``sudo -S`` prefix so behaviour matches an approved apply.
    """
    selected = list(REMEDIATIONS if entries is None else entries)
    lines = [
        "#!/bin/sh",
        "# Auditless remediation export (offline; nothing has run yet).",
        "# Review each section, then run as root: sudo sh <this-file>",
        "",
    ]
    for entry in selected:
        policy = entry.approval_policy
        lines.append(f"# --- {entry.id}: {_comment(entry.title)} ---")
        lines.append(f"# risk: {entry.risk}")
        lines.append(f"# risk badges: {', '.join(entry.badges) or 'none'}")
        lines.append(f"# approval: {policy['approval']}")
        lines.append(f"# test IDs: {', '.join(entry.test_ids) or 'none'}")
        lines.append(f"# preconditions: {_comment(entry.preconditions)}")
        hazards = entry.dangerous_patterns
        escalations = list(policy["escalations"])
        if entry.requires_confirmation:
            if hazards:
                lines.append(
                    f"# DANGER: {', '.join(hazards)}; typed confirmation required"
                )
                if escalations:
                    lines.append(
                        f"# DANGER: risk badge {', '.join(escalations)}; "
                        "typed confirmation required"
                    )
            else:
                lines.append(
                    f"# DANGER: risk badge {', '.join(escalations)}; "
                    "typed confirmation required"
                )
            prompt = f"Type {entry.id} to run this high-risk fix: "
            lines.append(f"printf '%s' {shlex.quote(prompt)}")
            lines.append("read -r _auditless_confirm")
            lines.append(
                f'if [ "$_auditless_confirm" != {shlex.quote(entry.id)} ]; then'
            )
            lines.append('  echo "auditless: dangerous fix not confirmed; aborted" >&2')
            lines.append("  exit 1")
            lines.append("fi")
        for check in entry.preflight:
            lines.append(
                f'{check} || {{ echo "auditless: preflight failed; aborted" >&2; exit 1; }}'
            )
        lines.extend(entry.script)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def propose_for_report(report: dict) -> list[dict]:
    """Match failed/warn checks in a stored report to remediations.

    Returns proposal dicts (no execution). Passed checks never propose.
    """
    proposals = []
    for check in report.get("checks", []):
        if check.get("status") not in ("warn", "fail"):
            continue
        for entry in REMEDIATIONS:
            if entry.matches(check.get("test_id", ""), check.get("item", "")):
                hazards = entry.dangerous_patterns
                proposals.append(
                    {
                        "remediation_id": entry.id,
                        "title": entry.title,
                        "risk": entry.risk,
                        "risk_badges": entry.badges,
                        "approval_policy": entry.approval_policy,
                        "description": entry.description,
                        "preconditions": entry.preconditions,
                        "services": list(entry.services),
                        "test_id": check.get("test_id", ""),
                        "item": check.get("item", ""),
                        "status": check.get("status", ""),
                        "script": list(entry.script),
                        "preflight": list(entry.preflight),
                        "preview_files": entry.preview_files,
                        "dangerous_patterns": hazards,
                        "requires_confirmation": entry.requires_confirmation,
                    }
                )
    return proposals

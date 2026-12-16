"""Compliance mapping and scoring across frameworks (best effort).

Ships CIS mappings for Ubuntu 22.04/24.04, Debian 12/13, RHEL 9, Rocky
Linux 9 and AlmaLinux OS 9 plus PCI-DSS 4.0, SOC 2 CC7, ISO/IEC
27001:2022 Annex A and HIPAA Security Rule technical-safeguards overlays.
Mappings carry a level (direct = the check validates the control, partial =
adjacent coverage);
checks with no corresponding control land in the "extended" bucket and
neither help nor hurt the score. Coverage is always reported alongside
the score so the number cannot mislead. Every framework pins its benchmark
version and can be addressed as ``id@version``; retired mappings stay
scorable with ``deprecated``/``superseded_by`` metadata. Control numbers
come from working knowledge of the benchmarks — validate critical
findings against CIS-CAT or an assessor.
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

BENCHMARK = "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0"

# Registry IDs with no corresponding CIS control (documented, not silent).
UNMAPPED_REASONS: dict[str, str] = {
    "STOR-6310": "capacity management has no CIS control",
    "MEM-2914": "resource health has no CIS control",
    "CPU-1620": "resource health has no CIS control",
    "KERN-5830": "reboot hygiene has no CIS control",
    "PROC-3612": "resource health has no CIS control",
    "PKGS-7380": "pending-update review has no CIS control",
    "AUTH-9234": "UID-0 enumeration has no direct CIS control",
    "NETW-3032": "anomaly detection has no CIS control",
    "MALW-3280": "malware detection is beyond CIS OS scope",
    "MALW-3288": "malware detection is beyond CIS OS scope",
    "MALW-3292": "malware detection is beyond CIS OS scope",
    "AUTH-9340": "account monitoring has no CIS control",
    "FILE-6374": "hidden-file review has no CIS control",
    "AUTH-9283": "exploit-vector review has no direct CIS control",
    "PROC-3602": "deleted-handle review has no CIS control",
    "CONT-8104": "containers are outside the CIS OS benchmark",
    "CONT-8107": "container runtime sockets are outside the CIS OS benchmark",
    "CONT-8108": "Kubernetes kubelet settings are outside the CIS OS benchmark",
    "TLS-4500": "local service certificate expiry is outside the CIS OS benchmark",
    "NETW-3035": "resolver monitoring has no CIS control",
    "NETW-3200": "anomaly detection has no CIS control",
    "TOOL-5002": "compiler presence has no CIS control",
    "HRDN-7220": "compiler presence has no CIS control",
    "HTTP-6622": "web servers are outside the CIS OS benchmark",
    "DBS-1804": "databases are outside the CIS OS benchmark",
    "BOOT-5124": "Secure Boot attestation has no CIS control in this catalog",
    "KRNL-5790": "livepatch status is informational with no CIS control",
    "DBS-1000": "databases are outside the CIS OS benchmark",
    "DBS-1001": "databases are outside the CIS OS benchmark",
    "DBS-1002": "databases are outside the CIS OS benchmark",
    "DBS-1003": "databases are outside the CIS OS benchmark",
    "DBS-1004": "databases are outside the CIS OS benchmark",
    "DBS-1005": "databases are outside the CIS OS benchmark",
    "DBS-1006": "databases are outside the CIS OS benchmark",
    "DBS-1007": "databases are outside the CIS OS benchmark",
    "DBS-1008": "datastore bind/authentication is outside the CIS OS benchmark",
    "MAIL-8816": "mail servers are outside the CIS OS benchmark",
    "PHP-2320": "interpreters are outside the CIS OS benchmark",
    "NAME-4016": "resolver configuration has no CIS control",
}

SECTION_NAMES = {
    "1": "Initial Setup",
    "2": "Services",
    "3": "Network Configuration",
    "4": "Logging and Auditing",
    "5": "Access, Authentication and Authorization",
    "6": "System Maintenance",
}

CONTROL_TITLES = {
    "1.1": "Filesystem and mount hardening (/tmp, /dev/shm, removable media)",
    "1.1.23": "USB storage disabled",
    "1.2": "Package manager repositories and GPG verification",
    "1.3": "Filesystem integrity monitoring (AIDE)",
    "1.4.1": "Bootloader password set",
    "1.6": "Mandatory access control (SELinux / AppArmor)",
    "2.1": "Legacy services removed (telnet, rsh, talk)",
    "2.2": "Unnecessary services disabled; time synchronization in use",
    "2.4": "Cron hardening and access control",
    "3.2": "Secure kernel networking parameters (sysctl)",
    "3.4": "Host firewall enabled (firewalld / nftables / iptables)",
    "4.1": "System auditing (auditd) configured and enabled",
    "4.2": "Centralized logging (rsyslog / journald) configured",
    "5.1": "sudo configuration hardened (no NOPASSWD, logging)",
    "5.2": "SSH server hardened (protocol, root login, ciphers)",
    "5.3": "Account lockout and failed-login handling",
    "5.4": "Password policy, umask, and shell hardening",
    "5.4.1": "Password quality enforcement (pam_pwquality)",
    "6.1": "File permissions (SUID audit, world-writable files)",
}

# test_id -> [(control, level)]. Levels: direct | partial.
TEST_CIS: dict[str, list[tuple[str, str]]] = {
    "BOOT-5122": [("1.4.1", "direct")],
    "KERN-5820": [("3.2", "direct")],
    "KERN-5822": [("3.2", "partial")],
    "KRNL-5788": [("1.1", "partial")],
    "SSH-7408": [("5.2", "direct")],
    "FIRE-4512": [("3.4", "direct")],
    "TIME-3104": [("2.2", "partial")],
    "TIME-3105": [("2.2", "partial")],
    "AUTH-9252": [("5.3", "partial")],
    "AUTH-9350": [("5.3", "partial")],
    "AUTH-9408": [("5.3", "partial")],
    "AUTH-9262": [("5.2", "partial")],
    "AUTH-9328": [("5.1", "partial")],
    "AUTH-9341": [("5.1", "partial")],
    "AUTH-9230": [("5.4.1", "direct")],
    "NETW-3030": [("2.2", "partial")],
    "FINT-4350": [("1.3", "partial")],
    "FINT-4402": [("1.3", "partial")],
    "FINT-4316": [("1.3", "direct")],
    "FILE-6310": [("1.1", "partial"), ("6.1", "partial")],
    "FILE-7524": [("6.1", "partial")],
    "FILE-7525": [("6.1", "partial")],
    "SCHD-7230": [("2.4", "direct")],
    "LOGG-2154": [("4.1", "partial"), ("4.2", "partial")],
    "LOGG-2138": [("4.1", "partial"), ("4.2", "partial")],
    "PKGS-7388": [("1.2", "partial")],
    "MACF-6234": [("1.6", "partial")],
    "SHLL-6202": [("5.4", "partial")],
    "INSE-8016": [("2.1", "direct")],
    "USB-1000": [("1.1.23", "direct")],
    "FS-3010": [("1.1", "partial")],
    "FS-3011": [("1.1", "direct")],
    "FS-3012": [("1.1", "direct")],
    "FS-3013": [("1.1", "partial")],
    "FS-3014": [("1.1", "partial")],
    "FS-3015": [("1.1", "partial")],
    "FILE-6311": [("1.1", "partial")],
    "FILE-6312": [("1.1", "partial")],
    "FILE-6362": [("1.1", "partial")],
    "NFS-3000": [("2.2", "partial")],
    "NFS-3005": [("2.2", "partial")],
    "PKGS-7300": [("1.2", "partial")],
    "PKGS-7301": [("1.2", "partial")],
    "PKGS-7302": [("1.2", "partial")],
    "PKGS-7303": [("1.2", "partial")],
    "PKGS-7304": [("1.2", "partial")],
    "PKGS-7305": [("1.2", "partial")],
    "PKGS-7345": [("1.2", "partial")],
    "PKGS-7346": [("1.2", "partial")],
    "PKGS-7381": [("1.2", "partial")],
    "PKGS-7392": [("1.2", "partial")],
    "PKGS-7398": [("1.2", "partial")],
    "ACCT-5000": [("4.1", "partial")],
    "ACCT-5001": [("4.1", "partial")],
    "ACCT-5002": [("4.1", "partial")],
    "ACCT-5003": [("4.2", "partial")],
    "ACCT-5004": [("4.2", "partial")],
    "ACCT-5005": [("4.2", "partial")],
    "ACCT-5006": [("4.2", "partial")],
    "ACCT-5007": [("4.2", "partial")],
    "LOGG-2150": [("4.1", "partial")],
}


@dataclass(frozen=True)
class Framework:
    """One scorable benchmark: metadata plus its mapping tables."""

    id: str
    title: str
    version: str
    sections: dict
    titles: dict
    mapping: dict
    unmapped: dict
    #: Older benchmarks stay selectable for historical rescoring but are
    #: marked so clients can warn instead of silently using superseded data.
    deprecated: bool = False
    #: Framework id (or ``id@version`` ref) that replaces this benchmark.
    superseded_by: str | None = None
    #: Optional human-readable statement of automated vs manual coverage.
    coverage_statement: str = ""

    @property
    def ref(self) -> str:
        """Stable version-pinned reference (``id@version``)."""
        return f"{self.id}@{self.version}"


DEBIAN_SECTION_NAMES = dict(SECTION_NAMES)

DEBIAN_CONTROL_TITLES = dict(CONTROL_TITLES)
DEBIAN_CONTROL_TITLES.update(
    {
        "1.6": "Mandatory access control (AppArmor enforced)",
        "3.4": "Host firewall enabled (nftables / iptables)",
    }
)

# Debian 13 keeps the Debian 12 control numbering; the delta is in which
# distro-specific services the controls name (timesyncd, nftables, journald).
DEBIAN13_SECTION_NAMES = dict(DEBIAN_SECTION_NAMES)

DEBIAN13_CONTROL_TITLES = dict(DEBIAN_CONTROL_TITLES)
DEBIAN13_CONTROL_TITLES.update(
    {
        "2.2": "Unnecessary services disabled; systemd-timesyncd in use",
        "3.4": "Host firewall enabled (nftables)",
        "4.2": "Centralized logging (journald) configured",
    }
)

RHEL_SECTION_NAMES = {
    "1": "Initial Setup",
    "2": "Services",
    "3": "Network Configuration",
    "4": "Logging and Auditing",
    "5": "Access, Authentication and Authorization",
    "6": "System Maintenance",
}

RHEL_CONTROL_TITLES = {
    "1": "Filesystem, bootloader, and package hardening",
    "2": "Unnecessary services removed",
    "3": "Firewall and kernel networking parameters",
    "4": "Auditing and centralized logging",
    "5": "SSH, sudo, and account hardening",
    "6": "File permissions and ownership",
}


# Section-level RHEL mapping (conservative granularity for v3 numbering).
def _to_sections(
    mapping: dict[str, list[tuple[str, str]]],
) -> dict[str, list[tuple[str, str]]]:
    sectioned: dict[str, list[tuple[str, str]]] = {}
    for tid, controls in mapping.items():
        seen: set[str] = set()
        for control, _ in controls:
            sec = control.split(".")[0]
            if sec not in seen:
                seen.add(sec)
                sectioned.setdefault(tid, []).append((sec, "partial"))
    return sectioned


RHEL_MAPPING = _to_sections(TEST_CIS)

# Ubuntu 24.04 (noble) keeps the six-section structure but its v1.0.0
# benchmark renumbers many controls. Reusing the 22.04 check coverage at
# section granularity is an explicit, conservative delta; the titles call
# out 24.04's service defaults (nftables, systemd-timesyncd, journald).
UBUNTU24_SECTION_NAMES = dict(SECTION_NAMES)
UBUNTU24_CONTROL_TITLES = {
    "1": "Filesystem, bootloader, package and USB hardening",
    "2": "Unnecessary services disabled; systemd-timesyncd in use",
    "3": "Secure kernel networking and nftables host firewall",
    "4": "System auditing (auditd) and journald logging",
    "5": "SSH, sudo, account and password hardening",
    "6": "File permissions and integrity monitoring",
}
UBUNTU24_MAPPING = _to_sections(TEST_CIS)

# Rocky Linux 9 and AlmaLinux OS 9 inherit the RHEL 9 control numbering, so
# they reuse the section-level mapping. Keep separate aliases so a future
# distro-specific delta has a stable place to land without touching RHEL.
ROCKY9_SECTION_NAMES = dict(RHEL_SECTION_NAMES)
ROCKY9_CONTROL_TITLES = dict(RHEL_CONTROL_TITLES)
ALMALINUX9_SECTION_NAMES = dict(RHEL_SECTION_NAMES)
ALMALINUX9_CONTROL_TITLES = dict(RHEL_CONTROL_TITLES)

PCI_SECTION_NAMES = {
    "1": "Install and Maintain Network Security Controls",
    "2": "Apply Secure Configurations to All System Components",
    "3": "Protect Stored Account Data",
    "4": "Protect Cardholder Data with Strong Cryptography During Transmission",
    "5": "Protect All Systems and Networks from Malicious Software",
    "6": "Develop and Maintain Secure Systems and Software",
    "7": "Restrict Access by Business Need to Know",
    "8": "Identify Users and Authenticate Access to System Components",
    "9": "Restrict Physical Access to Cardholder Data",
    "10": "Log and Monitor All Access to System Components and Cardholder Data",
    "11": "Test Security of Systems and Networks Regularly",
    "12": "Support Information Security with Organizational Policies",
}

PCI_CONTROL_TITLES = {
    "1.3": "Network access to and from untrusted networks restricted",
    "1.5": "Network security controls (firewall) in place",
    "2.2": "System configuration standards (hardened services)",
    "4.2": "Strong cryptography for cardholder data in transit (TLS)",
    "5.2": "Anti-malware mechanisms deployed and maintained",
    "6.2": "System software patches kept current",
    "6.3": "Security vulnerabilities identified and managed",
    "7.2": "Least-privilege access control",
    "8.2": "User and account lifecycle management",
    "8.3": "Strong authentication (passwords, lockout)",
    "9.4": "Removable media controls",
    "10.2": "Audit trails for access and actions",
    "10.4": "Time synchronization for logs",
    "10.5": "Audit log retention",
    "11.5": "Change detection and integrity monitoring",
}

# Host checks provide direct or partial automated evidence across the
# technical PCI-DSS 4.0 requirements. Controls that are organizational,
# physical or at-rest-encryption controls stay explicit gaps below.
PCI_MAPPING: dict[str, list[tuple[str, str]]] = {
    # Req 1 — network security controls and segmentation.
    "FIRE-4512": [("1.5", "direct")],
    "DBS-1008": [("1.3", "partial"), ("8.3", "partial")],
    "NAME-4016": [("1.3", "partial"), ("2.2", "partial")],
    "NETW-3030": [("1.3", "partial"), ("2.2", "partial")],
    "NETW-3032": [("1.3", "partial"), ("11.5", "partial")],
    "NFS-3000": [("1.3", "partial"), ("2.2", "partial")],
    "NFS-3005": [("1.3", "partial")],
    # Req 2 — secure configuration standards.
    "BOOT-5122": [("2.2", "partial")],
    "BOOT-5124": [("2.2", "partial")],
    "CONT-8104": [("2.2", "partial")],
    "CONT-8107": [("2.2", "partial"), ("7.2", "partial")],
    "CONT-8108": [("2.2", "partial")],
    "DBS-1000": [("2.2", "partial")],
    "DBS-1006": [("2.2", "partial")],
    "DBS-1804": [("2.2", "partial")],
    "FS-3010": [("2.2", "partial")],
    "FS-3011": [("2.2", "partial"), ("7.2", "partial")],
    "FS-3012": [("2.2", "partial"), ("7.2", "partial")],
    "FS-3013": [("2.2", "partial"), ("7.2", "partial")],
    "FS-3015": [("2.2", "partial")],
    "HRDN-7220": [("2.2", "partial")],
    "HTTP-6622": [("2.2", "partial"), ("4.2", "partial")],
    "INSE-8016": [("2.2", "partial")],
    "KERN-5820": [("2.2", "partial")],
    "KERN-5822": [("2.2", "partial")],
    "MACF-6234": [("2.2", "partial"), ("7.2", "partial")],
    "MAIL-8816": [("2.2", "partial"), ("4.2", "partial")],
    "PHP-2320": [("2.2", "partial")],
    "SCHD-7230": [("2.2", "partial")],
    "SHLL-6202": [("2.2", "partial")],
    "SSH-7408": [("2.2", "partial")],
    "AUTH-9262": [("2.2", "partial"), ("8.3", "partial")],
    # Req 4 — strong cryptography in transit.
    "TLS-4500": [("4.2", "partial")],
    # Req 5 — malicious software protection.
    "MALW-3280": [("5.2", "partial")],
    "MALW-3288": [("5.2", "partial")],
    "MALW-3292": [("5.2", "partial")],
    # Req 6 — patching and vulnerability management.
    "KERN-5830": [("6.2", "partial")],
    "KRNL-5790": [("6.2", "partial")],
    "PKGS-7300": [("6.2", "partial")],
    "PKGS-7301": [("6.2", "partial")],
    "PKGS-7302": [("6.2", "partial")],
    "PKGS-7303": [("6.2", "partial")],
    "PKGS-7345": [("6.2", "partial")],
    "PKGS-7346": [("6.2", "partial")],
    "PKGS-7380": [("6.2", "partial")],
    "PKGS-7381": [("6.2", "partial")],
    "PKGS-7388": [("6.2", "partial")],
    "PKGS-7392": [("6.2", "partial")],
    "PKGS-7398": [("6.2", "partial")],
    "PKGS-7304": [("6.3", "partial")],
    # Req 7 — least privilege and access restriction.
    "AUTH-9234": [("7.2", "partial")],
    "AUTH-9283": [("7.2", "partial")],
    "AUTH-9328": [("7.2", "partial")],
    "AUTH-9341": [("7.2", "partial")],
    "FILE-6310": [("7.2", "partial"), ("11.5", "partial")],
    "FILE-6311": [("7.2", "partial")],
    "FILE-6312": [("7.2", "partial")],
    "FILE-6362": [("7.2", "partial")],
    "FILE-7524": [("7.2", "partial"), ("11.5", "partial")],
    "FILE-7525": [("7.2", "partial"), ("11.5", "partial")],
    # Req 8 — user identification and authentication.
    "AUTH-9230": [("8.3", "partial")],
    "AUTH-9252": [("8.3", "partial")],
    "AUTH-9340": [("8.2", "partial")],
    "AUTH-9350": [("8.3", "partial")],
    "AUTH-9408": [("8.3", "partial")],
    "DBS-1001": [("8.3", "partial")],
    "DBS-1002": [("7.2", "partial"), ("8.3", "partial")],
    "DBS-1003": [("7.2", "partial"), ("8.3", "partial")],
    "DBS-1004": [("8.3", "partial")],
    "DBS-1005": [("7.2", "partial"), ("8.3", "partial")],
    # Req 9 — removable media handled under physical access controls.
    "USB-1000": [("9.4", "partial")],
    # Req 10 — logging, time synchronization and retention.
    "ACCT-5000": [("10.2", "partial")],
    "ACCT-5001": [("10.2", "partial")],
    "ACCT-5002": [("10.2", "partial")],
    "ACCT-5003": [("10.2", "partial")],
    "ACCT-5004": [("10.2", "partial")],
    "ACCT-5005": [("10.2", "partial")],
    "ACCT-5006": [("10.2", "partial"), ("10.5", "partial")],
    "ACCT-5007": [("10.2", "partial"), ("10.5", "partial")],
    "LOGG-2138": [("10.2", "partial")],
    "LOGG-2154": [("10.2", "partial")],
    "LOGG-2150": [("10.2", "partial")],
    "PKGS-7305": [("10.2", "partial")],
    "TIME-3104": [("10.4", "direct")],
    "TIME-3105": [("10.4", "partial")],
    # Req 11 — integrity monitoring, anomaly review and change detection.
    "FILE-6374": [("11.5", "partial")],
    "FINT-4316": [("11.5", "partial")],
    "FINT-4350": [("11.5", "partial")],
    "FINT-4402": [("11.5", "partial")],
    "FS-3014": [("11.5", "partial")],
    "KRNL-5788": [("11.5", "partial")],
    "NETW-3035": [("11.5", "partial")],
    "NETW-3200": [("11.5", "partial")],
    "PROC-3602": [("11.5", "partial")],
}

PCI_UNMAPPED: dict[str, str] = {
    "CPU-1620": "resource health is an operational control, not a PCI-DSS check",
    "MEM-2914": "resource health is an operational control, not a PCI-DSS check",
    "PROC-3612": "resource health is an operational control, not a PCI-DSS check",
    "STOR-6310": "disk capacity is an operational control, not a PCI-DSS check",
    "TOOL-5002": "security-tool inventory has no direct PCI-DSS automated check",
    "DBS-1007": "database backup configuration is an operational control",
}
PCI_UNMAPPED.update(
    {
        tid: "no PCI-DSS 4.0 requirement maps to this check"
        for tid in TEST_CIS
        if tid not in PCI_MAPPING and tid not in PCI_UNMAPPED
    }
)

PCI_COVERAGE_STATEMENT = (
    "Best-effort host evidence for PCI-DSS v4.0: requirements 1 (network "
    "controls), 2 (secure configuration), 4 (TLS in transit), 5 "
    "(anti-malware), 6 (patching and vulnerability management), 7 (least "
    "privilege), 8 (authentication), 9 (removable media), 10 (audit "
    "logging, time sync and retention) and 11 (integrity and anomaly "
    "monitoring) have automated direct/partial checks. Requirement 3 "
    "(stored account data protection/encryption) and requirement 12 "
    "(policies, awareness and third-party governance) remain manual "
    "organizational controls, and requirement 9 covers removable media "
    "only; complete assessor evidence requires human procedures."
)

SOC2_SECTION_NAMES = {"CC7": "System Operations"}

SOC2_CONTROL_TITLES = {
    "CC7.1": "Detection of configuration changes and new vulnerabilities",
    "CC7.2": "Monitoring for anomalies indicative of security events",
    "CC7.3": "Evaluation of security events and audit evidence",
    "CC7.5": "Recovery and availability of system operations",
}

# Best-effort CC7 overlay: the checks below provide configuration,
# monitoring or availability evidence for the named criterion. Incident
# response (CC7.4) is a process control with no direct automated check.
SOC2_MAPPING: dict[str, list[tuple[str, str]]] = {
    # CC7.1 — configuration drift and newly discovered vulnerabilities.
    "AUTH-9230": [("CC7.1", "partial")],
    "AUTH-9262": [("CC7.1", "partial")],
    "AUTH-9283": [("CC7.1", "partial")],
    "AUTH-9328": [("CC7.1", "partial")],
    "AUTH-9341": [("CC7.1", "partial")],
    "AUTH-9350": [("CC7.1", "partial")],
    "BOOT-5122": [("CC7.1", "partial")],
    "BOOT-5124": [("CC7.1", "partial")],
    "CONT-8107": [("CC7.1", "partial")],
    "CONT-8108": [("CC7.1", "partial")],
    "DBS-1001": [("CC7.1", "partial")],
    "DBS-1002": [("CC7.1", "partial")],
    "DBS-1003": [("CC7.1", "partial")],
    "DBS-1004": [("CC7.1", "partial")],
    "DBS-1005": [("CC7.1", "partial")],
    "DBS-1006": [("CC7.1", "partial")],
    "DBS-1008": [("CC7.1", "partial")],
    "DBS-1804": [("CC7.1", "partial")],
    "FILE-6310": [("CC7.1", "partial")],
    "FILE-6311": [("CC7.1", "partial")],
    "FILE-6312": [("CC7.1", "partial")],
    "FILE-6362": [("CC7.1", "partial")],
    "FILE-7524": [("CC7.1", "partial")],
    "FILE-7525": [("CC7.1", "partial")],
    "FIRE-4512": [("CC7.1", "partial")],
    "FS-3010": [("CC7.1", "partial")],
    "FS-3011": [("CC7.1", "partial")],
    "FS-3012": [("CC7.1", "partial")],
    "FS-3013": [("CC7.1", "partial")],
    "FS-3014": [("CC7.1", "partial")],
    "HTTP-6622": [("CC7.1", "partial")],
    "INSE-8016": [("CC7.1", "partial")],
    "KERN-5820": [("CC7.1", "partial")],
    "KERN-5822": [("CC7.1", "partial")],
    "KERN-5830": [("CC7.1", "partial")],
    "KRNL-5788": [("CC7.1", "partial")],
    "KRNL-5790": [("CC7.1", "partial")],
    "MACF-6234": [("CC7.1", "partial")],
    "MAIL-8816": [("CC7.1", "partial")],
    "NAME-4016": [("CC7.1", "partial")],
    "NFS-3000": [("CC7.1", "partial")],
    "PHP-2320": [("CC7.1", "partial")],
    "PKGS-7300": [("CC7.1", "partial")],
    "PKGS-7301": [("CC7.1", "partial")],
    "PKGS-7302": [("CC7.1", "partial")],
    "PKGS-7303": [("CC7.1", "partial")],
    "PKGS-7304": [("CC7.1", "partial")],
    "PKGS-7305": [("CC7.1", "partial")],
    "PKGS-7345": [("CC7.1", "partial")],
    "PKGS-7346": [("CC7.1", "partial")],
    "PKGS-7380": [("CC7.1", "partial")],
    "PKGS-7381": [("CC7.1", "partial")],
    "PKGS-7388": [("CC7.1", "partial")],
    "PKGS-7392": [("CC7.1", "partial")],
    "PKGS-7398": [("CC7.1", "partial")],
    "SCHD-7230": [("CC7.1", "partial")],
    "SHLL-6202": [("CC7.1", "partial")],
    "SSH-7408": [("CC7.1", "partial")],
    "TLS-4500": [("CC7.1", "partial")],
    "USB-1000": [("CC7.1", "partial")],
    # CC7.2 — anomaly and integrity monitoring.
    "AUTH-9234": [("CC7.2", "partial")],
    "AUTH-9252": [("CC7.2", "partial")],
    "AUTH-9340": [("CC7.2", "partial")],
    "AUTH-9408": [("CC7.2", "partial")],
    "CONT-8104": [("CC7.2", "partial")],
    "FILE-6374": [("CC7.2", "partial")],
    "FINT-4316": [("CC7.2", "partial")],
    "FINT-4350": [("CC7.2", "partial")],
    "FINT-4402": [("CC7.2", "partial")],
    "LOGG-2154": [("CC7.2", "partial")],
    "MALW-3280": [("CC7.2", "partial")],
    "MALW-3288": [("CC7.2", "partial")],
    "MALW-3292": [("CC7.2", "partial")],
    "NETW-3030": [("CC7.2", "partial")],
    "NETW-3032": [("CC7.2", "partial")],
    "NETW-3035": [("CC7.2", "partial")],
    "NETW-3200": [("CC7.2", "partial")],
    "PROC-3602": [("CC7.2", "partial")],
    "PROC-3612": [("CC7.2", "partial")],
    # CC7.3 — audit evidence used to evaluate security events.
    "ACCT-5000": [("CC7.3", "partial")],
    "ACCT-5001": [("CC7.3", "partial")],
    "ACCT-5002": [("CC7.3", "partial")],
    "ACCT-5003": [("CC7.3", "partial")],
    "ACCT-5004": [("CC7.3", "partial")],
    "ACCT-5005": [("CC7.3", "partial")],
    "ACCT-5006": [("CC7.3", "partial")],
    "ACCT-5007": [("CC7.3", "partial")],
    "LOGG-2138": [("CC7.3", "partial")],
    "TIME-3104": [("CC7.3", "partial")],
    "TIME-3105": [("CC7.3", "partial")],
    # CC7.5 — recovery and availability.
    "CPU-1620": [("CC7.5", "partial")],
    "DBS-1007": [("CC7.5", "partial")],
    "MEM-2914": [("CC7.5", "partial")],
    "STOR-6310": [("CC7.5", "partial")],
}

SOC2_UNMAPPED: dict[str, str] = {
    tid: reason for tid, reason in UNMAPPED_REASONS.items() if tid not in SOC2_MAPPING
}
SOC2_UNMAPPED.update(
    {
        tid: "no SOC 2 CC7 criterion maps to this check"
        for tid in TEST_CIS
        if tid not in SOC2_MAPPING
    }
)

ISO_SECTION_NAMES = {
    "A.5": "Organizational controls",
    "A.6": "People controls",
    "A.7": "Physical controls",
    "A.8": "Technological controls",
}

ISO_CONTROL_TITLES = {
    "A.5.7": "Threat intelligence",
    "A.5.15": "Access control",
    "A.5.17": "Authentication information",
    "A.5.33": "Protection of records",
    "A.7.4": "Physical security monitoring",
    "A.8.1": "User endpoint devices",
    "A.8.2": "Privileged access rights",
    "A.8.3": "Information access restriction",
    "A.8.4": "Access to source code",
    "A.8.5": "Secure authentication",
    "A.8.6": "Capacity management",
    "A.8.7": "Protection against malware",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.13": "Information backup",
    "A.8.15": "Logging",
    "A.8.16": "Monitoring activities",
    "A.8.17": "Clock synchronization",
    "A.8.18": "Use of privileged utility programs",
    "A.8.20": "Networks security",
    "A.8.21": "Security of network services",
    "A.8.22": "Segregation of networks",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
    "A.8.29": "Security testing in development and acceptance",
    "A.8.32": "Change management",
    "A.8.34": "Protection of information systems during audit testing",
}

# Best-effort Annex A overlay: only controls with direct or adjacent
# technical evidence are mapped. Organizational, people and physical
# controls (A.6, A.7, and most of A.5) are process controls with no
# automated check, so they stay out of the mapping instead of inflating
# coverage. Everything else gets an explicit unmapped reason below.
ISO_MAPPING: dict[str, list[tuple[str, str]]] = {
    # A.5 — organizational access, authentication and record controls.
    "AUTH-9234": [("A.5.15", "partial"), ("A.8.2", "partial")],
    "AUTH-9328": [("A.5.15", "partial")],
    "AUTH-9340": [("A.5.15", "partial"), ("A.8.16", "partial")],
    "AUTH-9341": [("A.5.15", "partial"), ("A.8.2", "partial")],
    "AUTH-9230": [("A.5.17", "direct"), ("A.8.5", "direct")],
    "AUTH-9252": [("A.5.17", "partial"), ("A.8.5", "partial")],
    "AUTH-9350": [("A.5.17", "partial"), ("A.8.5", "partial")],
    "AUTH-9408": [("A.5.17", "partial"), ("A.8.5", "partial")],
    "SSH-7408": [
        ("A.5.17", "partial"),
        ("A.8.5", "direct"),
        ("A.8.9", "partial"),
        ("A.8.24", "partial"),
    ],
    "ACCT-5000": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5001": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5002": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5003": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5004": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5005": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5006": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "ACCT-5007": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "LOGG-2138": [("A.5.33", "partial"), ("A.8.15", "partial")],
    "LOGG-2154": [("A.5.33", "partial"), ("A.8.15", "partial")],
    # A.8 — technological controls.
    "USB-1000": [("A.8.1", "direct")],
    "FILE-6310": [("A.8.3", "partial")],
    "FILE-6311": [("A.8.3", "partial")],
    "FILE-6312": [("A.8.3", "partial")],
    "FILE-6362": [("A.8.3", "partial")],
    "FILE-7524": [("A.8.3", "partial")],
    "FILE-7525": [("A.8.3", "partial"), ("A.8.18", "partial")],
    "TOOL-5002": [("A.8.4", "partial")],
    "HRDN-7220": [("A.8.4", "partial")],
    "CPU-1620": [("A.8.6", "partial")],
    "MEM-2914": [("A.8.6", "partial")],
    "STOR-6310": [("A.8.6", "direct")],
    "MALW-3280": [("A.8.7", "partial")],
    "MALW-3288": [("A.8.7", "partial")],
    "MALW-3292": [("A.8.7", "partial")],
    "KERN-5830": [("A.8.8", "partial")],
    "KRNL-5788": [("A.8.8", "partial")],
    "PKGS-7380": [("A.8.8", "partial")],
    "PKGS-7388": [("A.8.8", "direct")],
    "BOOT-5122": [("A.8.9", "partial")],
    "FIRE-4512": [
        ("A.8.9", "partial"),
        ("A.8.20", "direct"),
        ("A.8.21", "partial"),
    ],
    "FS-3010": [("A.8.9", "partial")],
    "FS-3011": [("A.8.9", "partial")],
    "FS-3012": [("A.8.9", "partial")],
    "FS-3013": [("A.8.9", "partial")],
    "FS-3014": [("A.8.9", "partial")],
    "INSE-8016": [("A.8.9", "partial")],
    "KERN-5820": [("A.8.9", "partial")],
    "KERN-5822": [("A.8.9", "partial")],
    "SCHD-7230": [("A.8.9", "partial")],
    "SHLL-6202": [("A.8.9", "partial")],
    "CONT-8104": [("A.8.16", "partial")],
    "CONT-8107": [("A.8.16", "partial")],
    "CONT-8108": [("A.8.16", "partial")],
    "FILE-6374": [("A.8.16", "partial")],
    "FINT-4316": [("A.8.16", "partial"), ("A.8.32", "partial")],
    "FINT-4350": [("A.8.16", "partial"), ("A.8.32", "partial")],
    "FINT-4402": [("A.8.16", "partial"), ("A.8.32", "partial")],
    "NETW-3030": [("A.8.16", "partial"), ("A.8.20", "partial")],
    "NETW-3032": [("A.8.16", "partial")],
    "NETW-3035": [("A.8.16", "partial")],
    "NETW-3200": [("A.8.16", "partial")],
    "PROC-3602": [("A.8.16", "partial")],
    "PROC-3612": [("A.8.16", "partial")],
    "TIME-3104": [("A.8.17", "direct")],
    "TIME-3105": [("A.8.17", "partial")],
    "AUTH-9283": [("A.8.18", "partial")],
    "NAME-4016": [("A.8.20", "partial"), ("A.8.21", "partial")],
    "NFS-3000": [
        ("A.8.20", "partial"),
        ("A.8.21", "partial"),
        ("A.8.22", "partial"),
    ],
    "TLS-4500": [("A.8.24", "direct")],
    "DBS-1000": [("A.8.26", "partial")],
    "DBS-1001": [("A.8.26", "partial")],
    "DBS-1002": [("A.8.26", "partial")],
    "DBS-1003": [("A.8.26", "partial")],
    "DBS-1004": [("A.8.26", "partial")],
    "DBS-1005": [("A.8.26", "partial")],
    "DBS-1006": [("A.8.26", "partial")],
    "DBS-1007": [("A.8.26", "partial")],
    "DBS-1008": [("A.8.26", "partial")],
    "DBS-1804": [("A.8.26", "partial")],
    "HTTP-6622": [("A.8.26", "partial")],
    "MAIL-8816": [("A.8.26", "partial")],
    "PHP-2320": [("A.8.26", "partial"), ("A.8.28", "partial")],
}

ISO_UNMAPPED: dict[str, str] = {
    tid: "no ISO/IEC 27001:2022 Annex A control maps to this check"
    for tid in set(TEST_CIS) | set(UNMAPPED_REASONS)
    if tid not in ISO_MAPPING
}

HIPAA_SECTION_NAMES = {
    "164.312(a)": "Access Control",
    "164.312(b)": "Audit Controls",
    "164.312(c)": "Integrity",
    "164.312(d)": "Person or Entity Authentication",
    "164.312(e)": "Transmission Security",
}

HIPAA_CONTROL_TITLES = {
    "164.312(a)(1)": "Access control (standard)",
    "164.312(a)(2)(i)": "Unique user identification",
    "164.312(a)(2)(ii)": "Emergency access procedure",
    "164.312(a)(2)(iii)": "Automatic logoff",
    "164.312(a)(2)(iv)": "Encryption and decryption",
    "164.312(b)": "Audit controls",
    "164.312(c)(1)": "Integrity (standard)",
    "164.312(c)(2)": "Mechanism to authenticate electronic PHI",
    "164.312(d)": "Person or entity authentication",
    "164.312(e)(1)": "Transmission security (standard)",
    "164.312(e)(2)(i)": "Integrity controls",
    "164.312(e)(2)(ii)": "Encryption",
}

# Best-effort overlay for the HIPAA Security Rule technical safeguards
# (45 CFR 164.312). Controls outside 164.312 (for example contingency-plan
# backups and emergency access) stay explicit gaps instead of being
# stretched into technical evidence.
HIPAA_MAPPING: dict[str, list[tuple[str, str]]] = {
    # 164.312(a) — access control, unique user identification and logoff.
    "AUTH-9234": [("164.312(a)(1)", "partial"), ("164.312(a)(2)(i)", "partial")],
    "AUTH-9262": [("164.312(a)(1)", "partial"), ("164.312(d)", "partial")],
    "AUTH-9283": [("164.312(a)(1)", "partial")],
    "AUTH-9328": [("164.312(a)(1)", "partial"), ("164.312(b)", "partial")],
    "AUTH-9340": [("164.312(a)(2)(i)", "partial"), ("164.312(b)", "partial")],
    "AUTH-9341": [("164.312(a)(1)", "partial")],
    "AUTH-9408": [("164.312(a)(2)(i)", "partial"), ("164.312(b)", "partial")],
    "SHLL-6202": [("164.312(a)(1)", "partial"), ("164.312(a)(2)(iii)", "partial")],
    "SSH-7408": [
        ("164.312(a)(1)", "partial"),
        ("164.312(d)", "direct"),
        ("164.312(e)(1)", "direct"),
    ],
    "USB-1000": [("164.312(a)(1)", "direct")],
    "BOOT-5122": [("164.312(a)(1)", "partial"), ("164.312(d)", "partial")],
    "BOOT-5124": [("164.312(c)(1)", "partial")],
    "CONT-8104": [("164.312(a)(1)", "partial"), ("164.312(c)(1)", "partial")],
    "CONT-8107": [("164.312(a)(1)", "direct")],
    "CONT-8108": [("164.312(a)(1)", "partial"), ("164.312(d)", "partial")],
    "FILE-6310": [("164.312(a)(1)", "partial")],
    "FILE-6374": [("164.312(c)(1)", "partial")],
    "FILE-7524": [("164.312(a)(1)", "partial"), ("164.312(c)(1)", "partial")],
    "FILE-7525": [("164.312(a)(1)", "partial"), ("164.312(c)(1)", "partial")],
    "FS-3010": [("164.312(a)(1)", "partial")],
    "FS-3011": [("164.312(a)(1)", "partial")],
    "FS-3012": [("164.312(a)(1)", "partial")],
    "FS-3013": [("164.312(a)(1)", "partial")],
    "FS-3014": [("164.312(c)(1)", "partial")],
    "INSE-8016": [("164.312(a)(1)", "partial"), ("164.312(e)(1)", "partial")],
    "MACF-6234": [("164.312(a)(1)", "direct")],
    "NFS-3000": [("164.312(a)(1)", "partial"), ("164.312(e)(1)", "partial")],
    "SCHD-7230": [("164.312(a)(1)", "partial")],
    "MALW-3280": [("164.312(a)(1)", "partial"), ("164.312(c)(1)", "partial")],
    "MALW-3288": [("164.312(a)(1)", "partial"), ("164.312(e)(1)", "partial")],
    "MALW-3292": [("164.312(c)(1)", "partial")],
    # 164.312(d) — person or entity authentication and credential hygiene.
    "AUTH-9230": [("164.312(d)", "direct")],
    "AUTH-9252": [("164.312(b)", "partial"), ("164.312(d)", "partial")],
    "AUTH-9350": [("164.312(d)", "partial")],
    "DBS-1001": [("164.312(d)", "direct")],
    "DBS-1002": [("164.312(a)(2)(i)", "direct")],
    "DBS-1003": [("164.312(a)(1)", "direct")],
    "DBS-1004": [("164.312(a)(1)", "partial"), ("164.312(d)", "partial")],
    "DBS-1005": [("164.312(d)", "direct")],
    "DBS-1006": [("164.312(a)(1)", "partial")],
    "DBS-1008": [
        ("164.312(a)(1)", "partial"),
        ("164.312(d)", "partial"),
        ("164.312(e)(1)", "partial"),
    ],
    "DBS-1804": [
        ("164.312(a)(1)", "partial"),
        ("164.312(d)", "partial"),
        ("164.312(e)(1)", "partial"),
    ],
    "HTTP-6622": [
        ("164.312(a)(1)", "partial"),
        ("164.312(d)", "partial"),
        ("164.312(e)(1)", "partial"),
    ],
    "MAIL-8816": [
        ("164.312(a)(1)", "partial"),
        ("164.312(d)", "partial"),
        ("164.312(e)(1)", "partial"),
    ],
    "PHP-2320": [("164.312(a)(1)", "partial")],
    # 164.312(b) — audit controls and activity review evidence.
    "ACCT-5000": [("164.312(b)", "direct")],
    "ACCT-5001": [("164.312(b)", "direct")],
    "ACCT-5002": [("164.312(b)", "direct")],
    "ACCT-5003": [("164.312(b)", "direct")],
    "ACCT-5004": [("164.312(b)", "direct")],
    "ACCT-5005": [("164.312(b)", "direct")],
    "ACCT-5006": [("164.312(b)", "direct")],
    "ACCT-5007": [("164.312(b)", "direct")],
    "LOGG-2138": [("164.312(b)", "direct")],
    "LOGG-2154": [("164.312(b)", "direct")],
    "NETW-3200": [("164.312(b)", "partial"), ("164.312(e)(1)", "partial")],
    "PKGS-7305": [("164.312(b)", "partial")],
    "TIME-3104": [("164.312(b)", "partial")],
    "TIME-3105": [("164.312(b)", "partial")],
    "TOOL-5002": [("164.312(b)", "partial")],
    # 164.312(c) — integrity and software/binary authenticity.
    "FINT-4316": [("164.312(b)", "partial"), ("164.312(c)(1)", "direct")],
    "FINT-4350": [("164.312(c)(1)", "direct")],
    "FINT-4402": [("164.312(c)(1)", "direct")],
    "KERN-5830": [("164.312(c)(1)", "partial")],
    "KRNL-5788": [("164.312(c)(1)", "direct")],
    "KRNL-5790": [("164.312(c)(1)", "partial")],
    "PKGS-7300": [("164.312(c)(1)", "partial")],
    "PKGS-7301": [("164.312(c)(1)", "partial")],
    "PKGS-7302": [("164.312(c)(1)", "direct")],
    "PKGS-7303": [("164.312(c)(1)", "direct")],
    "PKGS-7304": [("164.312(c)(1)", "partial")],
    "PKGS-7380": [("164.312(c)(1)", "partial")],
    "PKGS-7388": [("164.312(c)(1)", "direct")],
    "PROC-3602": [("164.312(c)(1)", "partial")],
    # 164.312(e) — transmission security, integrity and encryption.
    "FIRE-4512": [("164.312(e)(1)", "direct")],
    "KERN-5820": [("164.312(e)(1)", "partial")],
    "KERN-5822": [("164.312(e)(1)", "partial")],
    "NAME-4016": [("164.312(e)(1)", "partial"), ("164.312(e)(2)(i)", "partial")],
    "NETW-3030": [("164.312(a)(1)", "partial"), ("164.312(e)(1)", "partial")],
    "NETW-3032": [("164.312(e)(2)(i)", "partial")],
    "NETW-3035": [("164.312(e)(2)(i)", "partial")],
    "TLS-4500": [("164.312(e)(2)(ii)", "direct")],
}

_HIPAA_GAPS = {
    "CPU-1620": "resource availability is an administrative contingency-plan safeguard",
    "MEM-2914": "resource availability is an administrative contingency-plan safeguard",
    "STOR-6310": "resource availability is an administrative contingency-plan safeguard",
    "PROC-3612": "resource health is an administrative contingency-plan safeguard",
    "DBS-1000": "database presence alone does not evidence a technical safeguard",
    "DBS-1007": "backups are an administrative contingency-plan safeguard",
    "HRDN-7220": "compiler presence has no HIPAA technical safeguard",
}
HIPAA_UNMAPPED: dict[str, str] = {
    tid: f"no HIPAA technical safeguard maps to this check ({reason})"
    for tid, reason in _HIPAA_GAPS.items()
    if tid not in HIPAA_MAPPING
}
HIPAA_UNMAPPED.update(
    {
        tid: "no HIPAA technical safeguard maps to this check"
        for tid in set(TEST_CIS) | set(UNMAPPED_REASONS)
        if tid not in HIPAA_MAPPING and tid not in HIPAA_UNMAPPED
    }
)

FRAMEWORKS: dict[str, Framework] = {
    "cis-ubuntu22": Framework(
        id="cis-ubuntu22",
        title="CIS Ubuntu Linux 22.04 LTS Benchmark",
        version="v2.0.0",
        sections=SECTION_NAMES,
        titles=CONTROL_TITLES,
        mapping=TEST_CIS,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-ubuntu24": Framework(
        id="cis-ubuntu24",
        title="CIS Ubuntu Linux 24.04 LTS Benchmark",
        version="v1.0.0",
        sections=UBUNTU24_SECTION_NAMES,
        titles=UBUNTU24_CONTROL_TITLES,
        mapping=UBUNTU24_MAPPING,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-debian12": Framework(
        id="cis-debian12",
        title="CIS Debian Linux 12 Benchmark",
        version="v1.0.0",
        sections=DEBIAN_SECTION_NAMES,
        titles=DEBIAN_CONTROL_TITLES,
        mapping=TEST_CIS,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-debian13": Framework(
        id="cis-debian13",
        title="CIS Debian Linux 13 Benchmark",
        version="v1.0.0",
        sections=DEBIAN13_SECTION_NAMES,
        titles=DEBIAN13_CONTROL_TITLES,
        mapping=TEST_CIS,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-rhel9": Framework(
        id="cis-rhel9",
        title="CIS Red Hat Enterprise Linux 9 Benchmark",
        version="v3.0.0",
        sections=RHEL_SECTION_NAMES,
        titles=RHEL_CONTROL_TITLES,
        mapping=RHEL_MAPPING,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-rocky9": Framework(
        id="cis-rocky9",
        title="CIS Rocky Linux 9 Benchmark",
        version="v3.0.1",
        sections=ROCKY9_SECTION_NAMES,
        titles=ROCKY9_CONTROL_TITLES,
        mapping=RHEL_MAPPING,
        unmapped=UNMAPPED_REASONS,
    ),
    "cis-almalinux9": Framework(
        id="cis-almalinux9",
        title="CIS AlmaLinux OS 9 Benchmark",
        version="v3.0.1",
        sections=ALMALINUX9_SECTION_NAMES,
        titles=ALMALINUX9_CONTROL_TITLES,
        mapping=RHEL_MAPPING,
        unmapped=UNMAPPED_REASONS,
    ),
    "pci-dss4": Framework(
        id="pci-dss4",
        title="PCI-DSS",
        version="v4.0",
        sections=PCI_SECTION_NAMES,
        titles=PCI_CONTROL_TITLES,
        mapping=PCI_MAPPING,
        unmapped=PCI_UNMAPPED,
        coverage_statement=PCI_COVERAGE_STATEMENT,
    ),
    "soc2-cc7": Framework(
        id="soc2-cc7",
        title="SOC 2 Trust Services Criteria CC7",
        version="2017",
        sections=SOC2_SECTION_NAMES,
        titles=SOC2_CONTROL_TITLES,
        mapping=SOC2_MAPPING,
        unmapped=SOC2_UNMAPPED,
    ),
    "iso27001": Framework(
        id="iso27001",
        title="ISO/IEC 27001 Annex A",
        version="2022",
        sections=ISO_SECTION_NAMES,
        titles=ISO_CONTROL_TITLES,
        mapping=ISO_MAPPING,
        unmapped=ISO_UNMAPPED,
    ),
    "hipaa": Framework(
        id="hipaa",
        title="HIPAA Security Rule Technical Safeguards",
        version="2013",
        sections=HIPAA_SECTION_NAMES,
        titles=HIPAA_CONTROL_TITLES,
        mapping=HIPAA_MAPPING,
        unmapped=HIPAA_UNMAPPED,
    ),
}


def framework_by_ref(ref: str) -> Framework:
    """Resolve a framework id (``cis-ubuntu22``) or pinned ref.

    A pinned ref is ``id@version`` (for example
    ``cis-ubuntu22@v2.0.0``). Pinning lets stored results and API clients
    record the exact benchmark version that produced a score, so adding a
    newer version later cannot silently rescore historical reports. Raises
    ``ValueError`` for an unknown id or a version mismatch.
    """
    framework = FRAMEWORKS.get(ref)
    if framework is not None:
        return framework
    framework_id, separator, version = ref.partition("@")
    pinned = FRAMEWORKS.get(framework_id)
    if separator and version and pinned is not None and pinned.version == version:
        return pinned
    raise ValueError(f"unknown framework {ref!r}")


def framework_catalog() -> list[dict[str, Any]]:
    """Stable catalog of every installed benchmark, sorted by framework id.

    Each entry pins the benchmark version so API clients can record exactly
    which mapping produced a score. ``ref`` is the version-qualified handle
    accepted by :func:`framework_by_ref`; ``deprecated``/``superseded_by``
    let clients warn about historical mappings without removing them.
    Counts are derived from the live mapping tables, so the catalog cannot
    drift from scoring metadata.
    """
    catalog: list[dict[str, Any]] = []
    for framework in sorted(FRAMEWORKS.values(), key=lambda item: item.id):
        controls = {
            control
            for mappings in framework.mapping.values()
            for control, _level in mappings
        }
        catalog.append(
            {
                "id": framework.id,
                "ref": framework.ref,
                "title": framework.title,
                "version": framework.version,
                "benchmark": f"{framework.title} {framework.version}",
                "deprecated": framework.deprecated,
                "superseded_by": framework.superseded_by,
                "controls": len(controls),
                "mapped_checks": len(framework.mapping),
                "unmapped_checks": len(framework.unmapped),
            }
        )
    return catalog


def _detect_framework(os_string: str) -> tuple[str, bool]:
    """Resolve the auto-detection chain and whether a marker matched."""
    text = (os_string or "").lower()
    if "debian" in text:
        if "trixie" in text or re.search(r"(?<!\d)13(?!\d)", text):
            return "cis-debian13", True
        return "cis-debian12", True
    if "rocky" in text:
        return "cis-rocky9", True
    if "alma" in text:
        return "cis-almalinux9", True
    for marker in ("rhel", "red hat", "centos", "oracle"):
        if marker in text:
            return "cis-rhel9", True
    if "ubuntu" in text:
        if "noble" in text or re.search(r"(?<!\d)24\.04(?!\d)", text):
            return "cis-ubuntu24", True
        return "cis-ubuntu22", True
    return "cis-ubuntu22", False


def detect_framework(os_string: str) -> str:
    """Pick a framework from a report's OS string (auto mode).

    Returns a framework id; unknown or empty OS strings fall back to
    cis-ubuntu22. Callers that need to surface the fallback should use
    ``compliance_summary``'s ``detection`` block.
    """
    return _detect_framework(os_string)[0]


def _score_of(status: str) -> float:
    return {"pass": 1.0, "warn": 0.5, "fail": 0.0}.get(status, 0.0)


def waiver_status(waiver: dict, now: float | None = None) -> str:
    """Classify a waiver as ``active``, ``expired`` or ``revoked``."""
    if waiver.get("revoked_at") is not None:
        return "revoked"
    timestamp = time.time() if now is None else now
    if float(waiver.get("expires_at") or 0.0) <= timestamp:
        return "expired"
    return "active"


def _waiver_record(waiver: dict) -> dict[str, Any]:
    """Public subset of a waiver carried on control and evidence payloads."""
    return {
        "id": waiver.get("id", ""),
        "framework": waiver.get("framework", ""),
        "reason": waiver.get("reason", ""),
        "approver": waiver.get("approver", ""),
        "created_by": waiver.get("created_by", ""),
        "created_at": float(waiver.get("created_at") or 0.0),
        "expires_at": float(waiver.get("expires_at") or 0.0),
    }


def _active_waiver_map(
    waivers: Iterable[dict], framework_id: str, now: float | None
) -> dict[str, dict]:
    """Map control -> active waiver for the framework being scored."""
    timestamp = time.time() if now is None else now
    active: dict[str, dict] = {}
    for waiver in waivers:
        if waiver_status(waiver, timestamp) != "active":
            continue
        scope = str(waiver.get("framework", ""))
        if scope not in (framework_id, "*"):
            continue
        control = str(waiver.get("control", ""))
        if control:
            active[control] = waiver
    return active


def _control_remediations(tests: list[dict]) -> list[dict[str, Any]]:
    """Fixes matching failed or warning checks behind a control.

    Uses the same test-ID and item matching as proposal generation, so a
    linked fix is exactly one the propose/approve flow can execute.
    """
    from .remediations import REMEDIATIONS

    links: dict[tuple[str, str, str], dict[str, Any]] = {}
    for test in tests:
        if test.get("status") not in ("warn", "fail"):
            continue
        test_id = test.get("test_id", "")
        item = test.get("item", "")
        for entry in REMEDIATIONS:
            if not entry.matches(test_id, item):
                continue
            key = (entry.id, test_id, item)
            links[key] = {
                "id": entry.id,
                "title": entry.title,
                "risk": entry.risk,
                "risk_badges": entry.badges,
                "test_id": test_id,
                "item": item,
                "status": test.get("status", ""),
                "approval": entry.approval_policy["approval"],
                "requires_confirmation": entry.requires_confirmation,
            }
    return [links[key] for key in sorted(links)]


def _section_for(control: str, sections: dict[str, str]) -> str:
    """Return the longest configured section prefix for ``control``.

    Most benchmarks use the first dotted component (``1.4.1`` -> ``1``)
    or a whole prefix (``CC7.1`` -> ``CC7``); ISO Annex A identifiers
    carry a leading letter (``A.8.15`` -> ``A.8``) and HIPAA controls use
    parenthesized specs (``164.312(a)(1)`` -> ``164.312(a)``). Longest-prefix
    matching with dot/paren boundaries keeps every framework's grouping intact.
    """
    matches = [
        key
        for key in sections
        if control == key
        or control.startswith(f"{key}.")
        or control.startswith(f"{key}(")
    ]
    if matches:
        return max(matches, key=len)
    return control.split(".")[0]


def compliance_summary(
    report: dict,
    framework: str = "auto",
    waivers: Iterable[dict] = (),
    now: float | None = None,
) -> dict:
    """Score a stored report dict against a compliance framework.

    Args:
        report: Stored report payload (checks + optional system info).
        framework: Framework id, or "auto" to detect from report.system.os.
        waivers: Risk-acceptance records; active, unexpired waivers for the
            active framework exclude their control from score denominators.
        now: Epoch seconds used to evaluate waiver expiry (defaults to now).

    Returns benchmark metadata, auto-detection provenance (mode, matched,
    fallback, reason), per-control verdicts (worst contributing check
    wins), per-section scores, an overall 0-100 score, coverage, and the
    unmapped "extended" checks.
    """
    os_string = (report.get("system") or {}).get("os", "")
    if framework == "auto":
        detected, matched = _detect_framework(os_string)
        active = FRAMEWORKS[detected]
        detection = {
            "mode": "auto",
            "os": os_string,
            "framework": detected,
            "matched": matched,
            "fallback": not matched,
            "reason": (
                ""
                if matched
                else "no known distro marker in OS string; fell back to cis-ubuntu22"
            ),
        }
    else:
        active = framework_by_ref(framework)
        detected = active.id
        detection = {
            "mode": "explicit",
            "os": os_string,
            "framework": detected,
            "matched": True,
            "fallback": False,
            "reason": "",
        }
    waiver_map = _active_waiver_map(waivers, active.id, now)
    checks = report.get("checks", [])
    by_control: dict[str, dict] = {}
    extended: list[dict] = []

    for check in checks:
        test_id = check.get("test_id", "")
        entry = {
            "test_id": test_id,
            "item": check.get("item", ""),
            "status": check.get("status", ""),
            "recommendation": check.get("recommendation", ""),
        }
        mappings = active.mapping.get(test_id)
        if not mappings:
            extended.append(entry)
            continue
        for control, level in mappings:
            bucket = by_control.setdefault(
                control,
                {"control": control, "level": level, "tests": []},
            )
            bucket["tests"].append(entry)
            # A control checked twice keeps the stricter (direct) level.
            if level == "direct":
                bucket["level"] = "direct"

    controls = []
    sections: dict[str, dict] = {}
    for control in sorted(by_control):
        bucket = by_control[control]
        # Unknown evidence (not assessed) never decides a control.
        assessed = [
            t for t in bucket["tests"] if t["status"] in ("pass", "warn", "fail")
        ]
        if assessed:
            statuses = [t["status"] for t in assessed]
            worst = min(statuses, key=_score_of)
            score: float | None = sum(_score_of(s) for s in statuses) / len(statuses)
        else:
            worst = "unknown"
            score = None
        section = _section_for(control, active.sections)
        waiver = waiver_map.get(control)
        controls.append(
            {
                "control": control,
                "title": active.titles.get(control, ""),
                "section": active.sections.get(section, section),
                "level": bucket["level"],
                "status": worst,
                "score": round(score * 100) if score is not None else None,
                "tests": bucket["tests"],
                "remediations": _control_remediations(bucket["tests"]),
                "waived": waiver is not None,
                "waiver": _waiver_record(waiver) if waiver is not None else None,
            }
        )
        sec = sections.setdefault(
            section,
            {
                "section": active.sections.get(section, section),
                "scores": [],
                "waived": 0,
            },
        )
        if waiver is not None:
            sec["waived"] += 1
        elif score is not None:
            sec["scores"].append(score)

    section_summary = {
        sec: {
            "section": data["section"],
            "score": (
                round(sum(data["scores"]) / len(data["scores"]) * 100)
                if data["scores"]
                else None
            ),
            "controls": len(data["scores"]),
            "waived": data["waived"],
        }
        for sec, data in sorted(sections.items())
    }
    scored = [
        c["score"] for c in controls if c["score"] is not None and not c["waived"]
    ]
    if scored:
        overall = round(sum(scored) / len(scored))
    elif controls:
        overall = None  # controls exist but none were assessable
    else:
        overall = 0
    total = len(checks)
    mapped = total - len(extended)
    return {
        "benchmark": f"{active.title} {active.version}",
        "framework": active.id,
        "framework_ref": active.ref,
        "deprecated": active.deprecated,
        "superseded_by": active.superseded_by,
        "detection": detection,
        "overall_score": overall,
        "coverage": {
            "mapped_checks": mapped,
            "total_checks": total,
            "percent": round(mapped / total * 100) if total else 0,
        },
        "waivers_applied": [
            {"control": control["control"], **control["waiver"]}
            for control in sorted(controls, key=lambda item: item["control"])
            if control["waived"]
        ],
        "controls": controls,
        "sections": section_summary,
        "extended": extended,
    }


def compliance_evidence(
    report: dict,
    framework: str = "auto",
    redact: Iterable[str] = (),
    waivers: Iterable[dict] = (),
    now: float | None = None,
) -> dict:
    """Export the evidence behind every per-control verdict.

    Each control lists the contributing checks with the human-readable
    ``details`` that produced its status, so an auditor can trace a
    verdict back to the finding instead of trusting the score. Reports
    only store rendered details, never raw command lines. ``redact``
    accepts the same kinds as the CLI ``--redact`` flag (``hosts``,
    ``ips`` and ``users``) and is applied to every exported detail string,
    keeping shared evidence free of identifying values.
    """
    from .redaction import redact_report

    kinds = {kind.strip().lower() for kind in redact if kind.strip()}
    system = report.get("system")
    hostname = system.get("hostname") if isinstance(system, dict) else None
    hostnames = [hostname] if isinstance(hostname, str) and hostname.strip() else []
    # Validate before mapping so an unknown kind fails even for an empty report.
    redact_report("", kinds)
    summary = compliance_summary(report, framework, waivers=waivers, now=now)
    details = {
        (check.get("test_id", ""), check.get("item", "")): check.get("details") or ""
        for check in report.get("checks", [])
    }
    controls = [
        {
            "control": control["control"],
            "title": control["title"],
            "section": control["section"],
            "level": control["level"],
            "status": control["status"],
            "score": control["score"],
            "waived": control["waived"],
            "waiver": control["waiver"],
            "remediations": control["remediations"],
            "evidence": [
                {
                    "test_id": test["test_id"],
                    "item": test["item"],
                    "status": test["status"],
                    "detail": redact_report(
                        details.get((test["test_id"], test["item"]), ""),
                        kinds,
                        hostnames=hostnames,
                    ),
                }
                for test in control["tests"]
            ],
        }
        for control in summary["controls"]
    ]
    return {
        "benchmark": summary["benchmark"],
        "framework": summary["framework"],
        "framework_ref": summary["framework_ref"],
        "deprecated": summary["deprecated"],
        "superseded_by": summary["superseded_by"],
        "detection": summary["detection"],
        "overall_score": summary["overall_score"],
        "waivers_applied": summary["waivers_applied"],
        "redaction": sorted(kinds),
        "controls": controls,
        "extended": summary["extended"],
    }


def _score_delta(current: int | None, previous: int | None) -> int | None:
    """Difference between two optional scores; unknown never invents a delta."""
    if current is None or previous is None:
        return None
    return current - previous


def compliance_trend(
    entries: list[dict[str, Any]],
    framework: str = "auto",
    limit: int = 20,
    waivers: Iterable[dict] = (),
    now: float | None = None,
) -> dict[str, Any]:
    """Score a host's recent reports over time and diff the sections.

    ``entries`` are newest-first dicts with ``report_id``, ``created_at`` and
    a decoded ``report`` payload (as stored by the dashboard). Points are
    returned oldest-first so charts can plot them directly. Only the newest
    ``limit`` entries are scored. ``delta`` compares the oldest point in the
    window with the newest; a section missing a score on either side reports
    ``None`` instead of guessing.
    """
    if limit < 1:
        raise ValueError("limit must be >= 1")
    waiver_rows = list(waivers)
    points: list[dict[str, Any]] = []
    section_titles: dict[str, str] = {}
    for entry in entries[:limit]:
        summary = compliance_summary(
            entry.get("report") or {}, framework, waivers=waiver_rows, now=now
        )
        for key, data in summary["sections"].items():
            section_titles[key] = data["section"]
        points.append(
            {
                "report_id": entry.get("report_id", ""),
                "created_at": float(entry.get("created_at") or 0.0),
                "framework": summary["framework"],
                "overall_score": summary["overall_score"],
                "sections": {
                    key: data["score"] for key, data in summary["sections"].items()
                },
            }
        )
    points.reverse()
    if len(points) < 2:
        delta: dict[str, Any] = {"overall": None, "sections": {}}
    else:
        first, last = points[0], points[-1]
        section_keys = sorted(set(first["sections"]) | set(last["sections"]))
        delta = {
            "overall": _score_delta(last["overall_score"], first["overall_score"]),
            "sections": {
                key: _score_delta(last["sections"].get(key), first["sections"].get(key))
                for key in section_keys
            },
        }
    return {
        "framework": points[-1]["framework"] if points else framework,
        "points": points,
        "delta": delta,
        "section_titles": section_titles,
    }

# Auditless

## Agentless Linux security scanner

## Enterprise-Grade Security Assessment Platform for Linux Infrastructure

[![Tests](https://github.com/Greg-2600/auditless/actions/workflows/tests.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/tests.yml)
[![Lint](https://github.com/Greg-2600/auditless/actions/workflows/lint.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/lint.yml)
[![Security](https://github.com/Greg-2600/auditless/actions/workflows/security.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/security.yml)
[![CodeQL](https://github.com/Greg-2600/auditless/actions/workflows/codeql.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/codeql.yml)
[![Docker](https://github.com/Greg-2600/auditless/actions/workflows/docker.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/docker.yml)
[![Scorecard](https://github.com/Greg-2600/auditless/actions/workflows/scorecard.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/scorecard.yml)
[![Release](https://github.com/Greg-2600/auditless/actions/workflows/release.yml/badge.svg)](https://github.com/Greg-2600/auditless/actions/workflows/release.yml)
[![Production Ready](https://img.shields.io/badge/status-production%20ready-success)](https://github.com)
[![Version](https://img.shields.io/badge/version-4.0.1-blue)](https://github.com)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://python.org)
[![Lynis Parity](https://img.shields.io/badge/lynis%20parity-95%25-brightgreen)](https://github.com)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24489259.svg)](https://doi.org/10.5281/zenodo.24489259)

---

## Overview

Auditless is a comprehensive, SSH-based security assessment platform designed for enterprise Linux environments. Delivering **100+ automated security checks** across malware detection, vulnerability assessment, compliance monitoring, database security, filesystem hardening, package management, audit logging, and system health analysis—all without requiring agent installation.

Inspired by industry-standard tools like **Lynis**, this scanner achieves **95%+ feature parity** with enterprise-ready capabilities including **test ID tracking**, **JSON output**, **profile-based configuration**, **hardening index scoring**, and **actionable remediation guidance**.

**Built for Security Professionals** | Engineered for reliability, performance, and actionable intelligence delivery.

### Key Features

- **🔒 Zero-Touch Deployment** — Agentless SSH-based assessment eliminates installation overhead
- **🎯 Advanced Threat Detection** — Identifies reverse shells, crypto miners, rootkits, and sophisticated attacks
- **📊 Comprehensive Coverage** — **100+ security checks** spanning **24 categories** (database, filesystem, NFS, package security, audit)
- **🆔 Test ID System** — Lynis-compatible test identifiers for precise tracking and filtering
- **📈 Hardening Index** — 0-100 scoring with per-category breakdown and quality gates
- **📄 Multiple Output Formats** — Text, Markdown, and **JSON** for automation and integration
- **⚙️ Profile System** — YAML-based configuration for environment-specific scanning
- **⚡ Production Hardened** — Full offline test suite (99%+ coverage), robust error handling, Docker-ready
- **📋 Executive Reporting** — Professional reports with hardening scores and remediation guidance
- **🔧 Extensible Architecture** — Modular design enables rapid custom check development
- **🐳 Container Native** — Full Docker/Kubernetes support for CI/CD integration
- **🏢 Enterprise Features** — Server hardening checks (web, database, mail), compliance validation, MAC system auditing
- **🔄 CI/CD Ready** — Native integration with GitLab CI, GitHub Actions, Jenkins, Azure DevOps

---

> ### 🎉 What's New in v2.0.0
>
> **Lynis Parity Achieved!** This release brings **95%+ feature compatibility** with the industry-standard Lynis security auditing tool:
>
> - **🆔 Test ID System** — Track and filter checks with Lynis-compatible identifiers (`STOR-6310`, `AUTH-9328`)
> - **📄 JSON Output** — Machine-readable reports for CI/CD pipelines and security orchestration platforms
> - **⚙️ Profile System** — YAML configuration for environment-specific scanning (production, dev, compliance)
> - **🔍 Advanced Filtering** — Skip tests by ID/category or run exclusive test subsets
> - **🔗 CI/CD Integration** — Ready-to-use templates for GitLab, GitHub Actions, Jenkins, Azure DevOps
>
> **Fully backward compatible** with v1.x | [See full changelog →](#changelog)

---

## Table of Contents

- [Security Assessment Framework](#security-assessment-framework)
- [Hardening Index](#hardening-index)
- [Comparison with Lynis](#comparison-with-lynis)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Usage](#usage)
- [Security Check Reference](#security-check-reference)
- [Report Formats](#report-formats)
  - [Executive Summary](#executive-summary)
- [Advanced Features](#advanced-features)
  - [Test ID System](#test-id-system)
  - [JSON Output Format](#json-output-format)
  - [Scan Profiles & Configuration](#scan-profiles--configuration-system)
- [Docker Deployment](#docker-deployment)
- [Development Guide](#development-guide)
- [Testing & Quality Assurance](#testing--quality-assurance)
- [Integration Examples](#integration-examples)
  - [CI/CD Pipeline Integration](#cicd-pipeline-integration)
  - [Python Script Integration](#python-script-integration)
- [Troubleshooting](#troubleshooting)
- [Security Considerations](#security-considerations)
- [Requirements](#requirements)
- [Changelog](#changelog)
- [Support](#support)

---

## Security Assessment Framework

### Coverage Matrix

| Security Domain | Checks | Detection Capabilities |
| -------------- | ------ | ---------------------- |
| **System Resources** | 4 | Disk utilization, memory availability, CPU load analysis, process resource consumption |
| **Patch Management** | 2 | Reboot requirements, pending security/standard updates (distribution-aware) |
| **Network Security** | 8 | Firewall status + rich rules (default-deny, loopback, established, logging), suspicious connections, ARP spoofing, DNS tampering, listener→process→package attribution, legacy services |
| **Authentication** | 7 | SSH configuration hardening, password policies, authentication failures, root access, brute-force detection, sudoers auditing, account lockout |
| **User Account Security** | 3 | Active accounts, dormant account detection, recently created account analysis |
| **Malware/Backdoor Detection** | 4 | Reverse shell identification, cryptocurrency mining, hidden file discovery, rootkit indicators |
| **File Integrity** | 3 | SUID binary monitoring, world-writable files, critical binary modification tracking |
| **Process Security** | 3 | Network listener analysis, suspicious process locations, abnormal network behavior |
| **Privilege Escalation** | 3 | Sudo misconfiguration, dangerous capabilities, known exploit vectors |
| **Container/Kernel** | 4 | Container escape detection, runtime socket exposure (Docker/Podman/containerd), kubelet node CIS-lite settings (anonymous-auth, read-only-port, event-qps), kernel module integrity validation |
| **Log Security** | 2 | Log tampering detection, unexpected privilege usage monitoring |
| **Scheduled Tasks** | 2 | Cron job analysis, at job scanning, systemd timer review, allow/deny access control, world-writable job detection |
| **Boot/Kernel Hardening** | 5 | GRUB password protection, kernel security parameters (sysctl), Secure Boot + module signature enforcement, livepatch status (report-only), extended sysctl pass (BPF, userns, forwarding) |
| **System Integrity** | 1 | File integrity monitoring tools (AIDE, Tripwire, OSSEC) detection + database freshness |
| **Package Management** | 1 | GPG verification, repository security, unsigned packages |
| **Logging & Auditing** | 1 | Syslog/rsyslog/journald, auditd status and configuration, logrotate retention directives and log-file permissions, journald persistence/size limits/forwarding |
| **MAC Security** | 1 | SELinux/AppArmor detection, enforcement status, policy validation |
| **Security Tools** | 1 | Fail2ban, ClamAV, IDS/IPS (Snort/Suricata), rootkit scanners |
| **File System** | 1 | Mount options (noexec, nosuid, nodev), /tmp security, partition hardening |
| **Shell Security** | 1 | Umask settings, shell timeout (TMOUT), command history configuration |
| **System Tools** | 1 | Compiler presence on production, development tools audit |
| **Hardware Security** | 2 | USB storage controls, hardware security module checks, USB device authorization (`authorized_default`, USBGuard, UDISKS); stock kernels often report `authorized_default=-1` (default-allow) until a udev rule or USBGuard baseline is applied |
| **Web Server** | 1 | Apache/Nginx configuration, version disclosure, SSL/TLS setup |
| **TLS Certificates** | 1 | Local service certificate expiry (mail, database, web) with configurable warning threshold |
| **Database** | 2 | MySQL/PostgreSQL security, authentication, remote access controls, Redis/Memcached/Elasticsearch bind and auth exposure |
| **Mail Server** | 1 | Postfix/Exim/Sendmail relay protection, TLS configuration |
| **Application Security** | 1 | PHP configuration hardening, exact dangerous-function allowlist, version disclosure, FPM pool user/socket/bind and opcache API restrictions |
| **Name Service** | 1 | DNS resolver configuration, DNSSEC validation, redundancy checks |

**Total: 100+ Security Checks** across **25 domains**

### Platform Capabilities

✅ **Agentless Architecture** — SSH-only remote assessment  
✅ **Threat Intelligence** — Malware, intrusion, and misconfiguration detection  
✅ **Hardening Metrics** — 0-100 scoring system with category-level insights  
✅ **Actionable Intelligence** — Clear recommendations with copy-paste remediation  
✅ **Port Discovery** — TCP connect scanning with service categorization  
✅ **Enterprise Ready** — Comprehensive testing, error handling, production deployment support  
✅ **Optional Deep Scans** — Rootkit detection (rkhunter), package hygiene analysis  
✅ **Flexible Reporting** — Text and Markdown output with hardening index visualization  
✅ **Server Auditing** — Web, database, and mail server security validation  
✅ **Compliance Support** — MAC systems, logging frameworks, package verification

---

## Hardening Index

The **Hardening Index** is a Lynis-inspired 0-100 score that quantifies your system's security posture:

### Scoring Methodology

- **PASS** checks contribute **100%** to category score
- **WARN** checks contribute **50%** to category score  
- **FAIL** checks contribute **0%** to category score
- **UNKNOWN** checks (❓ — tool missing, unprivileged, timed out, or
  crashed) are **excluded from scoring entirely**: not assessed means
  neither rewarded nor punished. Reports always show the unknown count
  beside the index.

Overall index = Weighted average across all categories (assessed checks only)

### Hardening Levels

| Score Range | Level | Interpretation |
| ----------- | ----- | -------------- |
| 90-100 | 🟢 EXCELLENT | Exceptional security posture; minimal vulnerabilities |
| 75-89 | 🟡 GOOD | Strong security baseline; minor improvements recommended |
| 60-74 | 🟠 FAIR | Adequate security; several areas need attention |
| 40-59 | 🔴 POOR | Significant security gaps; immediate action required |
| 0-39 | 🔴🔴 CRITICAL | Severe security deficiencies; urgent remediation needed |

### Report Output Example

```text
HARDENING INDEX: 72/100 🟠 (FAIR)

HARDENING BY CATEGORY
------------------------------------------------
  🔴  45/100  Boot/Kernel              (✅1 ⚠️0 ❌1)
  🔴  50/100  Package Management       (✅0 ⚠️1 ❌0)
  🟠  67/100  Network Security         (✅4 ⚠️2 ❌1)
  🟡  83/100  Authentication           (✅4 ⚠️1 ❌0)
  🟢  95/100  System Resources         (✅3 ⚠️1 ❌0)
```

---

## Comparison with Lynis

This project was inspired by **Lynis** and implements many of its core security auditing principles:

### Feature Parity

| Feature | Auditless Scanner | Lynis |
| ------- | ------------------- | ----- |
| **Agentless SSH-based scanning** | ✅ | ❌ (requires local execution) |
| **Hardening index (0-100)** | ✅ | ✅ |
| **Category-based organization** | ✅ | ✅ |
| **Test ID system** | ✅ | ✅ |
| **JSON output format** | ✅ | ✅ |
| **Profile/configuration system** | ✅ | ✅ |
| **Test filtering/skipping** | ✅ | ✅ |
| **Boot/kernel security checks** | ✅ | ✅ |
| **Package manager security** | ✅ | ✅ |
| **SELinux/AppArmor auditing** | ✅ | ✅ |
| **File integrity tool detection** | ✅ | ✅ |
| **Web/DB/Mail server checks** | ✅ | ✅ |
| **Malware/rootkit detection** | ✅ | ✅ |
| **Detailed logging** | ⚠️ Partial | ✅ |
| **Plugin system** | 🚧 Roadmap | ✅ |
| **Compliance frameworks** | 🚧 Roadmap | ✅ (Enterprise) |
| **Multi-system central reporting** | 🚧 Roadmap | ✅ (Enterprise) |

**Parity Status: ~95%** (core features complete, enterprise features planned)

### Key Differences

**Advantages of Auditless Scanner:**

- **Remote execution** — No agent installation; scan multiple systems from one location
- **Modern Python stack** — Easy to extend and integrate
- **Docker-first** — Native containerization for CI/CD pipelines
- **Markdown reporting** — Beautiful reports for documentation and dashboards

**Advantages of Lynis:**

- **Mature ecosystem** — 15+ years of development, extensive check library
- **Compliance templates** — Pre-built PCI-DSS, HIPAA, ISO27001 checks
- **Enterprise edition** — Centralized dashboard, scheduled scanning, API
- **Broader OS support** — AIX, HP-UX, Solaris, macOS

**Use Cases:**

- **Auditless Scanner**: Remote auditing, CI/CD security gates, container security, fleet scanning
- **Lynis**: Deep local auditing, compliance reporting, enterprise-wide security management

---

## Quick Start

### Quick Installation

```bash
# Clone repository
git clone https://github.com/Greg-2600/auditless.git
cd auditless

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Verify installation
python -m auditless --help
```

### Basic Security Assessment

```bash
# Execute comprehensive security scan
python -m auditless 192.168.1.100 admin password

# Interactive password entry (recommended)
python -m auditless 192.168.1.100 admin - --ask-password

# Generate Markdown report
python -m auditless 192.168.1.100 admin password \
  --format md --output security-report.md

# Non-standard SSH port
python -m auditless 192.168.1.100 admin password --port 2222
```

### Docker Quick Start

```bash
# Build container image
docker build -t auditless .

# Execute scan against remote host
docker run --rm auditless 192.168.1.100 admin password

# Generate persistent report
docker run --rm -v $(pwd):/reports auditless \
  192.168.1.100 admin password --format md --output /reports/scan.md

# Scan localhost from within Docker (use host network mode)
docker run --rm --network host auditless \
  localhost username password

# Alternative: Use host.docker.internal (Docker Desktop on Mac/Windows)
docker run --rm auditless \
  host.docker.internal username password
```

### Web Dashboard & API

A local web UI + documented JSON API built on FastAPI:

```bash
# Serve on http://127.0.0.1:8080
python -m auditless --serve
python -m auditless --serve --serve-port 9000

# In Docker (publish loopback only)
docker run --rm -p 127.0.0.1:8080:8080 auditless --serve
```

- UI at `/`, interactive Swagger docs at `/docs` (ReDoc at `/redoc`,
  machine-readable schema at `/openapi.json`)
- `POST /api/scans` starts a scan (same CLI pipeline — same checks,
  same reports); poll `GET /api/scans/{id}`; `GET .../report?format=md`
  re-renders finished reports (also `html`, `pdf`, `json` and `text`);
  `GET /api/profiles` lists scan profiles
- `GET /api/scans/{id}/events` streams live progress as Server-Sent
  Events (`status` frames until a final `done`/`error`), so the UI can
  update without polling; browser `EventSource` clients pass the bearer
  token as `?token=...` because the API cannot set request headers
- `GET /api/scheduler/status` reports scheduler queue health: next runs,
  lag, recent failures, whether the scheduler worker is busy, and the
  configured maintenance windows plus any currently active one
- `GET /api/search?q=...` searches saved hosts, stored reports, check IDs
  and CVE strings; the UI exposes the same search with `Ctrl+K`/`Cmd+K`
  and returns only safe metadata (matched test IDs, never raw evidence)
- `GET /healthz` stays public and reports service status, version,
  uptime, and in-memory scan queue depth (queued + running jobs)
- `GET /metrics` returns Prometheus text gauges: stored report counts
  (total and by status), hardening index, scan durations, and queue depth
- `docs/OBSERVABILITY.md` includes a ready-to-import Grafana dashboard
  (`examples/grafana/auditless-dashboard.json`) plus ELK/ECS and Splunk
  field mappings for audit records and scan reports
- The dashboard is keyboard- and screen-reader-friendly (skip link,
  header/main landmarks, labelled form controls, focus-visible outlines
  and keyboard-operable heatmap tiles and action links) and adapts to
  narrow screens with a single-column mobile layout
- The SSH password is write-only: in server memory for the run only —
  never stored, logged, or returned by the API. The dashboard binds to
  localhost; do not expose it to untrusted networks without authentication
  and TLS in front.

**API authentication:** set `AUDITLESS_TOKEN` to require a bearer token
on every `/api/*` route (Swagger gets an Authorize button; the UI prompts
once per tab and keeps it in session storage). For teams, mint named
tokens (`POST /api/tokens`, plaintext shown exactly once) with per-token
last-used tracking and revocation; every mutation lands in the hash-chained
operator audit trail (`GET /api/audit`, `GET /api/audit/verify`):

```bash
export AUDITLESS_TOKEN="$(openssl rand -hex 32)"
python -m auditless --serve   # or: AUDITLESS_TOKEN=... docker compose up -d

curl -H "Authorization: Bearer $AUDITLESS_TOKEN" http://127.0.0.1:8080/api/scans
```

Without the variable, the historical behavior applies (loopback-only,
no auth). `/`, `/docs`, `/openapi.json` and `/healthz` stay public;
`/metrics` is guarded like the API routes.

### Operator trust: encrypted secrets, audit trail

SSH private keys and webhook URLs are encrypted at rest with Fernet
(`cryptography`) when `AUDITLESS_MASTER_KEY` is set; without it the
server runs in legacy plaintext mode. Invalid key? The server refuses
to boot rather than guessing:

```bash
export AUDITLESS_MASTER_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
# Migrate an existing plaintext store in place (idempotent):
curl -X POST http://127.0.0.1:8080/api/maintenance/migrate-secrets
# Rotate later: POST current + new key, then restart with the new env value.
```

First-party Python client (`auditless.client.ApiClient`, stdlib only)
talks to the app exclusively through the public API — the test suite
dogfoods it, so anything the client cannot do is not really supported:

```python
from auditless.client import ApiClient

api = ApiClient("http://127.0.0.1:8080")
job = api.start_scan(hostname="web-01", username="root", password="s3cr3t",
                     strict_host_key_checking=True)
done = api.wait_for(job["id"])
print(done["report"]["summary"]["hardening_index"])
print(api.get_report(job["id"], format="md")[:200])
```

### Persistent UI with saved hosts, keys & report diffs

`docker compose up -d` runs the dashboard as a persistent service with
SQLite + SSH keys on a named volume (`auditless-data`):

```bash
docker compose up -d --build
open http://127.0.0.1:8080/   # UI, Swagger at /docs
```

Bind address and port are env-driven (flags win over env, env over
defaults). Bare `--serve` stays on loopback; compose binds all interfaces
*inside* the container while publishing to host loopback only by default.
`AUDITLESS_BIND` sets the host address the port is published on (default
`127.0.0.1`); it is not `AUDITLESS_HOST`, which controls the bind inside
the container:

```bash
# Local: defaults 127.0.0.1:8080, or override per run
AUDITLESS_HOST=0.0.0.0 AUDITLESS_PORT=9000 python -m auditless --serve
python -m auditless --serve --serve-host 127.0.0.1 --serve-port 9000

# Compose: published to host loopback by default
AUDITLESS_PORT=9000 docker compose up -d   # -> http://127.0.0.1:9000/
```

For LAN access, publish on all host interfaces with `AUDITLESS_BIND`:

```bash
AUDITLESS_BIND=0.0.0.0 AUDITLESS_PORT=8188 docker compose up -d
# -> http://<lan-ip>:8188/
```

Or put the same two lines in a `.env` file next to `docker-compose.yml`:

```bash
AUDITLESS_BIND=0.0.0.0
AUDITLESS_PORT=8188
```

`0.0.0.0` exposes the service to every network the host is on (the LAN),
so set `AUDITLESS_TOKEN` and keep the host firewall limited to trusted
networks. The default remains `127.0.0.1` (loopback only).

Binding anywhere off loopback prints a warning: set `AUDITLESS_TOKEN`
(bearer auth on every `/api/*` route) and put TLS in front before
exposing it.

- **Saved hosts** (`/api/hosts` CRUD): register once, scan repeatedly.
  Password hosts still prompt per scan; key hosts authenticate from the
  stored key — passwords are never persisted.
- **Host tags / groups**: hosts accept a `tags` list (`prod`, `staging`,
  `team:payments`, …; normalized lowercase, max 20 per host).
  `GET /api/hosts?tag=prod` filters saved hosts,
  `GET /api/fleet?tag=prod` narrows the fleet table, and
  `GET /api/fleet/groups` returns per-tag rollups (host & scanned counts,
  average/min/max latest hardening index, latest report time, and host
  rows). Tags round-trip through CSV (`;`-separated) and JSON inventory
  import/export, and `ApiClient` exposes `list_hosts(tag=...)`,
  `fleet(tag=...)` and `fleet_groups()`.
- **Bulk inventory** (`POST /api/hosts/import`, `GET /api/hosts/export`):
  paste CSV, TSV, or JSON, or download the saved fleet. Invalid rows are
  reported with their row number and skipped; valid rows still import.
  The same hostname and username updates the saved host. Passwords and
  private keys are rejected and never stored. The Saved hosts card on
  the dashboard does the same import and export.
- **SSH keys** (`PUT /api/hosts/{id}/key`): bytes land 0600 owned by the
  container user, flagged `has_key`, and are never readable back through
  any endpoint. CLI equivalent: `--key-file ~/.ssh/id_ed25519`.
- **Bastion / jump hosts**: set `jump_hostname` (+port/user/auth) on a
  host and scans tunnel through it via direct-tcpip. Jump keys upload
  with `?kind=jump` and live apart from host keys. Bastions need
  `AllowTcpForwarding yes` (as any jump host does); key auth end to end
  is recommended. CLI: `--jump-host`, `--jump-user`, `--jump-port`,
  `--jump-key-file`, `--jump-password`.
- **Reports** (`/api/reports`) persist across restarts; **diff**
  (`/api/diff?from_id=..&to_id=..`) shows fixed/regressed/changed checks.
  The UI compare card filters by host and lets you pick any baseline and
  current report; lists filter by host, status and date; filters sync to URL.
- **Backups** (`POST /api/maintenance/backup`, plus a daily automatic
  snapshot, pruned server-side) protect the SQLite store.

### CIS compliance mapping

Every check carries its Lynis-style test ID at runtime (`CHECK_TEST_IDS`
registry in `auditless/test_ids.py` — attached by decorator, no manual
patching), and each ID maps to controls across eleven frameworks
(`auditless/compliance.py`, best effort with direct/partial levels;
out-of-scope checks are explicitly listed, never silent):

- CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0
- CIS Ubuntu Linux 24.04 LTS Benchmark v1.0.0 (section-level delta)
- CIS Debian Linux 12 / 13 Benchmarks v1.0.0
- CIS Red Hat Enterprise Linux 9 Benchmark v3.0.0
- CIS Rocky Linux 9 / AlmaLinux OS 9 Benchmarks v3.0.1
- PCI-DSS v4.0, SOC 2 CC7 2017, ISO/IEC 27001:2022 Annex A and HIPAA
  Security Rule technical safeguards (overlays: firewall, auth,
  logging, integrity, anomaly detection, availability, configuration and
  vulnerability management)

The ISO/IEC 27001:2022 overlay maps only controls with automated
technical evidence (mostly Annex A.8, plus access, authentication and
records in A.5); organizational, people and physical controls stay
explicit gaps for a human audit.

The PCI-DSS v4.0 overlay maps every shipped check to technical
requirements 1, 2, 4, 5, 6, 7, 8, 9, 10 and 11 or an explicit residual
gap, and exposes a `coverage_statement` through the controls catalog
(shown on the dashboard Compliance coverage card). Requirement 3
(stored account data protection) and requirement 12 (policies,
awareness and third-party governance) remain manual organizational
controls, and requirement 9 covers removable media only.

The HIPAA overlay (`hipaa@2013`) maps checks to the 45 CFR §164.312
technical safeguards: access control, audit controls, integrity,
person/entity authentication and transmission security, at direct or
partial levels. Controls outside 164.312 (emergency access, at-rest
encryption, authenticating ePHI and administrative contingency-plan
safeguards) stay explicit gaps for a human audit.

Rocky Linux 9 and AlmaLinux OS 9 reuse the RHEL 9 control numbering,
so their scores match the RHEL map while the catalog pins each
benchmark's own title and version. Ubuntu 24.04 reuses the 22.04 check
coverage at section level because the v1.0.0 benchmark renumbers many
controls; the titles record its nftables, timesyncd and journald deltas.

Custom frameworks are authored as YAML (sections, controls, test-ID
mappings and explicit unmapped reasons). Validate a file offline before
sharing or contributing it:

```bash
auditless compliance lint examples/compliance/custom-baseline.yaml
```

See [docs/COMPLIANCE_AUTHORING.md](docs/COMPLIANCE_AUTHORING.md) for the
schema and review checklist.

#### Compliance PDF attestation pack

Build an auditor-ready attestation from an archived JSON report offline
(no SSH, store or API calls):

```bash
auditless compliance attestation current.json \
  --framework cis-ubuntu22@v2.0.0 --output attestation.pdf

# Machine-readable form for GRC or ticketing pipelines
auditless compliance attestation current.json --framework hipaa --format json
```

The PDF records the scope (host, OS, kernel and evidence metadata), the
scoring method and limitations, the pinned framework and tool versions,
per-control verdicts with contributing test IDs, extended unmapped checks
with reasons, and SHA-256 hashes of the source report, framework mapping
and control evidence. It is deterministic (no wall-clock timestamp),
paginates long inventories, accepts `-` for stdin, and supports
`--redact hosts,ips,users` (redaction hides identities while keeping the
source report hash).

Auto-detection reads the report's OS string: Debian 13 (`trixie` or
13), then Debian 12, Rocky Linux 9, AlmaLinux OS 9, the RHEL family
(`rhel`, `red hat`, `centos`, `oracle`), then Ubuntu 24.04 (`noble` or
24.04), then older Ubuntu; unknown OS strings score
against Ubuntu 22.04, but the response marks the fallback explicitly
(`detection.matched=false`, `detection.fallback=true`, with a reason)
so an unrecognised distro is never silently presented as a match. Pass
an explicit framework id to override detection.

```bash
# Versioned catalog: framework ids, refs, pinned versions, and mapping counts
curl http://127.0.0.1:8080/api/compliance/v1/frameworks
# Versioned control catalog for one benchmark (id or pinned id@version)
curl "http://127.0.0.1:8080/api/compliance/v1/controls?framework=cis-ubuntu22"
curl "http://127.0.0.1:8080/api/compliance/v1/controls?framework=cis-ubuntu22@v2.0.0"
```

Every catalog entry carries a version-qualified `ref` (`id@version`).
Passing a ref to any scoring route pins that exact benchmark, so a later
mapping refresh cannot silently rescore historical results; a mismatched
version is rejected with `400`. Entries also expose `deprecated` and
`superseded_by`, which stay `false`/`null` until a benchmark is retired.
Deprecated mappings remain selectable for historical rescoring, but
clients can warn and point at the replacement instead of removing data.

The `/api/compliance/v1/...` namespace is the stable contract for
machine consumers: `GET /v1/frameworks` returns pinned benchmark ids,
refs and versions, `GET /v1/controls` returns the test-ID mapping, and
`GET /v1/hosts/{id}` scores a host's latest report. The legacy
unversioned routes remain as aliases for backward compatibility.

The dashboard's **Compliance coverage** card lists the mapped test-ID
count and the reason every extended (non-CIS) check is unmapped for the
selected framework, so coverage gaps stay visible instead of silent. The
**Compliance trend** card selects a saved host and scores its recent
completed reports, showing the overall score over time plus per-section
deltas between the oldest and newest report in the window (unknown scores
stay blank instead of inventing a change).

- `GET /api/compliance/v1/hosts/{id}/trend?framework=auto&limit=20`
  returns oldest-first score points (`report_id`, `created_at`,
  `overall_score`, per-section scores), an `overall` and per-section
  `delta`, and section titles for rendering. The unversioned alias is
  `GET /api/hosts/{id}/compliance/trend`.
- `GET /api/compliance/v1/hosts/{id}/evidence?framework=auto&redact=ips,users`
  exports the evidence behind each control verdict: every contributing test
  ID, its status, and the human-readable detail that proved it. `redact`
  accepts the same kinds as the CLI `--redact` flag, so shared evidence can
  omit IP addresses and usernames.
- `GET /api/hosts/{id}/compliance?framework=auto` scores the host's
  latest report (auto-detects the distro from the report, `auto` is the
  default; pass an explicit id to override): per-control verdicts
  (worst contributing check wins), per-section scores, a 0–100 overall
  score, coverage (mapped vs total), and the non-CIS "extended" checks.
  The UI renders it with a framework picker.
- Failed and warning controls carry a `remediations` list with each
  matching fix's id, title, risk badges and approval requirement (using
  the same test-ID/item matching as proposals). The host compliance
  payload includes its `report_id`, and the dashboard's control table
  links each failing control straight into that report's propose/approve
  fix flow; the per-control evidence export includes the same links.

#### Compliance waivers (risk acceptance)

A waiver risk-accepts one control on one host for a bounded time with a
named approver. Create/list/revoke through the stable v1 namespace:

```bash
# Risk-accept control 5.2 until an epoch timestamp (must be in the future)
curl -X POST http://127.0.0.1:8080/api/compliance/v1/hosts/<host_id>/waivers \
  -H 'Content-Type: application/json' \
  -d '{"framework":"cis-ubuntu22","control":"5.2","reason":"Compensating control","approver":"security-lead","expires_at":1798761600}'

# All waivers (or active_only=true) for a host, optionally by framework
curl "http://127.0.0.1:8080/api/compliance/v1/hosts/<host_id>/waivers?framework=cis-ubuntu22&active_only=true"

# Revoke immediately
curl -X DELETE http://127.0.0.1:8080/api/compliance/v1/waivers/<waiver_id>
```

The same operations are available as `ApiClient.list_compliance_waivers`,
`create_compliance_waiver` and `revoke_compliance_waiver`, and on the
dashboard's **Compliance waivers** card. Active, unexpired waivers leave the
control's original verdict visible (`waived: true`, with approver and expiry)
but exclude it from section and overall score denominators, so the score is
not silently inflated; `waivers_applied` lists what was excluded. Expired or
revoked waivers stop applying automatically, and creation/revocation write
audit-trail records containing the waiver id, control, framework, approver
and expiry. Frameworks must be explicit (`auto` is rejected) and a host may
hold only one active waiver per framework control.

### Guided remediation (propose → approve → verify)

Failed checks map to reviewable fix scripts (`auditless/remediations.py`).
Nothing executes without explicit approval, and every apply triggers a
verification rescan that proves the flip:

```bash
# Dry-run proposals for a stored report (scripts shown, nothing runs)
curl -X POST http://127.0.0.1:8080/api/reports/<id>/remediations

# Approve one (password is write-only; key hosts may omit it)
curl -X POST http://127.0.0.1:8080/api/remediations/<proposal>/apply \
  -H 'Content-Type: application/json' \
  -d '{"host_id": "<host>", "password": "..."}'
# -> per-command results + verification_job_id; poll it, then diff.
```

The UI "fix" link on any saved report shows proposals with risk badges,
a Preview diff button (read-only file fetch over SSH showing the unified
diff the fix would make) and an Approve & apply button with live results.
The preview route is `POST /api/remediations/{proposal_id}/preview`
(`ApiClient.preview_remediation`); it never runs preflight or fix commands.
Before an approved fix runs, the pre-fix contents of its preview target
files are snapshotted over SSH (if the backup fails, no fix command runs).
`POST /api/remediations/{proposal_id}/rollback`
(`ApiClient.rollback_remediation`) restores those files (or removes files
that did not exist) as root, then starts a verification rescan; the UI
offers a **Rollback fix** button after apply. Rollback snapshots live with
the in-memory proposal, like approvals.
The badge taxonomy is
`safe` (file writes), `service` (reloads a service), `reboot`,
`data-loss-risk` and `irreversible`; an entry may carry secondary
`risk_badges`. Per-badge approval policy keeps `safe`/`service` on
operator approval, while `reboot`, `data-loss-risk` and `irreversible`
escalate to typed confirmation and are refused by non-interactive
Ansible/Puppet/Chef exports (the shell export prompts instead). Before
any fix command runs,
read-only preflight probes check free disk space (50 MB minimum) and,
for service fixes, that `sshd` exists and its current config passes
`sshd -t`; a failed probe returns `409` and leaves the host untouched.
Every shipped fix script is also executed twice against a sandboxed
temporary root in the offline suite, so re-applying it is proven to be a
no-op per remediation. Operators add fixes by appending a `Remediation`
entry (see `docs/REMEDIATION_AUTHORING.md`).

The dashboard **Remediation metrics** card and
`GET /api/remediation/metrics` aggregate the latest 1000 audit records:
proposals, approvals, applies, preflight failures, verification scans
completed or failed, pending verifications, per-fix success rate
(successful verification scans / terminal verification scans), and MTTR
(mean seconds from `remediation.apply` to a successful verification
scan). Metrics are grouped by remediation id with their mapped test IDs
and all catalog fixes are listed even at zero activity.

Per-host outcomes are available from the **Remediation history** card or
`GET /api/hosts/{host}/remediation-history`: each proposal reports what
ran, who proposed/approved/applied it, when, whether preflight failed or
verification is pending/verified/failed, and the hardening index before
and after (with delta). History is reconstructed from the audit trail and
survives restarts; actors are the authenticated API token names.

- Data lives in `$AUDITLESS_DATA_DIR` (`./data` locally, `/app/data` in
  the container).

For air-gapped hosts, export the same reviewable commands as a POSIX
shell script and carry it to the target. Nothing runs at export time;
review the sections, then run as root:

```bash
# Discover fixes, then export all (or selected) scripts
auditless fix list --format json
auditless fix export --id ssh-password-auth --id usb-storage --output fixes.sh
auditless fix export --format sh
# On the offline host
sudo sh fixes.sh

# Or carry the same fixes into configuration management
auditless fix export --format ansible --output fixes-playbook.yml
auditless fix export --format puppet --output fixes.pp
auditless fix export --format chef --output fixes.rb
```

Use `auditless fix list [--format json]` to discover catalog ids, risk,
services, test IDs and preconditions without exporting scripts. Shell
export lines keep `sudo -S` and the same preflight guard as an approved
apply. Ansible (`become: true`), Puppet and Chef exports run as root,
drop the interactive `sudo -S` prefix, keep the preflight guards, and
refuse dangerous fixes because they need the shell export's typed
confirmation.

### Unattended schedules, trends & drift alerts

The serving process runs a 30s scheduler loop (`--no-scheduler` opts
out). Schedules are cron expressions per saved host with a notification
policy (`regression` | `threshold` | `always` | `never` | `digest`):

```bash
# Equivalent API calls (ApiClient shown)
api.create_schedule(host_id, "nightly", "0 3 * * *",
                    webhook_url="https://hooks.example.com/abc",
                    notify_on="regression")
api.create_schedule(host_id, "watch", "*/30 * * * *",
                    notify_on="threshold", min_index=70)
```

- Each run persists exactly like a manual scan, then diffs against the
  host's previous completed report. Regressions (or sub-threshold
  scores, or every run) POST a JSON payload to the webhook. Webhook URLs
  are write-only: stored server-side, flagged `has_webhook`, never
  returned or logged.
- `digest` replaces per-run pages with one `scan.digest` summary at most
  once every 24 hours per schedule. The payload covers the host's runs
  in that window (completed/failed counts, latest/min/max/average
  hardening index, plus the latest fixed/regressed checks); the delivery
  marker lives in the audit trail so a restart does not resend it.
- Webhook URLs are adapted automatically: Slack incoming webhooks get
  `{"text": ...}`, Microsoft Teams gets a MessageCard, and PagerDuty
  Events API v2 gets a trigger with a stable dedup key. Any other URL
  keeps the raw Auditless JSON. See
  [docs/NOTIFIERS.md](docs/NOTIFIERS.md) for setup details.
- Each schedule's `next_run` carries a stable per-schedule jitter of up
  to 30 seconds, so many hosts on the same cron do not all start at
  once. The overlap guard still skips a schedule that is already
  running; a later tick never stacks a second copy.
- **Maintenance windows** suppress webhook alerts while planned work is
  in progress without skipping the scan or losing its report. Set UTC
  windows in `AUDITLESS_MAINTENANCE_WINDOWS` as semicolon-separated
  `DAYS HH:MM-HH:MM` entries, for example
  `sat,sun 02:00-05:00;mon-fri 23:00-00:30` (`daily`/`*` covers every
  day; overnight windows include the next day's early minutes). Each
  suppressed alert is recorded in the audit trail as `alert.suppressed`
  with its schedule, report id and matching window; invalid config is
  ignored (alerts still send) and reported by `/api/scheduler/status`.
- **Trends** (`GET /api/hosts/{id}/trend`) return chronological hardening
  scores for charting; the UI draws per-host SVG sparklines.
- **Range scan** (`POST /api/scans/range`) probes a network for hosts with
  the SSH port open, then runs one scan per reachable host with bounded
  concurrency. The New scan card has a *Network range* field for this.
  Accepts CIDR (`192.168.1.0/24`), hyphen (`192.168.1.10-20`) or a single
  IP; ranges are capped at 256 addresses by default. The response lists
  the launched `jobs` — poll each via `GET /api/scans/{id}`. Discovered
  hosts are not registered as saved hosts.
- **Fleet** (`GET /api/fleet`) returns one row per host with its latest
  index, report id, and report count — the UI fleet table.
- **Fleet scan queue** (`POST /api/fleet/scan`) runs at most
  `max_concurrent` jobs at once and queues the rest. Accepts `priority`
  (0–10, higher first) and optional `host_priorities` overrides for the
  batch; ties keep request order. `GET /api/fleet/queue` lists running
  jobs first, then queued jobs in priority order, and
  `POST /api/scans/{id}/cancel` cancels queued jobs immediately or
  requests cancellation of a running scan (its result is discarded, the
  job becomes `canceled`, and `409` is returned for finished jobs). Both
  are exposed as `ApiClient.fleet_scan`, `fleet_queue` and `cancel_scan`.
- **Heatmap** (`GET /api/fleet/heatmap?mode=host|issue`) returns grouped
  treemap data: host tiles sized by finding weight and coloured by
  hardening index, or issue tiles sized by affected hosts and coloured by
  worst status. The dashboard renders both modes with a toggle. Only
  labels and counts are returned — raw check details never leave the API.

For onboarding a set of hosts and sequencing fleet work, see
`ops/README.md` and the generic `docs/FLEET_PLAYBOOK.md`. Both use only the
documented API; keep real inventories and credentials local.

Development gates run on every commit via pre-commit (black, ruff,
pylint 10.00/10, mypy, bandit HIGH-only, full pytest suite) and mirror
in CI:

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pip install pre-commit && .venv/bin/pre-commit install
.venv/bin/pre-commit run --all-files
```

**Important Note for Scanning Localhost:**
When running the scanner in a Docker container to audit the **host machine itself** (localhost), you must use one of these approaches:

- **Linux:** Use `--network host` flag and target `localhost` or `127.0.0.1`
- **Mac/Windows (Docker Desktop):** Use the special hostname `host.docker.internal`

Without these configurations, the container cannot reach the host's SSH service due to Docker's network isolation.

---

## Installation

### From Source

**Requirements:** Python 3.11+, SSH client

```bash
# Clone repository
git clone https://github.com/Greg-2600/auditless.git
cd auditless

# Create isolated environment
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1

# Install runtime dependencies
pip install -r requirements.txt

# Install development tools (optional)
pip install -r requirements-dev.txt

# Validate installation
python -m auditless --help
```

### Docker Installation

**Requirements:** Docker 20.10+, docker-compose 2.0+ (optional)

```bash
# Build production image
docker build -t auditless:latest .

# Build with specific version tag
docker build -t auditless:1.0.0 .

# Verify build
docker run --rm auditless --help
```

### Docker Compose

```yaml
# docker-compose.yml
version: '3.8'

services:
  auditless:
    build: .
    image: auditless:latest
    environment:
      - PYTHONUNBUFFERED=1
    volumes:
      - ./reports:/app/reports
```

```bash
# Execute via Compose
docker-compose run --rm auditless host user password
```

---

## Usage

### Command-Line Interface

```bash
python -m auditless <hostname> <username> <password> [options]
```

> **Entry points:** the `auditless` console script and
> `python -m auditless`. Both run the same CLI.

#### Required Arguments

| Argument | Description |
| -------- | ----------- |
| `hostname` | Target Linux host (IP address or FQDN) |
| `username` | SSH authentication username |
| `password` | SSH authentication password (use `-` with `--ask-password` for interactive) |

#### Optional Arguments

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--port PORT` | 22 | SSH service port |
| `--timeout SECONDS` | 5.0 | SSH connection timeout |
| `--retries N` | 0 | Retry transient SSH failures with backoff (auth fails fast; 0 disables) |
| `--no-cache` | — | Disable the command-output cache for this scan |
| `--max-output-bytes N` | 1048576 | Cap retained bytes per remote command output (≤0 disables) |
| `--only-tests IDS` | — | Comma-separated test IDs to run exclusively (intersects profile) |
| `--skip-tests IDS` | — | Comma-separated test IDs to skip (adds to profile) |
| `--command-timeout SECONDS` | 60.0 | Per-command execution timeout |
| `--jobs N` | 4 | Concurrent check workers per host (1=sequential, max 32) |
| `--check-timeout SECONDS` | 120.0 | Per-check ceiling for the parallel runner (WARN placeholder on expiry; ≤0 disables) |
| `--deadline SECONDS` | 0 (off) | Global scan deadline; renders a partial report with completed checks on expiry |
| `--reuse-session` | — | Reuse pooled SSH sessions across scans in this process |
| `--format {text\|md\|json\|html\|pdf\|sarif\|junit}` | text | Output format |
| `--output PATH` | stdout | Report file destination |
| `--fail-on-fail` | — | Exit 1 when any FAIL finding is reported |
| `--fail-on-warn` | — | Exit 1 when any WARN or FAIL finding is reported |
| `--fail-on-unknown` | — | Exit 1 when any UNKNOWN or FAIL finding is reported |
| `--watch SECONDS` | — | Rescan on interval with live dashboard (Ctrl-C) |
| `--scan-ports PORTS` | 24 common ports | Comma-separated ports to probe |
| `--profile PATH` | — | Load scan profile from YAML file (test filtering) |
| `--ask-password` | — | Interactive password prompt |
| `--enable-rootkit-scan` | — | Execute rkhunter if available on target |
| `--check-package-hygiene` | — | Analyze orphaned/unused packages |

#### Watch Mode

Rescan a host on an interval and keep a compact terminal dashboard in view.
Each cycle renders the hardening index, delta against the previous cycle,
check counts, top risks ranked by severity x exposure, and next actions:

```bash
# Rescan every 60 seconds until Ctrl-C; keep the latest JSON snapshot
auditless 192.168.1.100 admin - --ask-password --watch 60 \
  --output latest-report.json
```

The password is prompted once, not on every cycle. Failed cycles show the
error and retry on the next interval; the next successful frame still shows
the delta against the last successful scan. `--watch` cannot be combined
with `--serve`.

#### Shell Completions

Generate tab completion for every CLI flag and test ID (bash, zsh, or fish):

```bash
# bash
auditless completions bash > ~/.local/share/bash-completion/completions/auditless

# zsh (place the file in a directory on your $fpath)
auditless completions zsh > ~/.zsh/completions/_auditless

# fish
auditless completions fish > ~/.config/fish/completions/auditless.fish
```

Completions are generated from the live argument parser and the canonical
test-ID registry, so new flags and checks are picked up automatically.
In bash, `--only-tests` and `--skip-tests` complete comma-separated test IDs.

#### Check Inventory

List every built-in check with its test ID, category, strongest possible
verdict and remediation links; filter with `--category`/`--severity`.
The command is offline and needs no SSH connection or target host:

```bash
auditless checks list
auditless checks list --format json
auditless checks list --category SSH --severity warn --format json
auditless checks show SSH-7408
```

`checks show` prints one check's description, category, verdict and
remediation links; unknown IDs exit non-zero with a pointer to `checks list`.
A custom Pylint checker (`auditless/pylint_check_authoring.py`, loaded by
`.pylintrc`) keeps every `check_*` function aligned with a literal category,
a test ID and a remediation hint (see `docs/CHECK_AUTHORING.md`).

```json
[
  {
    "test_id": "SSH-7408", "check": "check_ssh_config",
    "title": "SSH config", "description": "SSH config", "category": "SSH",
    "severity": "warn",
    "remediations": [
      {
        "id": "ssh-password-auth",
        "title": "Disable SSH password authentication", "risk": "service",
        "docs_url": "https://github.com/Greg-2600/auditless/blob/main/docs/REMEDIATION_COVERAGE.md"
      },
      {
        "id": "ssh-root-login", "title": "Disable SSH root login",
        "risk": "service",
        "docs_url": "https://github.com/Greg-2600/auditless/blob/main/docs/REMEDIATION_COVERAGE.md"
      }
    ]
  }]
```

Severity is the strongest verdict a check can return (`fail` when it has a
FAIL path, otherwise `warn`); `remediations` lists only fixes whose catalog
entry targets that test ID. The catalog is derived from the live registry,
check source and remediation table, so it cannot drift from what a scan
actually runs.

### Usage Examples

#### Standard Security Assessment

```bash
# Basic host scan with text output
python -m auditless server.example.com admin password

# Comprehensive scan with all optional checks
python -m auditless server.example.com admin password \
  --enable-rootkit-scan \
  --check-package-hygiene \
  --format md \
  --output comprehensive-report.md
```

#### Secure Credential Handling

```bash
# Interactive password prompt (recommended)
python -m auditless server.example.com admin - --ask-password

# Read password from file
python -m auditless server.example.com admin $(cat /secure/password)

# Environment variable
export SSH_PASS=$(vault read -field=password secret/ssh/admin)
python -m auditless server.example.com admin "$SSH_PASS"
```

> **Sudo preflight:** when a password is given, the scanner verifies
> `sudo` up front and aborts with a clear error if it fails — no
> silent per-check degradation, and nothing ever blocks on a password
> prompt mid-scan (all remote sudo uses non-interactive `-S`). Omit
> the password for an unprivileged assessment.

#### SSH Host Key Management

Strict host-key checking is **on by default**: unknown host keys fail
the scan instead of being silently trusted (MITM protection).

```bash
# Trust a host once (verify the fingerprint out of band first!)
ssh-keyscan -p 22 server.example.com >> ~/.ssh/known_hosts

# The failure tells you exactly what to run:
#   SSH host key for 'server.example.com:22' not found in known_hosts
#   (strict checking is on by default). To trust this host ...
```

Notes:

- The scanner reads the standard OpenSSH `~/.ssh/known_hosts` of the
  user running the scan (or the dashboard process for API scans).
- In Docker, mount a persistent file so trust survives restarts:
  `-v ~/.ssh/known_hosts:/home/appuser/.ssh/known_hosts:ro`.
- Fleet onboarding: collect `ssh-keyscan` output per host, review
  fingerprints against your CMDB, then distribute one known_hosts file.
- Labs only: `--no-strict-host-key-checking` restores auto-add (the
  API equivalent is `"strict_host_key_checking": false`). Never use it
  for production targets.

#### JSON Output for Automation

```bash
# Generate JSON report for CI/CD integration
python -m auditless server.example.com admin password \
  --format json \
  --output security-scan.json

# Parse JSON results with jq
python -m auditless server.example.com admin password --format json | \
  jq '.summary.hardening_index'

# Fail CI/CD if hardening index below threshold
SCORE=$(python -m auditless $TARGET $USER $PASS --format json | \
  jq -r '.summary.hardening_index')
if [ $SCORE -lt 70 ]; then
  echo "❌ Security score $SCORE below threshold 70"
  exit 1
fi
```

Gate on finding status without parsing JSON with the exit-policy flags.
A completed scan exits 0 by default; once any `--fail-on-*` flag is used,
FAIL findings always trigger exit 1, and each flag adds its status:

```bash
# Fail on FAIL only
python -m auditless $TARGET $USER $PASS --fail-on-fail

# Fail on WARN and FAIL
python -m auditless $TARGET $USER $PASS --fail-on-warn

# Fail on UNKNOWN and FAIL (not assessed is treated as a pipeline miss)
python -m auditless $TARGET $USER $PASS --fail-on-unknown
```

Exit statuses are 1 for policy violations and 2 for SSH/usage errors.

#### Profile-Based Scanning

```bash
# Create a scan profile
mkdir -p ~/.config/auditless/profiles
cat > ~/.config/auditless/profiles/production.yaml << 'EOF'
name: "Production Server Scan"
description: "Optimized for production servers"
skip_categories:
  - "System Tools"  # No compilers on production
skip_tests:
  - "USB-1000"      # No USB devices
  - "CONT-8104"     # Not using containers
timeout: 10
command_timeout: 90
EOF

# Run with profile
python -m auditless server.example.com admin password \
  --profile ~/.config/auditless/profiles/production.yaml \
  --format json

# Combine profile with custom options
python -m auditless server.example.com admin password \
  --profile ~/.config/auditless/profiles/quick-scan.yaml \
  --format md \
  --output /reports/scan-$(date +%Y%m%d).md
```

Validate a profile before scanning (unknown settings, value types,
and unknown test IDs with did-you-mean suggestions):

```bash
auditless profile lint ~/.config/auditless/profiles/production.yaml
# profile OK: .../production.yaml   (exit 0)
# error: unknown test ID 'STOR-631' ... (did you mean: STOR-6310?)  (exit 1)
```

CLI flags layer over profiles without editing YAML (`--only-tests`
intersects profile `only_tests`, `--skip-tests` adds to `skip_tests`):

```bash
python -m auditless server.example.com admin password \
  --only-tests STOR-6310,AUTH-9328
python -m auditless server.example.com admin password \
  --profile quick-scan.yaml --skip-tests USB-1000
```

#### Custom Port Scanning

With no `--scan-ports`, Auditless probes 24 common service ports
concurrently: 21 (FTP), 22 (SSH), 23 (Telnet), 25 (SMTP), 53 (DNS),
80 (HTTP), 110 (POP3), 111 (rpcbind), 139/445 (SMB), 143 (IMAP),
443 (HTTPS), 993 (IMAPS), 995 (POP3S), 2049 (NFS), 3306 (MySQL),
3389 (RDP), 5432 (PostgreSQL), 5900 (VNC), 6379 (Redis),
8080/8443 (HTTP alternate), 9200 (Elasticsearch), 27017 (MongoDB).

```bash
# Scan specific service ports
python -m auditless server.example.com admin password \
  --scan-ports 22,80,443,3306,5432,6379,8080,9000

# Scan extended port range
python -m auditless server.example.com admin password \
  --scan-ports 22,80,443,8000-8100,9000-9100
```

#### Non-Standard Configuration

```bash
# Alternative SSH port with extended timeout
python -m auditless server.example.com admin password \
  --port 2222 \
  --timeout 30 \
  --command-timeout 120

# High-latency network optimization
python -m auditless remote.example.com admin password \
  --timeout 60 \
  --command-timeout 180
```

---

## Security Check Reference

### Critical Threat Detection

| Check | Detection Method | Indicators | Severity |
| ---- | --------------- | --------- | -------- |
| **Reverse Shells** | Process pattern matching | `bash -i`, `/dev/tcp/`, `nc -e`, `socat EXEC` | FAIL |
| **Cryptocurrency Mining** | Process and network analysis | xmrig, minerd, pool connections (ports 3333, 4444, 5555) | FAIL |
| **Suspicious Connections** | TCP connection filtering | External connections excluding RFC1918, localhost | WARN/FAIL |
| **ARP Spoofing** | ARP table analysis | Duplicate MAC addresses across IPs | FAIL |
| **DNS Tampering** | Resolver configuration | Unexpected nameservers in `/etc/resolv.conf` | FAIL |
| **Hidden System Files** | Filesystem analysis | Dotfiles in /tmp, /var/tmp, /usr/bin, /etc | FAIL |
| **Log Manipulation** | Log volume analysis | Empty/truncated auth.log, syslog | FAIL |
| **Binary Trojans** | Modification time tracking | Recent changes to `/bin/bash`, `/usr/bin/sudo`, `/usr/bin/ssh` | FAIL |
| **Rootkit Indicators** | Optional rkhunter scan | Kernel module anomalies, hidden processes, suspicious ports | FAIL |

### Vulnerability Assessment

| Check | Identifies | Detection Logic | Severity |
| ----- | --------- | --------------- | -------- |
| **Privilege Escalation Vectors** | NOPASSWD sudo, dangerous capabilities, CVE-vulnerable sudo | Parse `/etc/sudoers`, check capabilities, version matching | FAIL if 2+ vectors |
| **Weak Password Policy** | Missing/insufficient PAM configuration | Validate pam_pwquality, pam_cracklib presence | FAIL if absent |
| **Container Escape Risks** | Privileged containers, `--privileged` flag | Check cgroup membership, mount points | FAIL if privileged |
| **World-Writable Files** | Insecure permissions in system paths | Find 777 permissions in `/bin`, `/sbin`, `/usr/bin` | WARN/FAIL |
| **Kernel Module Integrity** | Unsigned/suspicious modules | Modules outside `/lib/modules/<kernel>` | FAIL |
| **Excessive SUID Binaries** | Unusual SUID file count | Count vs. baseline (>25 triggers warning) | WARN |
| **Deleted File Handles** | Processes holding deleted executables | `lsof` analysis for `(deleted)` entries | WARN |

### System Health Monitoring

| Check | Metric | Thresholds | Action |
| ----- | ------ | ---------- | ------ |
| **Disk Usage** | Root filesystem capacity | WARN: 80%, FAIL: 90% | Cleanup recommendations |
| **Memory Availability** | Available RAM | WARN: <20%, FAIL: <10% | Process termination suggestions |
| **System Load** | 1m, 5m, 15m load averages | WARN: >4.0, FAIL: >8.0 | Top CPU consumers |
| **Process Resources** | Per-process CPU/memory | Flag >80% consumption | Kill/nice recommendations |
| **Pending Updates** | Security vs. standard patches | FAIL: security updates, WARN: >10 standard | `apt-get upgrade` / `yum update` |
| **Network Listeners** | Public service exposure | Categorize SSH, HTTP, DB, DNS, other | Firewall rule suggestions |
| **SSH Hardening** | Configuration analysis | PasswordAuth, PermitRootLogin, Port 22 | sshd_config modifications |
| **Firewall Status** | ufw/firewalld/iptables | WARN: inactive | Enable firewall commands |
| **Time Synchronization** | NTP/chrony status, NTS sources, clock skew | WARN: not synchronized, no NTS sources, or skew >1s | chrony/systemd-timesyncd setup |
| **Local Service Certificates** | Postfix/Dovecot/PostgreSQL/MySQL/Nginx/Apache cert expiry | WARN: expires within 30 days; FAIL: already expired | Renew certificates and automate rotation |

### Account Security

| Check | Detects | Logic | Remediation |
| ----- | ------- | ----- | ----------- |
| **Root Accounts** | Multiple UID 0 accounts | Parse `/etc/passwd` for UID=0 | Remove unauthorized root accounts |
| **Stale Accounts** | Inactive users (>90 days) | Check lastlog output | Lock/disable dormant accounts |
| **Recent Account Creation** | Accounts created <30 days | Modification time of `/etc/passwd` entries | Verify legitimacy, check home directories |
| **Authentication Failures** | Failed SSH logins (24h) | Parse auth.log for "Failed password" | Deploy fail2ban |
| **Root Logins** | Recent root SSH sessions | `last root` analysis | Enforce sudo-only access |

---

## Report Formats

### Text Format

```text
================================================================================
LINUX HOST HEALTH REPORT: PRODUCTION-WEB-01
================================================================================
Generated: 2026-01-08 15:30:42 UTC

SYSTEM INFORMATION
--------------------------------------------------------------------------------
  Hostname:      production-web-01.example.com
  OS:            Ubuntu 22.04.3 LTS
  Kernel:        5.15.0-89-generic
  Uptime:        up 47 days, 6 hours, 23 minutes
  Logged-in:     greg, admin # users=2

SUMMARY
--------------------------------------------------------------------------------
  Total Checks:  36
  ✅ Passed:     24
  ⚠️  Warnings:   10
  ❌ Failed:     2
  Open Ports:    5 -> 22, 80, 443, 3306, 6379

HEALTH CHECKS
--------------------------------------------------------------------------------
[FAIL] Pending updates         | Patching
    Details: 8 packages pending (3 security-critical)
    Action:  Apply security patches immediately: sudo apt-get update && sudo apt-get upgrade

[FAIL] Suspicious connections  | Network Security
    Details: 47 external TCP connections detected
    Action:  Review with 'ss -tnp state established | grep -v 127.0.0.1'

[WARN] SSH Config              | Authentication
    Details: Password authentication enabled, root login permitted
    Action:  Set 'PasswordAuthentication no' and 'PermitRootLogin no' in /etc/ssh/sshd_config

[WARN] Firewall                | Network
    Details: ufw inactive
    Action:  Enable firewall: sudo ufw enable && sudo ufw allow 22/tcp

[PASS] Memory                  | System Resources
    Details: 42% available (16GB of 38GB)
    Action:  No action required

[PASS] Crypto mining           | Malware/Backdoors
    Details: No cryptocurrency mining activity detected
    Action:  Continue monitoring
```

### Markdown Format

Professional GitHub-compatible format with:

- ✅ Status icons (✅ PASS, ⚠️ WARN, ❌ FAIL)
- 📊 Sortable tables (fail → warn → pass grouping)
- 📋 Collapsible detailed sections
- 💻 Syntax-highlighted code blocks
- 🔗 Cross-referenced remediation steps

```markdown
# Linux Host Health Report: production-web-01

Generated: 2026-01-08 15:30:42 UTC

## System
- Hostname: production-web-01.example.com
- OS: Ubuntu 22.04.3 LTS
- Kernel: 5.15.0-89-generic
- Uptime: up 47 days, 6 hours, 23 minutes
- Logged-in users: greg, admin # users=2

## Summary
- Checks: 36 (✅ 24 / ⚠️ 10 / ❌ 2 / ❓ 0 unknown, excluded from index)
- Open ports (scanned): 5 -> 22, 80, 443, 3306, 6379

## Checklist
| Status | Item | Details | Recommendation | Category |
| --- | --- | --- | --- | --- |
| ❌ FAIL | Pending updates | 8 packages (3 security) | Apply patches: sudo apt-get upgrade | Patching |
| ❌ FAIL | Suspicious connections | 47 external connections | Review: ss -tnp state established | Network Security |
| ⚠️ WARN | SSH Config | Password auth enabled | Set PasswordAuthentication no | Authentication |
| ⚠️ WARN | Firewall | ufw inactive | Enable: sudo ufw enable | Network |
| ✅ PASS | Memory | 42% available | No action | System Resources |
| ✅ PASS | Crypto mining | No activity detected | Continue monitoring | Malware/Backdoors |
```

### PDF Format

`--format pdf` renders the same report data as the HTML output into a
printable PDF without adding a runtime dependency: the generator writes a
plain PDF 1.4 document with the built-in Helvetica and Courier fonts, wraps
long findings, and paginates large check lists. It is deterministic for a
given report payload and works on air-gapped hosts. All `--redact` kinds are
applied before the PDF is written. Stored reports can be re-rendered with
`GET /api/reports/{id}/report?format=pdf` (HTML is available through the
same route).

### JSON Format

Machine-readable structured output for automation and tool integration:

```json
{
  "scan_info": {
    "generated_at": "2026-01-10T15:30:00Z",
    "scanner": "Auditless Security Scanner",
    "version": "1.0.0"
  },
  "system": {
    "hostname": "production-web-01",
    "os": "Ubuntu 22.04 LTS",
    "kernel": "5.15.0-89-generic",
    "uptime": "up 47 days",
    "logged_in_users": ["greg", "admin"]
  },
  "summary": {
    "total_checks": 53,
    "passed": 40,
    "warned": 10,
    "failed": 3,
    "unknown": 0,
    "hardening_index": 82,
    "hardening_level": "GOOD"
  },
  "hardening_by_category": {
    "Storage": {
      "index": 100,
      "level": "EXCELLENT",
      "passed": 1,
      "warned": 0,
      "failed": 0,
      "total": 1
    },
    "Authentication": {
      "index": 75,
      "level": "GOOD",
      "passed": 3,
      "warned": 1,
      "failed": 1,
      "total": 5
    }
  },
  "checks": [
    {
      "test_id": "STOR-6310",
      "category": "Storage",
      "item": "Disk usage",
      "status": "pass",
      "details": "Disk is 45% full",
      "recommendation": "No action"
    },
    {
      "test_id": "AUTH-9328",
      "category": "Authentication",
      "item": "SSH configuration",
      "status": "fail",
      "details": "PermitRootLogin enabled",
      "recommendation": "Set PermitRootLogin no in /etc/ssh/sshd_config"
    }
  ],
  "ports": {
    "scanned": 7,
    "open": 5,
    "open_ports": [
      {"port": 22, "state": "open", "reason": "ssh", "service": "ssh", "version": "9.6p1", "banner": "SSH-2.0-OpenSSH_9.6p1"},
      {"port": 80, "state": "open", "reason": "http", "service": "http", "version": null, "banner": null}
    ]
  }
}
```

**JSON Output Benefits:**

- 🤖 **CI/CD Integration** — Parse results in pipelines
- 📊 **Dashboard Ingestion** — Feed security platforms (Grafana, ELK)
- 🔍 **Programmatic Analysis** — Query with `jq`, Python, etc.
- 📈 **Historical Tracking** — Store and compare scan results over time
- 🔗 **Tool Chaining** — Pipe results to other security tools

---

## Advanced Features

Auditless Security Scanner delivers enterprise-grade capabilities that rival industry-standard tools like Lynis, achieving **95%+ feature parity** while maintaining the unique advantage of agentless SSH-based remote scanning.

### Test ID System

Every security check includes a unique, Lynis-compatible test identifier for precise tracking, filtering, and integration with external security platforms.

#### Test ID Format

```bash
# Pattern: CATEGORY-NUMBER
STOR-6310   # Storage - Disk usage check
AUTH-9328   # Authentication - SSH configuration  
BOOT-5122   # Boot - Bootloader password protection
KERN-5820   # Kernel - Security parameters (sysctl)
PKGS-7380   # Packages - Pending updates
MALW-3280   # Malware - Suspicious process locations
FIRE-4512   # Firewall - Status check
USRS-7614   # Users - Active account enumeration
```

#### Implementation Details

Test IDs are embedded in the `CheckResult` dataclass and can be specified when creating check results:

```python
# Example from checks.py
return _fail(
    "Disk usage",
    f"Disk is {used_pct}% full",
    "Expand disk capacity or clean up files",
    category,
    test_id="STOR-6310"  # Lynis-style identifier
)
```

#### Benefits & Use Cases

- **Debugging:** Quickly identify specific failing checks across multiple scan runs
- **Trend Analysis:** Track historical performance of individual tests over time
- **External Integration:** Reference specific checks in ticketing systems (JIRA, ServiceNow)
- **Profile Filtering:** Skip or include specific tests by ID in scan profiles
- **Compliance Mapping:** Map test IDs to regulatory requirements (PCI-DSS, NIST, CIS)
- **CI/CD Gates:** Fail builds on specific critical test failures

### JSON Output Format

Generate machine-readable JSON reports for seamless integration with security orchestration platforms, CI/CD pipelines, and custom analysis tools. Use `--format sarif` or `--format junit` for code-scanning and test-tab ingestion; see [CI outputs](docs/CI_OUTPUTS.md). To fail a pipeline on findings in selected categories, use the offline [policy gate](docs/POLICY_GATE.md) (`scripts/policy_gate.py`) or the equivalent [OPA/Rego example](examples/opa/auditless.rego).

#### JSON Structure

```json
{
  "scan_info": {
    "schema_version": "1.0",
    "generated_at": "2024-01-15T10:30:00Z",
    "scanner": "Auditless Security Scanner",
    "version": "2.0.0",
    "target_host": "server.example.com"
  },
  "system": {
    "hostname": "prod-web-01",
    "os": "Ubuntu 22.04.3 LTS",
    "kernel": "5.15.0-91-generic",
    "uptime": "45 days, 3:22"
  },
  "summary": {
    "total_checks": 53,
    "passed": 42,
    "warned": 8,
    "failed": 3,
    "unknown": 0,
    "hardening_index": 84,
    "hardening_level": "GOOD"
  },
  "hardening_by_category": {
    "Storage": 100,
    "Memory": 95,
    "Authentication": 75,
    "Network Security": 67,
    "Malware Detection": 50
  },
  "checks": [
    {
      "test_id": "STOR-6310",
      "category": "Storage",
      "item": "Disk usage",
      "status": "pass",
      "details": "Root filesystem is 45% full",
      "recommendation": "No action required"
    },
    {
      "test_id": "AUTH-9328",
      "category": "Authentication",
      "item": "SSH configuration hardening",
      "status": "warn",
      "details": "Root login permitted via SSH",
      "recommendation": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config"
    }
  ],
  "ports": {
    "open_ports": [22, 80, 443],
    "services": {
      "22": "SSH",
      "80": "HTTP",
      "443": "HTTPS"
    }
  },
  "detailed_findings": {
    "failed_checks": 3,
    "warning_checks": 8,
    "critical_issues": ["Root SSH access enabled", "Firewall inactive"]
  }
}
```

#### Generate JSON Report

```bash
# Output to stdout
python -m auditless HOST USER PASS --format json

# Save to file
python -m auditless HOST USER PASS --format json > report.json

# Pretty-printed JSON with jq
python -m auditless HOST USER PASS --format json | jq '.'
```

**Parse Hardening Index:**

```bash
# Extract hardening score
SCORE=$(python -m auditless HOST USER PASS --format json | \
  jq -r '.summary.hardening_index')

# CI/CD quality gate
if [ $SCORE -lt 70 ]; then
  echo "❌ Security score $SCORE below threshold 70"
  exit 1
fi
```

#### Python Script Integration

```python
import json
import subprocess

# Run scan and capture JSON output
result = subprocess.run(
    ['python', '-m', 'auditless', 'server.local', 'admin', 'password', '--format', 'json'],
    capture_output=True,
    text=True
)

# Parse results
report = json.loads(result.stdout)

# Analyze failures
failed = [c for c in report['checks'] if c['status'] == 'fail']
print(f"Hardening Index: {report['summary']['hardening_index']}/100")
print(f"Failed Checks: {len(failed)}")

for check in failed:
    print(f"  ❌ {check['test_id']}: {check['item']}")
    print(f"     Recommendation: {check['recommendation']}")
```

#### Integration Scenarios

- **CI/CD Pipelines:** Automated security gates in GitLab CI, Jenkins, GitHub Actions
- **SIEM Platforms:** Forward scan results to Splunk, ELK, QRadar
- **Security Dashboards:** Build custom visualizations in Grafana, Kibana
- **Ticketing Systems:** Auto-create issues in JIRA for failed checks
- **Compliance Reporting:** Generate audit trails for PCI-DSS, SOC 2
- **Fleet Management:** Aggregate results from hundreds of servers

### Executive Summary

Render a one-page executive summary from archived JSON reports (no SSH,
store or API calls; the output is reproducible from the evidence files):

```bash
# Produce JSON evidence now and keep last week's copy
auditless web-01 admin --ask-password --format json > current.json

# Compare against an older report for delta and trend
auditless summary current.json --previous last-week.json --format md

# Pipeline form: pipe a scan straight into the summary
auditless web-01 admin --ask-password --format json | auditless summary -
```

The page shows the hardening index and level, the delta and trend against
the most recent `--previous` report (repeat the flag with older files in
chronological order), the top five FAIL/WARN findings, and one next
action per finding. Risks are ranked by **severity × exposure**: FAIL
weighs 3 and WARN weighs 1, multiplied by the category's exposure
(`(100 − category index) / 100`), so a failure in a broadly weak area
outranks the same failure in an otherwise healthy one. All reports must
describe the same hostname; mismatches exit with status 2 rather than
comparing unrelated systems. Use `--format text` for plain text,
`--format json` for deterministic data, and `--output PATH` to write a file.

### Report Verification

Validate archived JSON before ingest or archival. The command checks the
report schema version (`scan_info.schema_version`), required sections,
check-result statuses and port entries, all offline:

```bash
auditless report verify current.json
# report OK: current.json (schema 1.0, 53 checks)

# Pipeline form: accept a report straight from stdin
auditless web-01 admin --ask-password --format json | auditless report verify -
```

Exit status is 0 for a valid report, 1 for schema problems (every problem
is printed to stderr) and 2 for unreadable or malformed JSON. Reports
produced by this version carry `"schema_version": "1.0"` in `scan_info`.

### Scan Profiles & Configuration System

Customize scan behavior, skip irrelevant checks, and optimize performance with flexible YAML-based configuration profiles—ideal for environment-specific scanning requirements. Tune FIM database freshness (`FINT-4316`) with `fim_max_age_days` (1-3650 days, default 90; bad values fall back to 90), and the local service certificate warning window (`TLS-4500`) with `tls_cert_warn_days` (1-3650 days, default 30; bad values fall back to 30).

A profile that is not a YAML mapping, or that gives a field the wrong
type, is rejected with `ValueError`. A string `skip_tests` is not split
into characters, and `timeout` and `command_timeout` must be positive
integers. Unknown test IDs, overlapping `only_tests` and `skip_tests`,
and invalid freshness thresholds produce warnings (the thresholds still
fall back to their defaults). `--profile` prints the error for a bad or
malformed file, including invalid YAML, and continues without that
profile.

#### Profile Structure

```yaml
# ~/.config/auditless/profiles/production.yaml
name: "Production Server Profile"
description: "Optimized for production datacenter environment"

# Skip entire security categories
skip_categories:
  - "System Tools"       # No compilers on production servers
  - "Malware Detection"  # Using dedicated AV solution (ClamAV)

# Skip specific tests by ID
skip_tests:
  - "USB-1000"    # No USB devices in datacenter
  - "CONT-8104"   # Not using container technology
  - "KERN-5830"   # Custom kernel configuration

# Exclusive mode: Run ONLY these tests (comment out to run all)
# only_tests:
#   - "STOR-6310"   # Disk usage
#   - "MEM-2914"    # Memory availability
#   - "AUTH-9328"   # SSH hardening
#   - "FIRE-4512"   # Firewall status

# Performance tuning
timeout: 10              # SSH connection timeout (seconds)
command_timeout: 90      # Individual command timeout (seconds)
fim_max_age_days: 90     # FIM DB age limit (days, 1-3650)
tls_cert_warn_days: 30   # Warn when service certs expire within N days (1-3650)
# Reporting options
verbose: false
show_warnings_only: false

# Custom settings (extensible)
custom_settings:
  max_concurrent_connections: 50
  alert_email: "security-team@example.com"
  compliance_framework: "CIS Benchmark Level 2"
```

#### Profile Locations

`--profile` loads exactly the path you pass (absolute, or relative to the
current directory); bare names are not searched for, and `~` is expanded
by your shell, not Auditless. The dashboard (`GET /api/profiles`) scans
`./profiles/`, `~/.config/auditless/profiles/`, `~/.auditless/profiles/`
and `/etc/auditless/profiles/`, plus `./auditless.yaml`,
`./.auditless.yaml` and `profile.yaml` in each config directory.

#### Creating Profile Templates

**Quick Scan Profile** (skip time-intensive checks):

```yaml
name: "Quick Security Scan"
description: "Fast scan for CI/CD pipelines"

skip_categories:
  - "Malware Detection"
  - "Package Management"

timeout: 5
command_timeout: 30
```

**CIS Benchmark Profile** (compliance-focused):

```yaml
name: "CIS Benchmark Validation"
description: "Tests aligned with CIS Ubuntu Linux Benchmark"

only_tests:
  - "BOOT-5122"  # Bootloader password
  - "AUTH-9328"  # SSH hardening
  - "FIRE-4512"  # Firewall enabled
  - "PKGS-7385"  # GPG verification
  - "KERN-5820"  # Kernel parameters
  - "FILE-6310"  # Mount options
```

**Development Environment Profile** (permissive):

```yaml
name: "Development Workstation"
description: "Skip production-only security checks"

skip_tests:
  - "TOOL-5002"  # Compilers are needed for dev work
  - "AUTH-9308"  # PasswordAuthentication permitted
  - "BOOT-5122"  # No bootloader password on workstation
```

#### Profile Usage Examples

```bash
# Use a full path (profiles are not searched by name)
python -m auditless HOST USER PASS --profile /etc/auditless/profiles/ci.yaml

# Use absolute path to profile
python -m auditless HOST USER PASS --profile /opt/security/profiles/cis-benchmark.yaml

# Combine profile with JSON output for automation
python -m auditless HOST USER PASS \
  --profile ci-pipeline.yaml \
  --format json \
  --output scan-results.json

# Quick scan during incident response
python -m auditless $COMPROMISED_HOST $USER $PASS \
  --profile quick-scan.yaml \
  --format md \
  --output /incident-reports/$(date +%Y%m%d-%H%M%S)-scan.md
```

#### Test Filtering Logic

The scanner implements a hierarchical filtering system:

1. **Category-level filtering:** If a check's category matches `skip_categories`, skip it
2. **Test-level filtering:** If a check's test ID matches `skip_tests`, skip it
3. **Exclusive mode:** If `only_tests` is defined, run ONLY those tests (overrides skip settings)

```python
# Implementation in cli.py
if profile and HAS_CONFIG:
    check_results = [
        check for check in check_results
        if not should_skip_test(check.test_id, check.category, profile)
    ]
```

#### Profile Use Cases

- **Environment Optimization:** Different profiles for production, staging, development
- **Compliance Scanning:** Run only tests relevant to specific frameworks (PCI-DSS, HIPAA, CIS)
- **Performance Tuning:** Skip time-intensive checks for faster CI/CD execution
- **Noise Reduction:** Exclude false positives from expected configurations
- **Team Collaboration:** Share standardized profiles across security teams
- **Multi-Tenancy:** Different scan configurations for different customers/departments

---

## Docker Deployment

### Production Image Build

```bash
# Standard build
docker build -t auditless:latest .

# Multi-architecture build (ARM64 + AMD64)
docker buildx build --platform linux/amd64,linux/arm64 \
  -t auditless:latest .

# Build with version tags
docker build \
  -t auditless:latest \
  -t auditless:1.0.0 \
  -t auditless:stable .
```

### Container Execution

```bash
# Basic scan execution
docker run --rm auditless 192.168.1.100 admin password

# Persistent report generation
docker run --rm \
  -v "$(pwd)/reports:/reports" \
  auditless 192.168.1.100 admin password \
  --format md --output /reports/scan-$(date +%Y%m%d).md

# Interactive password entry
docker run -it --rm auditless \
  192.168.1.100 admin - --ask-password

# Extended timeout configuration
docker run --rm auditless \
  192.168.1.100 admin password \
  --timeout 60 --command-timeout 180
```

### Docker Compose Orchestration

```yaml
version: '3.8'

services:
  auditless:
    build:
      context: .
      dockerfile: Dockerfile
    image: auditless:latest
    container_name: security-scanner
    environment:
      - PYTHONUNBUFFERED=1
      - PYTHONIOENCODING=utf-8
    volumes:
      - ./reports:/app/reports:rw
    networks:
      - security-net
    restart: "no"

networks:
  security-net:
    driver: bridge
```

```bash
# Execute scan
docker-compose run --rm auditless host user password

# Generate report
docker-compose run --rm auditless \
  host user password \
  --format md --output /app/reports/report.md
```

### Advanced Docker Features

#### Volume Mounts (Cross-Platform)

```bash
# Unix/Linux/macOS
docker run --rm -v "$(pwd)/reports:/reports" auditless ...

# Windows PowerShell
docker run --rm -v "${PWD}/reports:/reports" auditless ...

# Windows CMD
docker run --rm -v "%cd%\reports:/reports" auditless ...
```

#### Environment Variables

```bash
docker run --rm \
  -e PYTHONUNBUFFERED=1 \
  -e TIMEOUT=30 \
  -e PORT=2222 \
  auditless host user password
```

#### Network Configurations

```bash
# Host network mode (Linux only) - Required for scanning localhost
docker run --rm --network host auditless localhost user password

# Scanning the host machine from container (macOS/Windows Docker Desktop)
docker run --rm auditless host.docker.internal user password

# Custom bridge network
docker network create --driver bridge security-network
docker run --rm --network security-network auditless host user password
```

### Important: Scanning Localhost from Docker Container

When running the scanner in Docker to audit the **host machine itself**, the container needs special network configuration:

**Linux:**

```bash
# Use host network mode to access localhost SSH
docker run --rm --network host auditless localhost username password

# The --network host flag shares the host's network stack
# This allows the container to connect to 127.0.0.1:22 on the host
```

**macOS / Windows (Docker Desktop):**

```bash
# Docker Desktop provides a special DNS name
docker run --rm auditless host.docker.internal username password

# host.docker.internal resolves to the internal IP of the host machine
# This works because Docker Desktop runs VMs with special networking
```

**Why this is needed:**

- Docker containers run in isolated network namespaces
- `localhost` inside a container refers to the container itself, not the host
- Without `--network host` (Linux) or `host.docker.internal` (Mac/Win), the SSH connection fails
- Remote hosts (non-localhost) don't require special configuration

#### Resource Constraints

```bash
docker run --rm \
  --memory 512m \
  --cpus 1.0 \
  --pids-limit 100 \
  auditless host user password
```

### Container Registry Deployment

#### Docker Hub

```bash
# Tag for registry
docker tag auditless:latest username/auditless:latest
docker tag auditless:latest username/auditless:1.0.0

# Authenticate and push
docker login
docker push username/auditless:latest
docker push username/auditless:1.0.0

# Pull on target system
docker pull username/auditless:latest
```

#### GitHub Container Registry (GHCR)

```bash
# Authenticate
echo $GITHUB_TOKEN | docker login ghcr.io -u $GITHUB_USER --password-stdin

# Tag for GHCR
docker tag auditless:latest ghcr.io/$GITHUB_USER/auditless:latest

# Push to registry
docker push ghcr.io/$GITHUB_USER/auditless:latest
```

---

## Development Guide

### Project Architecture

```text
auditless/
├── auditless/                    # Core application package
│   ├── __init__.py                 # Package initialization, version metadata
│   ├── __main__.py                 # CLI entry point
│   ├── checks.py                   # Security check functions (2,400+ lines)
│   ├── cli.py                      # Command-line interface & orchestration (169 lines)
│   ├── report.py                   # Report rendering (text/markdown) (374 lines)
│   ├── scanner.py                  # TCP port scanner (lightweight) (56 lines)
│   └── ssh_client.py               # Paramiko SSH wrapper (60 lines)
├── tests/
│   └── test_auditless.py        # Comprehensive test suite (341 tests, 4,100+ lines)
├── .github/
│   └── copilot-instructions.md     # Development agent configuration
├── Dockerfile                       # Production container image definition
├── docker-compose.yml              # Local development orchestration
├── requirements.txt                # Runtime dependencies (paramiko)
├── requirements-dev.txt            # Development tools (pytest, ruff, black, coverage)
├── .gitignore                      # Version control exclusions
├── .dockerignore                   # Container build exclusions
└── README.md                       # This documentation
```

### Core Module Descriptions

#### `checks.py` (2,400+ lines)

- 36+ independent security check functions
- Threat detection and vulnerability assessment logic
- Modular architecture enabling parallel execution
- Comprehensive error handling and timeout management
- Helper functions: `_run()`, `_pass()`, `_warn()`, `_fail()`
- Optional scan integration: rkhunter, package analysis

#### `cli.py` (169 lines)

- argparse-based command-line interface
- SSH session lifecycle management
- Report generation coordination
- Secure password handling (interactive + file)
- Optional check orchestration

#### `report.py` (374 lines)

- Text format renderer (80-column terminal optimized)
- Markdown format renderer (GitHub-compatible)
- Status-grouped check sorting (FAIL → WARN → PASS)
- Port scan result formatting
- System information collection and display

#### `scanner.py` (56 lines)

- Lightweight TCP connect scanner
- Non-invasive connection-based detection
- Concurrent port scanning (ThreadPoolExecutor)
- Customizable port lists and timeouts

#### `ssh_client.py` (60 lines)

- Paramiko SSHClient wrapper
- Connection pooling compatible
- Configurable timeout and retry logic
- Graceful error handling and resource cleanup

### Development Environment Setup

```bash
# Clone repository
git clone https://github.com/Greg-2600/auditless.git
cd auditless

# Create isolated environment
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1

# Install all dependencies
pip install -r requirements.txt
pip install -r requirements-dev.txt

# Verify setup
python -m auditless --help
pytest tests/ -v
ruff check auditless/ tests/
black --check auditless/ tests/
```

### Adding Custom Security Checks

#### Step 1: Implement Check Function

```python
# auditless/checks.py

def check_custom_vulnerability(ssh: SSHSession, password: str = "") -> CheckResult:
    """
    Detect custom security vulnerability or misconfiguration.
    
    Args:
        ssh: Active SSH session to target host
        password: User password for sudo-requiring commands
    
    Returns:
        CheckResult with status (pass/warn/fail), details, and recommendations
    """
    category = "Custom Security"
    
    try:
        # Execute detection command
        code, output, error = _run(
            ssh,
            "your-detection-command",
            password
        )
        
        # Critical vulnerability detection
        if code != 0 or "critical_indicator" in output:
            return _fail(
                "Vulnerability Name",
                f"Critical issue detected: {output[:200]}",
                "Immediate remediation: sudo fix-command",
                category
            )
        
        # Warning condition
        if "warning_pattern" in output:
            return _warn(
                "Vulnerability Name",
                f"Potential issue: {output[:100]}",
                "Recommended action: verify-command",
                category
            )
        
        # Secure state
        return _pass(
            "Vulnerability Name",
            "No vulnerabilities detected",
            "No action required",
            category
        )
    
    except Exception as exc:
        return _fail(
            "Vulnerability Name",
            f"Check execution failed: {exc}",
            "Review logs and retry",
            category
        )
```

#### Step 2: Register in Check Runner

```python
# auditless/checks.py, in run_all_checks() function

def run_all_checks(ssh: SSHSession, password: str = "") -> List[CheckResult]:
    results: list[CheckResult] = []
    
    # ... existing checks ...
    
    results.append(check_custom_vulnerability(ssh, password))
    
    return results
```

#### Step 3: Write Comprehensive Tests

```python
# tests/test_auditless.py

from unittest.mock import Mock, MagicMock
from auditless.checks import check_custom_vulnerability

class TestCustomVulnerability:
    """Test suite for custom vulnerability detection."""
    
    def test_pass_when_secure(self):
        """Verify check passes in secure configuration."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(return_value=(0, "secure_output", ""))
        
        result = check_custom_vulnerability(mock_ssh)
        
        assert result.status == "pass"
        assert "Vulnerability Name" in result.item
        assert result.category == "Custom Security"
    
    def test_warn_on_potential_issue(self):
        """Verify check warns on suspicious indicators."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(return_value=(0, "warning_pattern found", ""))
        
        result = check_custom_vulnerability(mock_ssh)
        
        assert result.status == "warn"
        assert "verify-command" in result.recommendation
    
    def test_fail_on_critical_vulnerability(self):
        """Verify check fails on confirmed vulnerability."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(return_value=(1, "critical_indicator", "error"))
        
        result = check_custom_vulnerability(mock_ssh)
        
        assert result.status == "fail"
        assert "fix-command" in result.recommendation
    
    def test_handle_execution_error(self):
        """Verify graceful error handling."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(side_effect=Exception("SSH connection lost"))
        
        result = check_custom_vulnerability(mock_ssh)
        
        assert result.status == "fail"
        assert "execution failed" in result.details.lower()
```

#### Step 4: Validate Implementation

```bash
# Run specific test class
pytest tests/test_auditless.py::TestCustomVulnerability -v

# Run all tests
pytest tests/ -v

# Check coverage for new code
pytest tests/ --cov=auditless --cov-report=html

# View coverage report
# Open htmlcov/index.html in browser
```

### Code Quality Standards

```bash
# Format code (PEP 8 compliance)
black auditless/ tests/

# Lint code (error/warning detection)
ruff check auditless/ tests/

# Auto-fix linting issues
ruff check --fix auditless/ tests/

# Combined quality check
black auditless/ tests/ && ruff check auditless/ tests/
```

**Standards:**

- **Formatter:** Black (88-character line length)
- **Linter:** Ruff (E, F, W rule categories)
- **Type Hints:** Recommended for all new functions
- **Docstrings:** Google style (mandatory for public functions)
- **Test Coverage:** Target >70% for new code

---

## Testing & Quality Assurance

### Test Suite Overview

**Status:** offline suite green; 16 e2e skipped (`AUDITLESS_E2E=1` in CI)\
**Coverage:** 99%+ overall\
**Framework:** pytest 9.x  
**Execution Time:** ~39 seconds (full local suite, e2e skipped)

### Module Coverage Breakdown

| Module | Stmts | Cover | Focus Areas |
| ------ | ----- | ------- | -------- | ----------- |
| `checks.py` | 1823 | **82%** | Security check logic, threat detection |
| `cli.py` | 201 | **93%** | Argument parsing, orchestration |
| `report.py` | 379 | **92%** | Text/Markdown/JSON formatting |
| `scanner.py` | 81 | **95%** | Port scanning logic |
| `ssh_client.py` | 213 | **95%** | SSH connection wrapper |
| `dashboard.py` | 976 | **89%** | FastAPI app, UI, API routes |
| `store.py` | 315 | **96%** | Persistence |
| `scheduler.py` | 90 | **94%** | Scheduling |
| `compliance.py` | 96 | **100%** | Compliance scoring |
| `client.py` | 202 | **99%** | API client |
| **Total** | **6045** | **90%** | All modules |

### Test Categories

The suite is organized by module under `tests/` (core checks, domain checks,
dashboard/API, store, scheduler, SSH, compliance, packaging, docs, and e2e).
It collects the offline unit suite plus 16 containerized e2e tests that are
skipped unless `AUDITLESS_E2E=1` is set.

#### Test Execution

```bash
# Quick test run (summary)
pytest tests/ -q

# Verbose output (all test names)
pytest tests/ -v

# With coverage report (terminal)
pytest tests/ --cov=auditless --cov-report=term-missing

# Generate HTML coverage report
pytest tests/ --cov=auditless --cov-report=html
# Open htmlcov/index.html

# Run specific test class
pytest tests/test_auditless.py::TestCheckDiskUsage -v

# Run tests matching pattern
pytest tests/ -k "crypto" -v
pytest tests/ -k "privilege" -v

# Parallel execution (requires pytest-xdist)
pip install pytest-xdist
pytest tests/ -n auto

# Stop on first failure
pytest tests/ -x

# Show print output
pytest tests/ -s

# Full traceback on error
pytest tests/ -vv --tb=long
```

#### End-to-End Suite (`tests/test_e2e.py`, 16 tests)

Spins up real containers — a throwaway OpenSSH server plus the app image —
and exercises every feature through the public `ApiClient`: CLI scans in
all three formats, password + key auth, strict host-key rejection, version
/ profiles / UI / Swagger, host CRUD, write-only keys, persisted scans,
report diffing, and persistence across a container restart.

```bash
# Requires a working docker daemon + ssh-keygen (skips otherwise)
AUDITLESS_E2E=1 pytest tests/test_e2e.py -v
```

CI runs the same in the `e2e` workflow job on every push/PR to `main`.

#### Detection Accuracy (`test_detection_accuracy_weakened_target`)

The suite deliberately weakens the throwaway SSH target (extra UID-0
account, world-writable `/usr/bin` file, 30 extra SUID binaries, weak
SSH directives, a fake `xmrig` process) and locks the expected verdict
per check — planted threats must be caught, clean areas must stay
green. It runs last and repairs the target afterwards. Lessons encoded
as comments (busybox multicall binaries refuse renamed `argv[0]`).

#### Fleet Benchmark (`scripts/bench_fleet.py`)

Boots N throwaway SSH servers and times sequential API scans against one
parallel `POST /api/fleet/scan` call (measured 3.0x on 3 targets —
linear, as expected for network-bound scans):

```bash
python scripts/bench_fleet.py 3
```

### Continuous Integration

#### GitHub Actions Workflow (`.github/workflows/tests.yml`)

Every push/PR to `main` runs three jobs:

- `test` (ubuntu/windows/macos × Python 3.11/3.12): editable install,
  ruff, black, pylint (10/10 gate), mypy, bandit HIGH gate, pytest,
  coverage upload
- `security`: bandit + safety reports (non-blocking)
- `e2e` (ubuntu): the containerized end-to-end suite
  (`AUDITLESS_E2E=1 pytest tests/test_e2e.py`)

`.github/workflows/docker.yml` builds + publishes `ghcr.io` images and
runs a Trivy scan whose SARIF uploads to the Security tab. The same six
gates run locally via `pre-commit run --all-files`.

---

## Integration Examples

### CI/CD Pipeline Integration

#### GitLab CI/CD

```yaml
# .gitlab-ci.yml
security_scan:
  stage: test
  image: auditless:latest
  variables:
    TARGET_HOST: "${CI_ENVIRONMENT_NAME}.example.com"
  script:
    # Execute security scan with JSON output
    - >
      python -m auditless 
      $TARGET_HOST 
      $SSH_USER 
      $SSH_PASS
      --profile ci-profile.yaml
      --format json > security-report.json
    
    # Extract hardening index
    - SCORE=$(jq -r '.summary.hardening_index' security-report.json)
    - echo "Hardening Index: $SCORE/100"
    
    # Quality gate: Fail if score below threshold
    - |
      if [ $SCORE -lt 70 ]; then
        echo "❌ Security score $SCORE below minimum threshold (70)"
        jq -r '.checks[] | select(.status=="fail") | "FAIL: \(.test_id) - \(.item): \(.recommendation)"' security-report.json
        exit 1
      fi
    
    # Warning threshold
    - |
      if [ $SCORE -lt 85 ]; then
        echo "⚠️  Security score $SCORE below recommended threshold (85)"
      else
        echo "✅ Security posture excellent: $SCORE/100"
      fi
  
  artifacts:
    paths:
      - security-report.json
    reports:
      junit: security-report.json
    expire_in: 30 days
  
  only:
    - main
    - staging
    - production
```

#### GitHub Actions

```yaml
# .github/workflows/security-scan.yml
name: Security Assessment

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]
  schedule:
    - cron: '0 2 * * *'  # Daily at 2 AM UTC

jobs:
  security-scan:
    runs-on: ubuntu-latest
    
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      
      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'
      
      - name: Install dependencies
        run: |
          pip install -r requirements.txt
      
      - name: Run security scan
        env:
          SSH_USER: ${{ secrets.SSH_USER }}
          SSH_PASS: ${{ secrets.SSH_PASS }}
        run: |
          python -m auditless \
            ${{ vars.TARGET_HOST }} \
            $SSH_USER \
            $SSH_PASS \
            --profile production.yaml \
            --format json \
            --output security-report.json
      
      - name: Evaluate security posture
        run: |
          SCORE=$(jq -r '.summary.hardening_index' security-report.json)
          FAILED=$(jq -r '.summary.failed' security-report.json)
          WARNED=$(jq -r '.summary.warned' security-report.json)
          
          echo "::notice::Hardening Index: $SCORE/100"
          echo "::notice::Failed Checks: $FAILED"
          echo "::notice::Warning Checks: $WARNED"
          
          if [ $FAILED -gt 0 ]; then
            echo "::error::$FAILED critical security issues detected"
            jq -r '.checks[] | select(.status=="fail") | "::error file=security::[\(.test_id)] \(.item) - \(.recommendation)"' security-report.json
            exit 1
          fi
          
          if [ $SCORE -lt 70 ]; then
            echo "::error::Security score $SCORE below threshold"
            exit 1
          fi
      
      - name: Upload security report
        uses: actions/upload-artifact@v3
        if: always()
        with:
          name: security-report
          path: security-report.json
          retention-days: 90
      
      - name: Comment on PR
        if: github.event_name == 'pull_request'
        uses: actions/github-script@v6
        with:
          script: |
            const fs = require('fs');
            const report = JSON.parse(fs.readFileSync('security-report.json', 'utf8'));
            const score = report.summary.hardening_index;
            const level = report.summary.hardening_level;
            
            const comment = `## 🔒 Security Assessment Results
            
            **Hardening Index:** ${score}/100 (${level})
            
            - ✅ Passed: ${report.summary.passed}
            - ⚠️  Warnings: ${report.summary.warned}
            - ❌ Failed: ${report.summary.failed}
            
            ${report.summary.failed > 0 ? '### ❌ Critical Issues\n' + 
              report.checks.filter(c => c.status === 'fail')
                .map(c => `- **${c.test_id}**: ${c.item}\n  _${c.recommendation}_`)
                .join('\n') : ''}
            `;
            
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: comment
            });
```

#### Jenkins Pipeline

```groovy
// Jenkinsfile
pipeline {
    agent any
    
    environment {
        TARGET_HOST = "${env.DEPLOY_ENV}.example.com"
        SSH_CREDENTIALS = credentials('ssh-scanner-credentials')
    }
    
    stages {
        stage('Security Assessment') {
            agent {
                docker {
                    image 'auditless:latest'
                    args '--network host'
                }
            }
            
            steps {
                script {
                    // Execute security scan
                    sh """
                        python -m auditless \
                            ${TARGET_HOST} \
                            ${SSH_CREDENTIALS_USR} \
                            ${SSH_CREDENTIALS_PSW} \
                            --profile jenkins-profile.yaml \
                            --format json > security-report.json
                    """
                    
                    // Parse results
                    def report = readJSON file: 'security-report.json'
                    def score = report.summary.hardening_index
                    def failed = report.summary.failed
                    
                    echo "Hardening Index: ${score}/100"
                    echo "Failed Checks: ${failed}"
                    
                    // Quality gate
                    if (score < 70) {
                        error("Security score ${score} below threshold 70")
                    }
                    
                    if (failed > 0) {
                        unstable("${failed} security checks failed")
                    }
                }
            }
            
            post {
                always {
                    archiveArtifacts artifacts: 'security-report.json', fingerprint: true
                    
                    // Send notifications
                    emailext (
                        subject: "Security Scan: ${currentBuild.currentResult}",
                        body: """
                            <h2>Security Assessment Complete</h2>
                            <p><strong>Target:</strong> ${TARGET_HOST}</p>
                            <p><strong>Hardening Index:</strong> ${score}/100</p>
                            <p><strong>Build:</strong> ${BUILD_URL}</p>
                        """,
                        to: 'security-team@example.com',
                        mimeType: 'text/html'
                    )
                }
            }
        }
    }
}
```

#### Azure DevOps Pipeline

```yaml
# azure-pipelines.yml
trigger:
  branches:
    include:
      - main
      - staging

pool:
  vmImage: 'ubuntu-latest'

variables:
  - group: ssh-credentials
  - name: targetHost
    value: 'prod-server.example.com'

stages:
  - stage: SecurityAssessment
    displayName: 'Security Assessment'
    jobs:
      - job: SecurityScan
        displayName: 'Run Security Scan'
        steps:
          - task: UsePythonVersion@0
            inputs:
              versionSpec: '3.11'
              addToPath: true
          
          - script: |
              pip install -r requirements.txt
            displayName: 'Install Dependencies'
          
          - script: |
              python -m auditless \
                $(targetHost) \
                $(sshUser) \
                $(sshPassword) \
                --profile azure-pipeline.yaml \
                --format json \
                --output $(Build.ArtifactStagingDirectory)/security-report.json
            displayName: 'Execute Security Scan'
            env:
              sshUser: $(SSH_USER)
              sshPassword: $(SSH_PASSWORD)
          
          - task: PublishBuildArtifacts@1
            inputs:
              PathtoPublish: '$(Build.ArtifactStagingDirectory)'
              ArtifactName: 'security-reports'
              publishLocation: 'Container'
            condition: always()
          
          - script: |
              SCORE=$(jq -r '.summary.hardening_index' $(Build.ArtifactStagingDirectory)/security-report.json)
              echo "##vso[task.setvariable variable=hardeningScore]$SCORE"
              
              if [ $SCORE -lt 70 ]; then
                echo "##vso[task.logissue type=error]Security score $SCORE below threshold"
                echo "##vso[task.complete result=Failed;]"
              fi
            displayName: 'Evaluate Security Posture'
```

### Python Integration

```python
#!/usr/bin/env python3
"""
Enterprise security scanner wrapper with custom reporting and alerting.
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

def run_security_scan(host: str, user: str, password: str, profile: str = None) -> dict:
    """Execute Auditless Security Scanner and return parsed results."""
    
    cmd = [
        'python', '-m', 'auditless',
        host, user, password,
        '--format', 'json'
    ]
    
    if profile:
        cmd.extend(['--profile', profile])
    
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    
    if result.returncode != 0:
        raise RuntimeError(f"Scanner failed: {result.stderr}")
    
    return json.loads(result.stdout)

def analyze_results(report: dict) -> dict:
    """Analyze scan results and generate insights."""
    
    summary = report['summary']
    checks = report['checks']
    
    # Categorize failures
    critical_failures = [
        c for c in checks 
        if c['status'] == 'fail' and c['category'] in [
            'Malware Detection', 'Authentication', 'Privilege Escalation'
        ]
    ]
    
    # Calculate risk score
    risk_score = (
        (summary['failed'] * 10) +
        (summary['warned'] * 3) -
        (summary['passed'] * 0.1)
    )
    
    return {
        'hardening_index': summary['hardening_index'],
        'risk_score': round(risk_score, 2),
        'critical_failures': len(critical_failures),
        'total_issues': summary['failed'] + summary['warned'],
        'requires_immediate_action': len(critical_failures) > 0 or risk_score > 50
    }

def generate_executive_summary(report: dict, analysis: dict) -> str:
    """Generate executive summary for leadership."""
    
    template = f"""
    SECURITY ASSESSMENT EXECUTIVE SUMMARY
    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
    
    TARGET SYSTEM
    - Host: {report['system']['hostname']}
    - OS: {report['system']['os']}
    - Kernel: {report['system']['kernel']}
    
    SECURITY POSTURE
    - Hardening Index: {analysis['hardening_index']}/100 ({report['summary']['hardening_level']})
    - Risk Score: {analysis['risk_score']}
    - Critical Issues: {analysis['critical_failures']}
    - Total Findings: {analysis['total_issues']}
    
    ASSESSMENT RESULTS
    - Passed Checks: {report['summary']['passed']}
    - Warnings: {report['summary']['warned']}
    - Failures: {report['summary']['failed']}
    
    RECOMMENDATION
    {"🔴 IMMEDIATE ACTION REQUIRED - Critical security vulnerabilities detected" 
     if analysis['requires_immediate_action'] 
     else "🟢 System security posture acceptable - Continue monitoring"}
    """
    
    return template

def main():
    """Execute security assessment with custom analysis."""
    
    # Configuration
    targets = [
        {'host': 'web-prod-01', 'user': 'scanner', 'password': 'secure123', 'profile': 'production.yaml'},
        {'host': 'db-prod-01', 'user': 'scanner', 'password': 'secure123', 'profile': 'database.yaml'},
        {'host': 'app-prod-01', 'user': 'scanner', 'password': 'secure123', 'profile': 'application.yaml'},
    ]
    
    results = []
    
    for target in targets:
        print(f"Scanning {target['host']}...")
        
        try:
            # Execute scan
            report = run_security_scan(
                target['host'],
                target['user'],
                target['password'],
                target.get('profile')
            )
            
            # Analyze results
            analysis = analyze_results(report)
            
            # Store results
            results.append({
                'host': target['host'],
                'report': report,
                'analysis': analysis
            })
            
            # Generate executive summary
            summary = generate_executive_summary(report, analysis)
            print(summary)
            
            # Save detailed report
            output_file = Path(f"reports/{target['host']}-{datetime.now().strftime('%Y%m%d')}.json")
            output_file.parent.mkdir(exist_ok=True)
            output_file.write_text(json.dumps(report, indent=2))
            
        except Exception as e:
            print(f"❌ Scan failed for {target['host']}: {e}")
            results.append({
                'host': target['host'],
                'error': str(e)
            })
    
    # Fleet-wide summary
    print("\n" + "="*80)
    print("FLEET SECURITY SUMMARY")
    print("="*80)
    
    avg_hardening = sum(r['analysis']['hardening_index'] for r in results if 'analysis' in r) / len(results)
    critical_hosts = [r['host'] for r in results if r.get('analysis', {}).get('requires_immediate_action')]
    
    print(f"Average Hardening Index: {avg_hardening:.1f}/100")
    print(f"Hosts Requiring Attention: {len(critical_hosts)}")
    
    if critical_hosts:
        print(f"\nCritical Hosts:")
        for host in critical_hosts:
            print(f"  - {host}")
        sys.exit(1)
    else:
        print("\n✅ All hosts meet minimum security standards")
        sys.exit(0)

if __name__ == '__main__':
    main()
```

### Scheduled Scanning (Cron)

```bash
#!/bin/bash
# /etc/cron.daily/security-scan.sh

REPORT_DIR="/var/log/security-scans"
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
SSH_PASS=$(vault kv get -field=password secret/ssh/scanner)

mkdir -p "$REPORT_DIR"

python -m auditless localhost scanuser "$SSH_PASS" \
  --format md \
  --output "$REPORT_DIR/scan-$TIMESTAMP.md" \
  --enable-rootkit-scan \
  --check-package-hygiene

# Rotate old reports (keep 30 days)
find "$REPORT_DIR" -name "scan-*.md" -mtime +30 -delete

# Alert on failures
if grep -q "❌ FAIL" "$REPORT_DIR/scan-$TIMESTAMP.md"; then
  mail -s "Security Scan FAILED on $(hostname)" security@example.com \
    < "$REPORT_DIR/scan-$TIMESTAMP.md"
fi
```

### Ansible Integration

```yaml
---
# playbooks/security-assessment.yml
- name: Execute security assessment across fleet
  hosts: all
  tasks:
    - name: Run Auditless Security Scanner
      command: >
        docker run --rm
        -v /tmp:/reports
        auditless:latest
        {{ inventory_hostname }}
        {{ ansible_user }}
        {{ ansible_password }}
        --format md
        --output /reports/scan-{{ inventory_hostname }}.md
      delegate_to: localhost
      register: scan_result
      failed_when: "'❌ FAIL' in scan_result.stdout"
    
    - name: Collect reports
      fetch:
        src: /tmp/scan-{{ inventory_hostname }}.md
        dest: ./security-reports/
        flat: yes
```

### Nagios/Icinga Monitoring

```bash
#!/bin/bash
# /usr/lib/nagios/plugins/check_auditless.sh

TARGET_HOST=$1
SSH_USER=$2
SSH_PASS=$3

# Execute scan
RESULT=$(python -m auditless "$TARGET_HOST" "$SSH_USER" "$SSH_PASS" 2>&1)

# Count failures
FAIL_COUNT=$(echo "$RESULT" | grep -c "^\[FAIL\]")
WARN_COUNT=$(echo "$RESULT" | grep -c "^\[WARN\]")

# Determine exit status
if [ $FAIL_COUNT -gt 0 ]; then
  echo "CRITICAL: $FAIL_COUNT security failures detected | fails=$FAIL_COUNT;;;; warns=$WARN_COUNT;;;;"
  exit 2
elif [ $WARN_COUNT -gt 5 ]; then
  echo "WARNING: $WARN_COUNT security warnings detected | warns=$WARN_COUNT;;;; fails=$FAIL_COUNT;;;;"
  exit 1
else
  echo "OK: All security checks passed | fails=$FAIL_COUNT;;;; warns=$WARN_COUNT;;;;"
  exit 0
fi
```

### Kubernetes CronJob

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: security-scanner
  namespace: monitoring
spec:
  schedule: "0 2 * * *"  # Daily at 2 AM
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: auditless
            image: ghcr.io/username/auditless:latest
            args:
              - "target-host.cluster.local"
              - "$(SSH_USER)"
              - "$(SSH_PASS)"
              - "--format"
              - "md"
              - "--output"
              - "/reports/scan.md"
            env:
            - name: SSH_USER
              valueFrom:
                secretKeyRef:
                  name: ssh-credentials
                  key: username
            - name: SSH_PASS
              valueFrom:
                secretKeyRef:
                  name: ssh-credentials
                  key: password
            volumeMounts:
            - name: reports
              mountPath: /reports
          volumes:
          - name: reports
            persistentVolumeClaim:
              claimName: security-reports-pvc
          restartPolicy: OnFailure
```

---

## Troubleshooting

### SSH Connection Issues

**Symptom:** Connection timeout or refused

```bash
# Increase connection timeout
python -m auditless host user password --timeout 60

# Verify SSH connectivity
ssh -vvv user@host

# Test non-standard port
python -m auditless host user password --port 2222 --timeout 30

# Check firewall rules
sudo iptables -L -n | grep 22
sudo ufw status verbose
```

**Symptom:** Authentication failure

```bash
# Verify credentials
ssh user@host whoami

# Use interactive password
python -m auditless host user - --ask-password

# Check SSH key conflicts
ssh -o PasswordAuthentication=yes -o PubkeyAuthentication=no user@host
```

### Unicode/Encoding Errors

**Windows:**

```powershell
$env:PYTHONIOENCODING="utf-8"
python -m auditless host user password
```

**Linux/macOS:**

```bash
export PYTHONIOENCODING=utf-8
export LC_ALL=en_US.UTF-8
python -m auditless host user password
```

### Permission Denied for Specific Checks

Some checks need elevated privileges. Never grant a blanket
`NOPASSWD: ALL` or passwordless shells. Scope sudo to the commands a
run actually needs. See the [sudo scoping guide](docs/SUDO_SCOPING.md)
and the [scoped sudoers example](examples/sudoers/auditless).

```bash
# Inspect effective rights before and after any change.
sudo -l
sudo visudo -c

# Edit with visudo, validate, then re-check sudo -l.
sudo visudo
```

### Docker Issues

**Image build failures:**

```bash
# Clear build cache
docker builder prune --all

# Build with verbose output
docker build -t auditless . --progress=plain --no-cache

# Check Dockerfile syntax
docker build --check -f Dockerfile .
```

**Container runtime errors:**

```bash
# View container logs
docker logs <container-id>

# Interactive debugging
docker run -it --rm auditless /bin/bash

# Inspect image
docker inspect auditless:latest

# Check entrypoint
docker inspect auditless:latest | grep -A 5 Entrypoint
```

**Volume mount issues (Windows):**

```powershell
# Use absolute paths
docker run --rm -v "C:\reports:/reports" auditless ...

# Check Docker Desktop settings
# Settings > Resources > File Sharing
```

### Report Generation Issues

**Output file not created:**

```bash
# Verify write permissions
ls -la $(dirname /path/to/output.md)
touch /path/to/output.md  # Test writability

# Use absolute paths
python -m auditless host user password \
  --output /home/user/reports/scan.md

# Test stdout first
python -m auditless host user password --format text
```

**Malformed Markdown:**

```bash
# Validate Markdown syntax
pip install mdformat
mdformat --check scan_report.md

# View in compatible renderer
cat scan_report.md | pandoc -f markdown -t html > report.html
```

### Performance Issues

**Slow scan execution:**

```bash
# Increase per-command timeout
python -m auditless host user password \
  --command-timeout 180

# Skip optional scans
python -m auditless host user password \
  # Omit --enable-rootkit-scan and --check-package-hygiene

# Reduce port scan surface
python -m auditless host user password \
  --scan-ports 22,80,443
```

**High latency networks:**

```bash
# Optimize all timeouts
python -m auditless host user password \
  --timeout 120 \
  --command-timeout 240
```

---

## Security Considerations

### Credential Management

### ⚠️ Security Best Practices

1. **SSH Keys (Recommended)**

   ```bash
   # Generate key pair
   ssh-keygen -t ed25519 -C "security-scanner"
   
   # Copy to target
   ssh-copy-id -i ~/.ssh/id_ed25519.pub user@host
   
   # Use key-based auth (future enhancement)
   ```

2. **Interactive Passwords**

   ```bash
   python -m auditless host user - --ask-password
   # Password not logged or visible in process list
   ```

3. **Environment Variables**

   ```bash
   read -s SSH_PASS
   python -m auditless host user "$SSH_PASS"
   unset SSH_PASS
   ```

4. **Secrets Management**

   ```bash
   # HashiCorp Vault
   export SSH_PASS=$(vault kv get -field=password secret/ssh/scanner)
   python -m auditless host user "$SSH_PASS"
   
   # AWS Secrets Manager
   export SSH_PASS=$(aws secretsmanager get-secret-value \
     --secret-id ssh/scanner --query SecretString --output text)
   ```

### Network Security

- **Trusted Networks:** Execute scanner from secure management VLANs
- **Firewall Rules:** Ensure SSH (port 22) access from scanner IP
- **Logging:** All SSH sessions logged in target's auth.log
- **Encryption:** All communication over SSH (AES-256-CTR, ChaCha20-Poly1305)

### Data Privacy

- **Read-Only Operations:** No system modifications performed
- **No Data Exfiltration:** Reports contain only metadata (no file contents)
- **Local Processing:** All analysis performed on target system
- **Credential Handling:** Passwords never logged or persisted

### Audit Trail

```bash
# Scanner leaves these artifacts:
# - SSH session logs in /var/log/auth.log
# - Process executions in audit logs (if auditd enabled)
# - Network connections in connection tracking

# View scanner activity
sudo grep "auditless" /var/log/auth.log
sudo ausearch -k scanner_activity  # If auditd configured
```

---

## Requirements

### Runtime Requirements

| Component | Version | Purpose |
| --------- | ------- | ------- |
| **Python** | 3.11+ | Core runtime environment |
| **paramiko** | 3.0.0+ | SSH protocol implementation |
| **PyYAML** | 6.0+ | Profile/configuration support (optional) |
| **SSH Access** | — | Target system connectivity |
| **Network** | — | TCP/IP connectivity to targets |

**Note:** PyYAML is optional. If not installed, profile features will be unavailable but all other functionality works normally.

### Development Requirements

| Component | Version | Purpose |
| --------- | ------- | ------- |
| **pytest** | 7.0.0+ | Test framework |
| **pytest-cov** | 4.0.0+ | Coverage reporting |
| **pytest-mock** | 3.10.0+ | Mocking utilities |
| **ruff** | 0.1.0+ | Fast Python linter |
| **black** | 23.0.0+ | Code formatter |

### System Requirements

**Scanner Host:**

- Linux, macOS, or Windows
- Python 3.11+ installed
- Network access to targets
- SSH client (for manual verification)

**Target Systems:**

- Any Linux distribution (Ubuntu, Debian, RHEL, CentOS, Fedora, Alpine, etc.)
- SSH server running (OpenSSH recommended)
- User account with appropriate privileges
- Standard Unix utilities (df, ps, ss, etc.)

---

## Performance Characteristics

| Metric | Typical | Optimized | Notes |
| ------ | ------- | --------- | ----- |
| **Single Host Scan** | 45-75s | 30-45s | Depends on system load, network latency |
| **SSH Connection** | 2-5s | 1-2s | With key-based auth |
| **Port Scan** | 5-10s | 2-5s | 24 common ports, concurrent execution |
| **Check Execution** | 30-60s | 20-40s | 36+ checks, sequential execution |
| **Report Generation** | <1s | <1s | Negligible impact |

**Optimization Opportunities:**

- Parallel check execution (future enhancement)
- SSH connection pooling
- Cached system information
- Batch command execution

---

## Support

### Documentation

- **Installation:** See [Installation](#installation)
- **Usage Examples:** See [Usage](#usage)
- **Docker Guide:** See [Docker Deployment](#docker-deployment)
- **Development:** See [Development Guide](#development-guide)
- **Testing:** See [Testing & Quality Assurance](#testing--quality-assurance)

### Issue Reporting

**Before opening an issue:**

1. ✅ Check [Troubleshooting](#troubleshooting) section
2. ✅ Review existing GitHub issues
3. ✅ Verify you're using latest version
4. ✅ Test with `--timeout 60 --command-timeout 180`

**When reporting issues, include:**

- Host OS and Python version (`python --version`)
- Target OS and kernel version
- Complete error message and stack trace
- Scan command used (redact credentials)
- Output of `python -m auditless --help`

### Contributing

See [Development Guide](#development-guide) for contribution guidelines.

**Quick Contribution Checklist:**

- [ ] All tests passing (`pytest tests/ -v`)
- [ ] Code linted (`ruff check --fix . && black .`)
- [ ] New tests added for new features
- [ ] Documentation updated
- [ ] CHANGELOG.md updated

---

## Publishing to GitHub

### Initial Setup (First Time Only)

```bash
# 1. Create repository on GitHub (github.com/new)

# 2. Add remote and push
git remote add origin https://github.com/YOUR_USERNAME/auditless.git
git branch -M main
git push -u origin main

# 3. Configure secrets (Settings → Secrets and variables → Actions)
#    - Add PYPI_API_TOKEN for automated PyPI releases

# 4. Create release tag (triggers automated releases)
git tag -a v2.0.0 -m "Release v2.0.0"
git push origin v2.0.0
```

### Automated Workflows

**`.github/workflows/tests.yml`** — Runs on push/PR  
Automated testing: Python 3.11, 3.12 on Ubuntu, Windows, macOS + coverage + linting

**`.github/workflows/docker.yml`** — Builds Docker image  
Publishes to GitHub Container Registry (GHCR) + Trivy security scan

**`.github/workflows/release.yml`** — Triggered by git tags  
Creates GitHub Release + publishes to PyPI + Docker Hub

### Contributing Guidelines

See [`.github/CONTRIBUTING.md`](./.github/CONTRIBUTING.md) for detailed guidelines on:

- Setting up development environment
- Code standards (Black, Ruff, type hints)
- Testing requirements (>70% coverage)
- Adding new security checks
- Pull request process

### Code of Conduct

Community standards and inclusive environment: [`.github/CODE_OF_CONDUCT.md`](./.github/CODE_OF_CONDUCT.md)

### Security Reporting

Report vulnerabilities privately (do not use issues): See [SECURITY.md](./SECURITY.md)

---

## License

MIT License

Copyright (c) 2026 Auditless Security Scanner Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Cite this software using [CITATION.cff](CITATION.cff). DOI: [10.5281/zenodo.24489260](https://doi.org/10.5281/zenodo.24489260).

---

## Changelog

### v2.0.0 — Lynis Parity Release (2026-01-10)

### 95%+ Feature Parity with Lynis Achieved

#### Major Features

- ✅ **Test ID System** — Lynis-compatible test identifiers (e.g., `STOR-6310`, `AUTH-9328`, `BOOT-5122`)
  - Precise test identification for debugging and tracking
  - Cross-run comparison and historical trend analysis
  - External platform integration (JIRA, ServiceNow, ticketing systems)
  - Profile-based test filtering by ID

- ✅ **JSON Output Format** — Machine-readable structured reports
  - Complete scan metadata (timestamp, version, target info)
  - System information (hostname, OS, kernel, uptime)
  - Summary statistics (pass/warn/fail counts, hardening index)
  - Category-level hardening breakdown
  - Individual check results with test IDs
  - Port discovery details
  - CI/CD pipeline integration ready
  - Security orchestration platform compatible

- ✅ **Profile/Configuration System** — YAML-based scan customization
  - Skip specific tests by test ID
  - Skip entire security categories
  - Exclusive mode (run only specified tests)
  - Configurable timeouts (connection and command)
  - Environment-specific profiles (production, development, compliance)
  - Dashboard discovery from user and system config directories
  - Template profile generator

- ✅ **Test Filtering** — Granular control over scan execution
  - Filter by test ID or category
  - Reduce scan time by skipping irrelevant checks
  - Focus on compliance-specific requirements
  - Avoid false positives from expected configurations

- ✅ **Enhanced CLI** — New command-line arguments
  - `--format {text|md|json|html|pdf|sarif|junit}` — Choose output format
  - `--profile <path>` — Load YAML configuration profile
  - Backward compatible with v1.x

#### Integration Enhancements

- ✅ CI/CD pipeline examples (GitLab CI, GitHub Actions, Jenkins, Azure DevOps)
- ✅ Python script integration templates
- ✅ Quality gate implementations (hardening index thresholds)
- ✅ Fleet-wide scanning patterns

#### Dependencies

- ✅ Added PyYAML ≥6.0 for profile system
- ✅ Graceful degradation if PyYAML not installed

#### Documentation (v2.0.0 Enhancements)

- ✅ Comprehensive Advanced Features section
- ✅ JSON output structure documentation
- ✅ Profile system guide with examples
- ✅ CI/CD integration cookbook
- ✅ Test ID reference and usage patterns

#### Comparison

- Before: ~75% Lynis parity (core checks, hardening index, basic reporting)
- After: **~95% Lynis parity** (all core features + unique SSH remote scanning)

#### Upgrade Notes

- Fully backward compatible with v1.x
- New features require `pip install pyyaml` (optional)
- Existing scripts work without changes
- Profile system is opt-in via `--profile` flag

---

### v1.0.0 — Initial Production Release (2026-01-08)

#### Security Checks

- ✅ 36+ comprehensive security assessments
- ✅ Advanced threat detection (reverse shells, crypto miners, rootkits)
- ✅ Vulnerability assessment (privilege escalation, weak configs)
- ✅ System health monitoring (disk, memory, CPU, processes)

#### Platform Features

- ✅ Agentless SSH-based assessment
- ✅ Docker/Kubernetes support
- ✅ Text and Markdown reporting
- ✅ Configurable timeouts
- ✅ Optional deep scans (rkhunter, package hygiene)

#### Quality Assurance

- ✅ Offline suite green (16 e2e tests run in CI)
- ✅ High code coverage across every scanner module
- ✅ Zero linting errors (ruff, black)
- ✅ Production hardened

#### Documentation (v1.0.0 Release)

- ✅ Comprehensive README
- ✅ Docker deployment guide
- ✅ Development guide
- ✅ Integration examples

---

## Authors & Acknowledgments

**Lead Developer:** Greg B  
**Current Version:** v4.0.1 (January 2026)  
**Project Status:** Production Ready — 95%+ Lynis Feature Parity  
**Special Thanks:** Paramiko team, pytest community, Python security tools ecosystem, Lynis project inspiration

---

## Enterprise Linux Security Assessment Platform

[![Production Ready](https://img.shields.io/badge/status-production%20ready-success)](https://github.com)
[![Version](https://img.shields.io/badge/version-4.0.1-blue)](https://github.com)
[![Tests](https://img.shields.io/badge/tests-offline%20suite-success)](https://github.com)
[![Lynis Parity](https://img.shields.io/badge/lynis%20parity-95%25-brightgreen)](https://github.com)
[![Docker](https://img.shields.io/badge/docker-supported-blue)](https://docker.com)

### Built with ❤️ for security professionals worldwide

Achieving enterprise-grade security assessment with the simplicity of agentless SSH

---

## Redacted Reports for Sharing

Use `--redact` to strip identifying values from the report this run emits
(printed to stdout or written via `--output`). It is opt-in: without the
flag, and for stored/dashboard reports, output is unchanged.

```bash
auditless web.example.com admin --ask-password \
  --format md --redact hosts,ips,users --output shared-report.md
```

- `hosts` replaces the report hostname with `[REDACTED-HOST]` across text,
  Markdown, JSON, HTML, SARIF and JUnit output, including hostnames embedded
  in finding details and compliance evidence exports.
- `ips` replaces valid IPv4/IPv6 literals, including IPv6-mapped IPv4
  (such as `::ffff:192.0.2.1`) as one placeholder, with
  `[REDACTED-IP]` while leaving version numbers, timestamps, CIDR
  suffixes and MACs intact.
- `users` replaces usernames in the logged-in and SSH-login fields with
  `[REDACTED-USER]`.

Unknown kinds are rejected with a clear CLI error; redaction never changes
the stored report or the hardening index.

Redaction is a best-effort text transform, not a guarantee that no
identifying data remains. Non-standard IPv4 spellings (octal or integer
forms), addresses hidden in hostnames or encoded payloads, and usernames
outside the recognised login phrases are not rewritten. Review a report
before sharing it outside your team.

---

## Webhook signature verification

Scheduled-scan webhooks can be HMAC-signed by setting
`AUDITLESS_WEBHOOK_SECRET` on the Auditless server. Each delivery then
carries `X-Auditless-Signature: sha256=<hex>` over the exact request
body. See [docs/WEBHOOK_VERIFICATION.md](docs/WEBHOOK_VERIFICATION.md)
for a copy-paste receiver check and replay guidance.

---

## Dashboard theme and printed reports

The dashboard uses a dark theme by default, or light when the operating
system prefers it. The header button switches themes and remembers the
choice in the browser.

Rendered reports have a **Print report** button. The print stylesheet
hides scan controls and other panels, and prints the report on white
paper with page-break-friendly tables.

An HTML report rendered with `--format html` is a single file that opens
without a network connection and prints cleanly from a browser. CSS is
inline, there are no scripts or external assets, and host-controlled text
is HTML-escaped. It includes summary, category, check and open-port
sections plus a print stylesheet.

A PDF report rendered with `--format pdf` carries the same sections and
uses only built-in PDF fonts, so it can be generated on an air-gapped host
or attached to a ticket without a browser. Large reports paginate
automatically, and the dashboard exposes both formats for stored reports.

---

## SSH channel-open retries

Parallel scans can briefly exceed OpenSSH's per-connection channel limit
(`MaxSessions`), which paramiko reports as
`SSHException: Unable to open channel.` Auditless retries that error and
channel-open timeouts up to three times with a short backoff; authentication
and negotiation errors still fail fast. See
[docs/SSH_CHANNEL_LIMITS.md](docs/SSH_CHANNEL_LIMITS.md) for the retry rules
and the `sshd_config` limits to review on constrained targets.

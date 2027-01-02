# Changelog

All notable changes to Auditless are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Host tags / groups with fleet rollups: `tags` on host create, update,
  import and export (normalized lowercase, bounded length and count) with
  SQLite persistence plus legacy-DB migration. `GET /api/hosts?tag=...`
  and `GET /api/fleet?tag=...` filter by tag, while
  `GET /api/fleet/groups` aggregates host/scanned counts, average/min/max
  latest hardening index and latest report time per tag, with
  `ApiClient.list_hosts(tag=...)`, `fleet(tag=...)` and
  `fleet_groups()` parity plus offline API/store/import tests
  (roadmap 32).
- Scheduler maintenance windows: `AUDITLESS_MAINTENANCE_WINDOWS` accepts
  semicolon-separated UTC windows (`sat,sun 02:00-05:00`, `mon-fri
  23:00-00:30`, `daily 01:00-02:00`) and suppresses scheduled webhook
  alerts while a window is active. Scans still run and persist their
  reports, each suppression is recorded as an `alert.suppressed` audit
  record, digest delivery retries after the window ends, and
  `GET /api/scheduler/status` reports configured windows, the active
  window and config errors (roadmap 57).
- Fleet scan queue with priorities and cancellation:
  `POST /api/fleet/scan` accepts `priority` (0–10, higher first) and
  optional per-host `host_priorities`, queues work behind the bounded
  worker pool, and `GET /api/fleet/queue` lists running then queued jobs
  in priority order. `POST /api/scans/{id}/cancel` cancels queued jobs
  immediately and discards the report of a running scan cooperatively
  (terminal `canceled` status, `409` for finished jobs, `scan.cancel`
  audit record, no persisted report), with `ApiClient.fleet_scan`,
  `fleet_queue` and `cancel_scan` parity plus offline queue tests
  (roadmap 49).
- Compliance waivers (risk acceptance): `GET/POST
  /api/compliance/v1/hosts/{id}/waivers` and `DELETE
  /api/compliance/v1/waivers/{id}` (plus `ApiClient` methods and a dashboard
  card) record a control, framework, reason, named approver and future expiry
  in the SQLite store and audit trail. Active waivers keep the original
  verdict visible but exclude waived controls from section/overall score
  denominators, expire automatically, support one active waiver per control,
  and are listed with active/expired/revoked status (roadmap 79).
- Dashboard accessibility and mobile layout pass: skip-to-content link,
  semantic header/main landmarks, labels or `aria-label` names on every
  form control, live-region scan status, visible focus outlines,
  keyboard-operable action links and heatmap tiles, and responsive
  single-column/mobile styles (roadmap 38).
- CLI watch mode: `auditless HOST USER PASS --watch SECONDS` rescans on an
  interval with a live terminal dashboard (hardening index, delta vs the
  previous cycle, check counts, top risks and next actions), reuses one
  password prompt across cycles, retries failed cycles while keeping the
  last successful baseline for deltas, and writes the latest JSON report
  with `--output` (roadmap 118).
- Compliance PDF attestation packs: `auditless compliance attestation
  REPORT.json [--framework ...] [--format pdf|json] [--redact ...]`
  records scope, method, pinned framework/tool versions, control verdicts,
  extended reasons and SHA-256 hashes of the source report, framework
  mapping and evidence, deterministically and offline (roadmap 78).
- PDF report export: `--format pdf` writes a deterministic, printable PDF
  with no new runtime dependency, and stored reports can be re-rendered as
  PDF or HTML through `GET /api/reports/{id}/report`. All `--redact` kinds
  apply before the PDF is generated (roadmap 104).
- Custom Pylint checker (`auditless/pylint_check_authoring.py`) enforces
  the check-authoring rules on every `check_*` function: literal
  category, registry or literal test ID, and a non-empty remediation
  hint on each result helper call (roadmap 147).
- Compliance controls now link failed and warning checks to matching
  remediation fixes: host compliance and evidence payloads include
  per-control `remediations` metadata plus the source `report_id`, and
  the dashboard control table opens the propose/approve fix flow for a
  failed control (roadmap 80).
- Remediation risk-badge taxonomy expanded with `reboot`,
  `data-loss-risk` and `irreversible` (primary or secondary
  `risk_badges`), plus per-badge approval policies: higher-risk badges
  require typed confirmation, are refused by non-interactive Ansible,
  Puppet and Chef exports, and are surfaced in the catalog APIs, CLI
  metadata and dashboard proposal chips (roadmap 84).
- Remediation metrics on the fleet dashboard and
  `GET /api/remediation/metrics`: aggregates proposals, applies,
  preflight failures, verification outcomes, per-fix success rate and
  MTTR from the audit trail, with an ApiClient method and offline tests
  (roadmap 102).
- PCI-DSS v4.0 compliance overlay expanded to all twelve requirement
  sections and 94 mapped test IDs, with a `coverage_statement` in the
  controls API and dashboard coverage card naming the explicit manual
  gaps (Requirements 3 and 12, and physical controls beyond removable
  media) (roadmap 71).
- Custom compliance framework authoring: `auditless compliance lint
  FRAMEWORK.yaml` validates a YAML framework (sections, controls,
  direct/partial test-ID mappings and explicit unmapped reasons) offline
  against the canonical registry, with `docs/COMPLIANCE_AUTHORING.md`
  and an example baseline (roadmap 72).
- HIPAA Security Rule technical-safeguards overlay (`hipaa@2013`): maps
  shipped checks to 45 CFR §164.312 access control, audit controls,
  integrity, authentication and transmission security, with explicit
  gaps for manual and administrative safeguards (roadmap 70).
- `auditless checks list` filters by `--category`/`--severity`;
  `checks list`, `fix list` and `summary` support JSON output,
  `checks show TEST-ID` prints details; unknown IDs exit non-zero
  (roadmap 162, 165-167, 169). `--redact hosts` hides hostnames as
  `[REDACTED-HOST]` in reports/evidence (roadmap 168).
- CI exit-policy flags for scans: `--fail-on-fail`, `--fail-on-warn`
  and `--fail-on-unknown` make the CLI exit 1 on the selected finding
  statuses without parsing JSON. A completed scan still exits 0 by
  default; once any flag is used FAIL findings always count, and
  `--fail-on-warn`/`--fail-on-unknown` add WARN/UNKNOWN respectively
  (roadmap 161).
- `auditless report verify REPORT.json` validates an archived report
  offline before ingest or archival: it pins the schema version
  (`scan_info.schema_version`, now emitted as `1.0`), checks every
  required section, result status and open-port entry, prints all
  problems, and exits 1 on invalid input (2 on unreadable/malformed
  JSON). `-` reads the report from stdin (roadmap 160).
- Per-control compliance evidence export
  (`GET /api/compliance/v1/hosts/{id}/evidence`): every contributing
  test ID, status and human-readable detail behind a control verdict,
  with the same `ips`/`users` redaction kinds as the CLI `--redact`
  flag for safe sharing (roadmap 73).
- Live scan progress via Server-Sent Events
  (`GET /api/scans/{id}/events`): the endpoint streams sanitized status
  frames until the scan finishes, and the dashboard uses `EventSource`
  with automatic fallback to the existing poll loop (roadmap 26).
- Per-host compliance trend (`GET /api/compliance/v1/hosts/{id}/trend`,
  legacy alias `/api/hosts/{id}/compliance/trend`): scores recent
  completed reports oldest-first with overall and per-section deltas,
  and the dashboard Compliance trend card renders the history and
  section changes for the selected host (roadmap 74).
- Per-host scan timeline drill-down: fleet trend points and the report
  history list below the sparkline open the archived report, with
  keyboard support (roadmap 30).
- Bulk host import and export (`POST /api/hosts/import`,
  `GET /api/hosts/export`) for CSV, TSV, and JSON. Invalid rows are
  reported and skipped; passwords and private keys are not stored.
  The dashboard Saved hosts card uses the same endpoints (roadmap 27).
- Scheduled-scan webhooks now adapt to the receiver: Slack incoming
  webhooks, Microsoft Teams MessageCards, and PagerDuty Events API v2
  triggers with stable dedup keys. Generic URLs keep the raw JSON
  payload (roadmap 109). See `docs/NOTIFIERS.md`.
- SOC 2 Trust Services Criteria CC7 overlay (`soc2-cc7`): maps shipped
  checks to configuration-change detection (CC7.1), anomaly and
  integrity monitoring (CC7.2), audit evidence (CC7.3) and
  recovery/availability (CC7.5), with explicit unmapped reasons
  (roadmap 68).
- ISO/IEC 27001:2022 Annex A overlay (`iso27001@2022`): maps shipped
  checks to access, authentication, records, capacity, malware,
  vulnerability, configuration, logging, monitoring, cryptography and
  application controls, while leaving organizational, people and
  physical controls as explicit gaps (roadmap 69).

### Changed

- Added offline edge-case tests for `auditless/sbom.py`: empty component
  lists, duplicate and unusual package names and versions (PEP 503
  normalization, percent-encoded purls), deterministic output ordering
  and invalid requirement/timestamp inputs. No behavior changes
  (issue 349).
- Added offline edge-case tests for the `auditless/__main__.py` entry
  point: help output, unknown and missing arguments, exit-code
  propagation, and subcommand dispatch with the heavy work mocked and
  SSH blocked, so the module entry point stays offline and deterministic.
  No behavior changes (issue 353).
- Added offline edge-case tests for `auditless/executive.py`: empty scan
  results, all-pass and all-fail fleets, severity rollups (FAIL above WARN,
  pass/unknown excluded), score/exposure boundary clamping and four-decimal
  rounding, and stable output across repeated renders and input
  permutations. No behavior changes (issue 350).
- Added offline edge-case tests for `auditless/client.py` with every
  network call mocked: request building (URL, query params, JSON payload,
  scheme guard), timeout plumbing and `wait_for` retry polling, non-2xx
  responses (status/body, truncation, invalid UTF-8, file cleanup),
  malformed JSON bodies and Bearer auth header handling. No behavior
  changes (issue 346).
- Extended the scheduler unit tests to cover next-run computation
  (`mark_schedule_run` and cron-change refresh), disabled/re-enabled
  schedules in the run loop and status snapshot, and invalid cron
  rejection on `update_schedule`. No behavior changes.
- Refreshed `ROADMAP.md` after the 160–164 follow-up wave merged: those
  five items are marked delivered, and a new small next-up wave
  (165–169) covers check detail, fix catalog, JSON executive summaries,
  hostname redaction and catalog filters. A roadmap test now keeps the
  next-up wave scoped to loop-sized (S) items.
- Refreshed `ROADMAP.md` against `main`: twelve delivered items are now
  checked with verification notes, open work is marked in flight, and
  five small follow-ups (160–164) were added. A roadmap test now keeps
  the summary counts, item shape and in-flight annotations honest.

### Fixed

- The markdown baseline check now reports each new finding with its exact
  `file:line RULE` (allowing for shifted baseline line numbers), and the
  contributing guide documents wrapping Markdown to 80 columns with blank
  lines around headings.
- Profile loading rejects a non-mapping document, a string `skip_tests`
  (previously turned into a character set) and a non-integer or
  non-positive `timeout` / `command_timeout` with a readable
  `ValueError`. Unknown test IDs and overlapping `only_tests` /
  `skip_tests` warn, while invalid `fim_max_age_days` and
  `tls_cert_warn_days` still fall back to their defaults. `--profile`
  reports malformed YAML (`yaml.YAMLError`) and continues the scan
  instead of printing a traceback (roadmap 171).
- Port inputs are limited to 1–65535. `scan_ports` drops 0, negatives,
  non-integers and values such as 70000 before `socket.getaddrinfo`
  (which wraps 70000 to 4464). `parse_ports`, the `--port`, `--jump-port`
  and `--serve-port` flags, host and scan API models, and
  `Store.upsert_host` reject the same values (roadmap 172).
- Database backup snapshots now use the full nanosecond fraction in their
  filename, keeping lexicographic newest-first pruning deterministic on
  filesystems with coarse mtime resolution.
- Report redaction (`--redact ips`) now replaces an IPv6-mapped IPv4
  literal such as `::ffff:192.0.2.128` as one `[REDACTED-IP]`
  placeholder instead of leaving the `::ffff:` prefix visible.
  Regression fixtures cover mapped addresses, CIDR suffix preservation
  and MAC addresses, and the README records the remaining best-effort
  limitations (roadmap 163).

## [4.0.0] - 2026-11-21

### BREAKING

- Package rename completed: the import package, module path, console
  script and config locations now use the `auditless` name. The
  compatibility shim, legacy console alias and config fallbacks were
  removed. See `docs/MIGRATION_v4.md`.
- SSH strict host-key checking is now default-on (`--strict-host-key-
  checking` default `True`; `--no-strict-host-key-checking` opts out;
  API `strict_host_key_checking` defaults `True`). Scans against
  unknown hosts now fail closed with `ssh-keyscan` guidance. Populate
  `~/.ssh/known_hosts` before upgrading (see README “SSH Host Key
  Management”).

### Changed

- Unprivileged scans (non-root, no sudo, no password) now mark the
  four root-only checks (stale/recent accounts, sudo usage, privilege
  vectors) as `unknown` results under a Privilege category instead of
  reporting PASS on unreadable sources. Privileged scans unchanged.
- Severity re-grade (FAIL = active compromise / remotely exploitable /
  missing critical control; WARN = hardening gap). Upgraded to FAIL:
  DBS-1002 anonymous MySQL accounts (auth bypass, exploited in the
  wild), DBS-1004 PostgreSQL trust auth (passwordless DB access),
  AUTH-9234 extra UID 0 accounts (backdoor indicator). Downgraded to
  WARN: FS-3011 missing /tmp noexec, HTTP-6503 missing security
  headers, HTTP redirect missing, directory listing enabled (each
  needs a second vector to exploit), DBS-1007 no backup evidence
  (operational, not compromise), DNSSEC absent (integrity hardening).
- Wrong sudo passwords now fail fast: with a password given, the scan
  verifies `sudo -S true` up front and aborts with an actionable error
  instead of degrading all sudo-gated checks one by one.
- New `unknown` check status (❓): unprivileged-skipped, timed-out,
  and crashed checks no longer masquerade as WARN/FAIL — they are
  counted separately and excluded from hardening-index math (overall
  and per-category) and compliance verdicts/averages. Same for the
  scan-deadline truncation marker.
- ACCT-5006 log-retention stage 2: auth/syslog/audit configs are now
  audited for rotate/maxage directives, world-writable `create` modes,
  world-writable live log files, and stale logrotate status; a config
  file's presence alone no longer passes.
- ACCT-5007 journald persistence: new check verifies `Storage=persistent`
  (or `auto` with `/var/log/journal`), a configured journal size limit
  (`SystemMaxUse`/`SystemKeepFree` and friends) and off-host forwarding
  via journal-upload, rsyslog or syslog-ng. Commented-out directives are
  ignored, drop-in overrides win, and failed probes return `unknown`.
- PHP-2320 PHP hardening stage 2: effective `php -i` and PHP-FPM pool
  configs are audited for an exact dangerous `disable_functions` allowlist,
  URL inclusion, session-cookie and opcache API settings, and FPM pools
  running as root, listening on all interfaces or with world-writable
  sockets. A failed probe returns `unknown`.
- New checks: AUTH-9341 sudoers drop-in auditing, AUTH-9350 PAM
  faillock/pwquality completeness, SSH-7408 sshd hardening directives
  (AllowUsers/AllowGroups, MaxAuthTries, LoginGraceTime, ClientAlive),
  BOOT-5124 Secure Boot state plus module signature enforcement,
  KRNL-5790 kernel livepatch status (report-only: active passes,
  idle warns, absent tooling is unknown — never FAIL),
  KERN-5822 extended sysctl pass (unprivileged BPF, userns clone,
  forwarding, hardlink/symlink protection, SYN cookies, perf paranoia),
  FINT-4316 FIM database freshness (AIDE/Tripwire DB age + schedule,
  Samhain/OSSEC daemons — presence alone no longer passes),
  USB-1000 USB device authorization (usbcore.authorized_default,
  USBGuard policy, UDISKS rules; no-USB hosts pass as not applicable),
  FIRE-4512 firewall rich-rules audit (default-deny, loopback,
  established, logging across ufw/firewalld/nftables/iptables),
  NETW-3030 socket-to-package attribution (ss pid to dpkg/rpm owner;
  unpackaged /tmp or deleted-exe listeners warn as possible rogues),
  SCHD-7230 cron/at allow-deny audit (missing allow/deny files warn;
  world-writable job paths flagged as persistence vectors).

### Deprecated

- Deprecated console alias: emitted a notice pointing at `auditless`.
  Removed in 4.0.

### Added

- Fleet heatmap: a treemap card in the dashboard with a host/issue toggle.
  `GET /api/fleet/heatmap?mode=host|issue` groups tiles by subnet or check
  category, sizes them by finding weight or affected-host count, and
  colours them by hardening index or worst status. Raw check details and
  credentials are never included in the response.
- Range scanning: the New scan card accepts a network range (CIDR, hyphen
  range or single IP), probes it for open SSH, and launches one bounded
  scan per reachable host with per-host progress. New
  `POST /api/scans/range` and `ApiClient.range_scan()` return a discovery
  summary plus job ids. Ranges are capped (256 addresses by default) and
  no credentials are used during the port probe.

- Fleet operations helpers: `ops/onboard_fleet.py` registers hosts from a
  TSV/CSV inventory and/or runs one baseline scan each through the public
  API; `ops/serve.sh` / `ops/stop.sh` manage a loopback dashboard with a
  pidfile. Documented in `ops/README.md` with a generic sequencing guide in
  `docs/FLEET_PLAYBOOK.md`. Inventories, credentials and baseline summaries
  are intentionally local-only and are never written to git.

## [2.5.3] - 2026-11-05

### Fixed

- Release verify chain: cosign-native SPDX SBOM attestation
  (buildx attestations are not cosign-readable) and `slsa-verifier`
  for buildx SLSA provenance; first fully green signed release.

## [2.5.2] - 2026-11-05

### Fixed

- Release pipeline: GHCR login in sign-image job so cosign can push
  the signature (fixes UNAUTHENTICATED on v2.5.1); first fully
  signed + verified release.

## [2.5.1] - 2026-11-05

### Fixed

- Release pipeline signs with lowercase digest refs (registry rejects
  uppercase); first fully signed + verified release.

## [2.5.0] - 2026-11-05

### Added

**Supply chain (SLSA Level 3)**
- SBOM + SLSA provenance attestations on every image build
- Keyless cosign signatures with a verify gate (signature,
  attestation, SBOM download, boot smoke test) before releases count
- OpenSSF Scorecard workflow; 10 OSV vulnerabilities closed by
  raising dependency floors; all actions SHA-pinned with Dependabot

## [2.4.0] - 2026-11-05

### Added

**Operator trust**
- Fernet-encrypted secrets at rest (SSH keys, webhook URLs) with
  migration, rotation, and boot refusal on invalid keys
- Named API tokens with last-used tracking; hash-chained operator
  audit trail with verifier (API + UI)

**Fleet scale**
- Bastion jump hosts (direct-tcpip tunnels, per-type keys, 2-hop e2e)
- Parallel fleet scans over a bounded pool (3.0x measured), fleet
  benchmark script, CLI jump flags

**Compliance expansion**
- CIS Debian 12 + RHEL 9 mappings, PCI-DSS 4.0 overlay, distro
  auto-detection, per-framework API/UI/client support

## [2.3.0] - 2026-11-04

### Added

**Fleet automation**
- Unattended cron schedules per saved host with regression/threshold/
  always/never webhook policies, hardening trends, and fleet overview
  (API, UI charts, `--no-scheduler` opt-out)
- Scheduler production gaps closed: overlap guard, webhook retries,
  SQLite snapshots (daily auto + endpoint), log rotation

**Compliance & remediation**
- Runtime test-ID registry (50 checks locked by tests)
- CIS Ubuntu Linux 22.04 v2.0.0 scoring (API + UI, best effort with
  explicit unmapped list)
- Guided remediation: propose dry-runs, approve + apply over SSH,
  automatic verification rescan (5 fixes, authoring guide)

**Platform**
- Bearer-token API auth, env-driven bind (`AUDITLESS_HOST/_PORT`),
  persistent compose stack, containerized e2e suite (14 tests),
  multi-arch images, full lint gates (black/ruff/pylint/mypy/bandit)

## [2.0.0] - 2026-01-10

### Added

**Major Features (95% Lynis Parity Achievement)**
- ✨ **Test ID System** - Lynis-compatible test identifiers (e.g., STOR-6310, AUTH-9328) for all 53 checks
- 📊 **JSON Output Format** - Machine-readable structured output via `--format json`
- ⚙️ **Profile/Configuration System** - YAML-based scan profiles for test filtering and customization
- 🎯 **Test Skip Functionality** - Skip tests by ID or category via profile configuration
- 🔍 **Enhanced Check Coverage** - Expanded from 36 to 53+ security checks across 20+ categories

**New Security Checks**
- Boot/kernel hardening (GRUB password, sysctl parameters)
- File integrity monitoring tools (AIDE, Tripwire, OSSEC)
- Package manager security (GPG verification)
- Logging and auditing (syslog, rsyslog, auditd)
- MAC systems (SELinux, AppArmor enforcement)
- Security tools detection (fail2ban, ClamAV, IDS/IPS)
- File system security (mount options: noexec, nosuid, nodev)
- Shell security (umask, TMOUT, history configuration)
- Compiler presence warnings on production systems
- Legacy service detection (telnet, rsh, FTP)
- USB storage control auditing
- Web server security (Apache/Nginx configuration)
- Database security (MySQL/PostgreSQL hardening)
- Mail server security (Postfix/Exim/Sendmail)
- PHP security configuration
- DNS configuration validation

**API & Output Enhancements**
- `render_report_json()` function with comprehensive scan data structure
- Test ID field in `CheckResult` dataclass
- Profile auto-discovery from multiple default paths
- `--profile` CLI argument for YAML configuration files
- Graceful degradation when PyYAML not installed

**Testing**
- 20+ new unit tests for JSON output, profiles, and configuration
- All tests passing (127+ total tests)
- Test coverage for new features

**Documentation**
- Added FEATURES_ADDED.md with detailed feature documentation
- Updated README with JSON output examples
- Profile/configuration usage guide
- CI/CD integration examples
- PyYAML dependency documentation
- Updated Lynis comparison table (95% parity achieved)

### Changed
- CLI now supports `--format {text|md|json}` (was `{text|md}`)
- Enhanced CLI with `--profile` argument
- Updated requirements.txt to include pyyaml>=6.0

### Fixed
- Type hints improved for better IDE support
- Import organization cleanup
- Linting issues resolved in new modules

## [1.0.0] - 2026-01-09

### Added

**Core Features**
- ✨ 36+ comprehensive security assessments across 12 security domains
- 🔒 Agentless SSH-based scanning (no agent installation required)
- 🎯 Advanced threat detection (reverse shells, crypto miners, rootkits)
- 📊 Vulnerability assessment (privilege escalation, weak configurations)
- 💻 System health monitoring (disk, memory, CPU, processes)
- 📋 Professional reporting in text and Markdown formats
- 🐳 Full Docker and Kubernetes support
- ⚙️ Configurable timeouts for high-latency networks

**Security Checks**
- Malware/backdoor detection (reverse shells, miners, rootkits)
- Privilege escalation vector identification
- Weak password policy detection
- Container escape indicator scanning
- Network security analysis (ARP spoofing, DNS tampering)
- File integrity monitoring (SUID binaries, world-writable files)
- Log tampering detection
- Suspicious network connection tracking

**Testing & Quality**
- 107 comprehensive unit tests (100% pass rate)
- 66% code coverage (100% on critical modules)
- Zero linting errors (ruff + black)
- Production-ready code quality

**Documentation**
- Professional README with 15+ sections
- Quick start guide
- Complete security check reference
- Docker deployment guide
- Development guide with examples
- Integration examples (Ansible, Nagios, Kubernetes)

**Integration**
- Docker and Docker Compose support
- Kubernetes CronJob examples
- Ansible playbook examples
- Nagios/Icinga plugin examples

---

## Future Roadmap

### [1.1.0] (Planned)
- Configuration file support (`.linuxhealth.json`)
- Baseline comparison mode (detect changes)
- Results database export (JSON/CSV)
- Custom check plugin system
- Parallel check execution
- Multi-host orchestration script

### [1.2.0] (Planned)
- SSH key-based authentication (optional password-less auth)
- Results caching for repeated scans
- Detailed remediation guidance expansion
- Helm chart for Kubernetes deployment
- Integration with Prometheus metrics

### [2.0.0] (Future)
- Agent-based scanning mode (optional)
- Windows system support
- Cloud platform scanning (AWS, Azure, GCP)
- REST API for integrations
- Web-based dashboard

---

## How to Upgrade

### From v0.x to v1.0.0

No breaking changes! All v0.x commands work with v1.0.0:

```bash
pip install --upgrade auditless
```

Then use as normal:

```bash
python -m auditless host user password
```

---

## Security Advisory

### Version 1.0.0 Security Status
- ✅ All dependencies audited
- ✅ No known vulnerabilities
- ✅ Read-only operations only
- ✅ SSH over encrypted connections

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

## Contributors

Thanks to all contributors who made this release possible!

- **Greg B** - Lead Developer
- **Community Feedback** - Alpha testing and suggestions

---

## Support

- 📖 **Documentation:** See [README.md](README.md)
- 🐛 **Report Bugs:** [GitHub Issues](https://github.com/Greg-2600/auditless/issues)
- 💬 **Discussions:** [GitHub Discussions](https://github.com/Greg-2600/auditless/discussions)
- 🔒 **Security:** See [SECURITY.md](SECURITY.md)

---

[1.0.0]: https://github.com/Greg-2600/auditless/releases/tag/v1.0.0

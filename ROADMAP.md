# Auditless Roadmap — v2 (Rebuilt 2026-11-12)

> Canonical repo: `Greg-2600/auditless`. Rebuilt from the 200-item v1
> (53 shipped at the time, carried below as checked theme boxes; all 147
> pending intents preserved, plus review candidates C-01…C-05 folded in).
> Last refreshed 2026-12-17; delivered items were verified in code and
> tests, not just by merge history. The 160–169 wave is delivered; the
> new 170–174 wave is queued basics first (correctness/validation, then
> packaging hygiene and setup docs).
> Status: **111 shipped / 63 pending** (174 items). Suite: **1972 passed / 16 skipped** (e2e in CI).
> Gates: ruff / black / mypy / pylint 10.00 / bandit HIGH-only — all green.
> This file is the single prioritized backlog. Check a box only when the
> work is merged to `main`.
> Priority: **P1 = v2.6.0 (next)**, **P2 = v3.0.0 (following)**,
> **P3 = release/ops/integrations**, **P4 = backlog / polish**.
> Every 10 completed items the loop runs `/roadmap-review` (quality,
> stability, security, wow factor) and writes `ROADMAP-REVIEW-<NNN>.md`;
> numbering is sequential 1–N and locked by test — future candidates
> live in reviews until the next backlog is cut.

How to read: `— [P1] description \`area\` (effort: S/M/L)`. Effort S ≤ 1 day, M = 2–5 days, L ≥ 1 week.

---

## Shipped (do not reopen — condensed from v1 items 1–51, 80, 177)

- [x] 1 — [P0] Naming/branding/packaging block: `Auditless` canonical, Docker/GHCR naming, egg-info + metadata hygiene. `docs` (effort: L)
- [x] 2 — [P1] Engine core: parallel checks (`--jobs`, ≥2× perf gate), SSH pool + retry/backoff, strict host keys by default, timeouts + deadline + partial reports, output cache, `--max-output-bytes`. `engine` (effort: L)
- [x] 3 — [P1] Scanner depth: IPv6, banner grabbing, distro helper, privilege model (`unknown` results), real test-ID registry, profiles + lint, deterministic reports. `checks` (effort: L)
- [x] 4 — [P1] Quality gates: false-positive harness, severity re-grade, `sudo -n` discipline, unknown/skipped status + scoring math, Selenium UI e2e. `tests` (effort: L)
- [x] 5 — [P1] Auth checks: sudoers.d auditing (`AUTH-9341`), PAM faillock/pwquality (`AUTH-9350`), sshd hardening directives (`SSH-7408`). `checks` (effort: M)
- [x] 6 — [P1] Boot/kernel checks: Secure Boot + `module.sig_enforce` (`BOOT-5124`), report-only livepatch (`KRNL-5790`), extended sysctl (`KERN-5822`). `checks` (effort: M)
- [x] 7 — [P1] Integrity checks: FIM database freshness (`FINT-4316`), USB device authorization (`USB-1000`). `checks` (effort: M)
- [x] 8 — [P1] Network checks: firewall rich rules (`FIRE-4512`), socket→process→package attribution (`NETW-3030`). `checks` (effort: M)
- [x] 9 — [P1] Scheduler presence: cron/at allow-deny + world-writable job detection (`SCHD-7230`). `checks` (effort: S)
- [x] 10 — [P1] `SECURITY.md` release-verification parameterized by `VERSION` (was v1 item 177, duplicate of naming pass). `docs` (effort: S)
- [x] 11 — [P4] Process: milestone reviews every 10 items, roadmap-worker skill, roadmap quality passes. `process` (effort: S)

History: v1 items, per-item merges, and review `ROADMAP-REVIEW-050.md` remain in git. Naming rationale lives in `docs/NAMING.md`.

---

## v2.6.0 — Checks wave 2 (12–22)

Each item = check + test IDs + fixtures + docs. Registry (`test_ids.py`) is authoritative.

- [x] 12 — [P1] Logrotate presence + auth/syslog rotation config. `checks` (effort: S)
- [x] 13 — [P1] Journald persistence (`Storage=persistent`, `SystemMaxUse`, forwarding). `checks` (effort: S) (done: ACCT-5007 audits storage, size limits, forwarding)
- [x] 14 — [P1] PHP-FPM / opcache / `disable_functions` audit (where PHP present). `checks` (effort: S) (done: PHP-2320 stage 2 audits FPM pools, opcache API, exact disable_functions)
- [x] 15 — [P1] Redis/Memcached/Elasticsearch bind + auth checks (no open `0.0.0.0` without password). `checks` (effort: M) (done: DBS-1008 fails non-loopback Redis/Memcached/Elasticsearch without auth, passes loopback/authenticated configs, and skips cleanly when absent)
- [x] 16 — [P1] TLS certificate expiry scan for local services (not just web: mail, DB). `checks` (effort: M) (done: TLS-4500 finds certs referenced by Postfix/Dovecot/PostgreSQL/MySQL/Nginx/Apache configs, reads notAfter via openssl x509, fails expired and warns within a configurable 30-day default, and passes cleanly when none are found)
- [x] 17 — [P1] World-writable + SUID/SGID combined triage with package-owned allowlist to cut noise. `checks` (effort: M) (done: FILE-7525 fails unpackaged privileged/writable files, warns on packaged world-write drift, and passes package-owned SUID/SGID defaults)
- [x] 18 — [P1] Container runtime socket exposure (`/var/run/docker.sock` perms, Podman socket, containerd). `checks` (effort: S) (done: CONT-8107 fails world-accessible sockets, warns on group write outside root/docker/podman/containerd, and passes CIS-compliant root-owned runtime-group defaults)
- [x] 19 — [P1] Kubernetes kubelet/node CIS-lite (anonymous-auth, read-only-port, event qps) when kubelet detected. `checks` (effort: M) (done: CONT-8108 reads kubelet config files and service flags, fails anonymous auth or an exposed read-only port, warns on positive event-qps, and passes cleanly when kubelet is absent)
- [x] 20 — [P1] Time sync extended (chrony `nts`, NTS sources, `timedatectl` NTP active, max skew). `checks` (effort: S) (done: TIME-3105 audits NTP active/sync, chrony NTS sources, and skew >1s report-only)
- [x] 21 — [P1] Livepatch × reboot-required correlation: a livepatched host pending reboot (`KERN-5830`) scores softer than one without. `checks` (effort: S) (done: KERN-5830 probes canonical-livepatch/kpatch/sysfs and passes a pending reboot when a patch is active; no livepatch keeps the existing warning)
- [x] 22 — [P1] FIM database-age threshold (`90d` today) profile-configurable instead of hardcoded. `checks` (effort: S) (done: `fim_max_age_days` profile setting drives AIDE/Tripwire freshness with 90-day default and validated fallback)

---

## v2.6.0 — Platform: API, dashboard, UI (23–41)

- [ ] 23 — [P1] Token auth on by default when `AUDITLESS_TOKEN` set — audit remaining unauthenticated `/api/*` routes; add test matrix; lock timing-safe compare (`hmac.compare_digest`) with a test; assert tokens/secrets never hit logs. `api` (effort: M)
- [ ] 24 — [P1] RBAC-lite: `viewer` vs `operator` tokens (view vs scan/remediate/rotate). `api` (effort: M)
- [x] 25 — [P1] Pagination + filtering on `/api/reports`, `/api/hosts`, `/api/scans` (limit/offset, status, host, date range). `api` (effort: M) (done: list endpoints accept bounded limit/offset plus status, host and since/until filters with 4xx validation; defaults unchanged and client parity tests cover the new parameters)
- [x] 26 — [P1] Live scan progress via WebSocket/SSE (`/api/scans/{id}/events`) instead of poll-only. `api` (effort: M) (done: `GET /api/scans/{id}/events` streams sanitized `status` frames until a terminal `done`/`error` frame, the dashboard uses `EventSource` with a poll fallback, and the client/API/UI parity tests cover the new route)
- [x] 27 — [P1] Bulk host import (CSV/JSON) + export; validation errors reported per-row. `dashboard` (effort: M) (done: `POST /api/hosts/import` accepts CSV/TSV or JSON, reports per-row errors without dropping valid rows, and `GET /api/hosts/export` downloads the inventory; the Saved hosts card imports and exports both formats)
- [x] 28 — [P1] Global search (hosts, reports, check IDs, CVE strings) with keyboard shortcut. `ui` (effort: M) (done: `GET /api/search` matches saved hosts, report hostnames and check fields, and the canonical test-ID registry; the dashboard card debounces queries and focuses with Ctrl/Cmd+K, returning only matched metadata, never raw evidence)
- [x] 29 — [P1] Saved report views (filters as shareable query strings). `ui` (effort: S) (done: saved-report card filters by host, status and UTC date range, syncs them to the page URL for sharing, and restores them on reload)
- [x] 30 — [P1] Per-host scan history timeline with index sparkline drill-down (click point → report). `ui` (effort: M) (done: the fleet trend chart's points are clickable and keyboard-focusable, and a chronological report list below the sparkline opens the selected archived report through `/api/reports/{id}`)
- [x] 31 — [P1] Compare any two reports from UI (today API-only `/api/diff` + one button path — make it first-class). `ui` (effort: S) (done: dedicated compare card filters reports by host, offers baseline/current selectors and reuses `/api/diff`; A/B shortcuts prefill it and host-controlled text is escaped)
- [x] 32 — [P1] Host groups / tags (prod/staging, team) with group-level fleet rollups. `api` (effort: M) (done: hosts persist normalized `tags`; `GET /api/hosts?tag=...` and `GET /api/fleet?tag=...` filter by tag, `GET /api/fleet/groups` rolls up host counts, average/min/max latest index and latest report time per tag, tags round-trip through CSV/JSON inventory import/export, and `ApiClient` mirrors every route)
- [x] 33 — [P1] API client (`client.py`) parity audit: every new endpoint gets a client method + test on day one. `api` (effort: S) (done: added stored-report re-render client method and an offline route/client parity test)
- [x] 34 — [P1] OpenAPI examples + error schema consistency (`application/problem+json` for all 4xx/5xx). `api` (effort: S) (done: HTTP, validation and framework errors return RFC 7807 problem+json with a shared OpenAPI Problem schema and 4XX/5XX examples on every operation)
- [x] 35 — [P1] Audit-trail UI viewer (hash chain, verify button mirrors `GET /api/audit/verify`). `ui` (effort: S) (done: the dashboard Audit trail card lists recent records and a Verify chain button reports valid/broken state from the existing API)
- [x] 36 — [P1] Token management UI (mint/revoke/last-used) — today API-only. `ui` (effort: M) (done: the API tokens card mints a token shown once, lists last-used metadata, and revokes named tokens through `/api/tokens`)
- [ ] 37 — [P1] Secrets migration/rotation UI affordances (today curl-only `POST /api/maintenance/*`). `ui` (effort: S)
- [x] 38 — [P1] Dashboard accessibility pass (keyboard nav, ARIA, contrast) + mobile layout. `ui` (effort: M) (done: the dashboard has a skip link, header/main landmarks, associated labels or aria-labels on every form control, live-region status output, focus-visible outlines, keyboard-operable action links and heatmap tiles, and a responsive mobile layout, locked by offline HTML tests)
- [x] 39 — [P1] Dark mode + print stylesheet for reports. `ui` (effort: S) (done: a persisted light/dark toggle follows the OS preference, and the report print button plus `@media print` stylesheet hide controls and chrome)
- [x] 40 — [P1] CSRF + session hardening review for cookie paths (if any added); document bearer-only rationale; add CSP / `X-Frame-Options` / `X-Content-Type-Options` headers + XSS review of host-controlled rendering (hostnames, check output). `security` (effort: S) (done: ADR-0004 records the bearer-only decision, every response adds CSP, `X-Frame-Options`, `X-Content-Type-Options` and `Referrer-Policy`, and host-controlled output is escaped; `tests/test_security_headers.py` locks the headers)
- [ ] 41 — [P1] Rate limiting on scan-start + auth endpoints (per-IP token bucket; `429` + `Retry-After`, covered by test). `api` (effort: S) (in flight: PR #136)

---

## v2.6.0 — Platform: fleet, SSH, store (42–60)

- [ ] 42 — [P2] Timezone-aware cron schedules (store TZ per schedule; DST-safe next-run; persisted `next_run` survives process restart — prove with restart test). `scheduler` (effort: M) (in flight: PR #233)
- [x] 43 — [P2] Schedule jitter + overlap guard audit (already partial — prove with contention tests). `scheduler` (effort: S) (done: `next_run` gets a stable per-schedule jitter of up to 30 seconds so identical crons spread out, and the running-set lock plus contention test prove overlapping ticks are skipped, never stacked)
- [ ] 44 — [P2] Webhook delivery log + dead-letter replay UI (today retry-only) + SSRF guard (deny private-range URLs unless explicitly allowlisted). `scheduler` (effort: M)
- [x] 45 — [P2] Webhook signing (HMAC) + receiver verification docs. `security` (effort: S) (done: scheduled-scan deliveries carry `X-Auditless-Signature: sha256=<hex>` over the exact body when `AUDITLESS_WEBHOOK_SECRET` is set, with receiver samples and replay notes in `docs/WEBHOOK_VERIFICATION.md`)
- [ ] 46 — [P2] Threshold policies per group (not just per host) + hysteresis (no flapping alerts). `scheduler` (effort: M)
- [x] 47 — [P2] Drift-alert digest mode (daily summary instead of per-run spam). `scheduler` (effort: S) (done: `notify_on=digest` batches a 24-hour window into one `scan.digest` event and records `digest.sent`, so restarts do not repeat the daily summary)
- [ ] 48 — [P2] Fleet concurrency auto-tuning (bounded pool already — add load-adaptive sizing + `--fleet-jobs`). `engine` (effort: M)
- [x] 49 — [P2] Fleet scan queue with priorities + cancellation. `api` (effort: M) (done: `POST /api/fleet/scan` queues work behind a bounded worker pool ordered by `priority`/`host_priorities`, `GET /api/fleet/queue` reports active jobs by priority, and `POST /api/scans/{id}/cancel` cancels queued jobs immediately or discards a running scan's report cooperatively with `scan.cancel` audit records; `ApiClient.fleet_scan`, `fleet_queue` and `cancel_scan` cover the routes)
- [x] 50 — [P2] Host health (SSH reachability) pre-check with cached status + last-seen. `dashboard` (effort: S) (done: `/api/fleet/health` probes saved hosts per SSH port with a 60-second cache, reports last-seen from the newest stored report, and the dashboard fleet table shows cached status with a forced-refresh action)
- [ ] 51 — [P2] Bastion 3-hop chains + per-hop key types audit; document `AllowTcpForwarding` requirement per hop. `ssh` (effort: M)
- [ ] 52 — [P2] SSH certificate auth support (in addition to keys/passwords). `ssh` (effort: M)
- [x] 53 — [P2] SSH channel-open failure handling: investigate e2e "Unable to open channel" under load; cover channel exhaustion in retry/backoff or document server limits (do not change code without a repro). `ssh` (effort: S) (done: repro shows paramiko raises plain `SSHException("Unable to open channel.")` rather than `ChannelException`; `_run()` now retries that and `Timeout opening channel.` with bounded backoff while other SSH errors still fail fast, and `docs/SSH_CHANNEL_LIMITS.md` documents `MaxSessions`/`MaxStartups` tuning)
- [ ] 54 — [P2] Kerberos/GSSAPI auth path (enterprise AD-joined fleets). `ssh` (effort: L)
- [ ] 55 — [P2] Offline/air-gap bundle (`auditless bundle` → run elsewhere → `auditless ingest`). `cli` (effort: M)
- [ ] 56 — [P2] `cron.py` ↔ `scheduler.py` consolidation (one scheduler; today two modules overlap). `scheduler` (effort: M)
- [x] 57 — [P2] Maintenance windows (suppress alerts during windows, still record). `scheduler` (effort: M) (done: `AUDITLESS_MAINTENANCE_WINDOWS` parses semicolon-separated UTC windows with day ranges and overnight spans; due scans still persist reports, webhook alerts are suppressed with an `alert.suppressed` audit record, digests retry after the window, and `/api/scheduler/status` exposes configured/active windows and config errors)
- [ ] 58 — [P2] Backup encryption + restore drill (`POST /api/maintenance/restore` tested in CI). `store` (effort: M)
- [ ] 59 — [P2] SQLite → Postgres optional backend (fleet-scale deployments) with migration path + parity test (same scan → same score on both). `store` (effort: L)
- [ ] 60 — [P2] Data retention policies (auto-prune old reports/snapshots/logs per policy). `store` (effort: M)
- [ ] 61 — [P2] Fleet tagging + dynamic inventory sync (AWS/GCP/Azure/NetBox importers). `integrations` (effort: L)
- [x] 62 — [P2] Scheduler observability (`/api/scheduler/status`: next runs, lag, failures, worker saturation). `api` (effort: S) (done: `/api/scheduler/status` returns enabled schedules, next runs, lag seconds, failures, active runs and worker saturation, with client parity and endpoint tests)

---

## v3.0.0 — Compliance frameworks (63–82)

- [x] 63 — [P2] CIS Rocky Linux 9 + AlmaLinux 9 mappings (RHEL-family reuse audit). `compliance` (effort: M) (done: `cis-rocky9` and `cis-almalinux9` pin their own benchmark titles/versions, reuse the RHEL 9 section mapping, auto-detect from Rocky/Alma OS strings, appear in both dashboard selectors, and are covered by offline catalog/detection/scoring tests)
- [x] 64 — [P2] CIS Ubuntu 24.04 LTS mapping (delta from 22.04). `compliance` (effort: M) (done: `cis-ubuntu24` pins the v1.0.0 benchmark and reuses the 22.04 check coverage at section granularity, records nftables/timesyncd/journald deltas, auto-detects `noble`/24.04, and appears in the catalog, dashboard selectors and offline tests)
- [x] 65 — [P2] CIS Debian 13 mapping (delta from 12). `compliance` (effort: S)
- [ ] 66 — [P2] DISA STIG (RHEL 9) overlay, partial/best-effort with explicit gaps. `compliance` (effort: L)
- [ ] 67 — [P2] NIST 800-53 rev5 overlay (control → test-ID traceability matrix). `compliance` (effort: L)
- [x] 68 — [P2] SOC 2 CC7 overlay (change/logging/availability evidence mapping). `compliance` (effort: M) (done: `soc2-cc7` pins the 2017 TSC CC7 overlay, maps configuration drift to CC7.1, anomaly/integrity monitoring to CC7.2, audit evidence to CC7.3 and recovery/availability to CC7.5, and explicitly leaves CC7.4 incident response as a process control with no automated check)
- [x] 69 — [P2] ISO 27001:2022 Annex A overlay. `compliance` (effort: M)
  (done: `iso27001@2022` maps every registry ID to Annex A access,
  authentication, records, configuration, logging, monitoring, cryptography
  and application controls or an explicit gap; both dashboard selectors and
  offline catalog/scoring tests cover it)
- [x] 70 — [P2] HIPAA technical-safeguards overlay. `compliance` (effort: M)
  (done: `hipaa@2013` maps every registry ID to a 45 CFR §164.312
  access, audit, integrity, authentication or transmission control or an
  explicit gap; dashboard selectors and offline catalog/scoring tests
  cover it)
- [x] 71 — [P2] PCI-DSS 4.0 overlay expansion (today focused subset → full Req 1,2,5,10,11 coverage statement). `compliance` (effort: M) (done: `pci-dss4` maps 94 test IDs across all twelve requirement sections, exposes a `coverage_statement` in the controls API and dashboard card, and leaves Requirements 3/12 plus residual operational checks as explicit gaps)
- [x] 72 — [P2] Custom-framework authoring (`docs/COMPLIANCE_AUTHORING.md` + YAML schema + `auditless compliance lint`). `compliance` (effort: M) (done: `auditless compliance lint FRAMEWORK.yaml` validates the YAML schema, control sections, canonical test IDs with suggestions and unmapped coverage warnings offline; `docs/COMPLIANCE_AUTHORING.md` documents the schema with a lint-clean example)
- [x] 73 — [P2] Per-control evidence export (which command output proved each verdict; redaction-safe). `compliance` (effort: M) (done: `GET /api/compliance/v1/hosts/{id}/evidence` traces every control verdict to its contributing test IDs, statuses and stored details, and the shared `ips`/`users` redaction kinds strip identifiers before export)
- [x] 74 — [P2] Compliance trend per host (score over time, §-level deltas). `dashboard` (effort: M) (done: `/api/compliance/v1/hosts/{id}/trend` scores recent completed reports oldest-first with overall and per-section deltas, the legacy `/api/hosts/{id}/compliance/trend` alias stays available, and the dashboard compliance trend card selects a host/framework and renders score history plus section changes)
- [x] 75 — [P2] Framework version pinning + deprecation (CIS v2.0.0 vs v3.0.0 side-by-side). `compliance` (effort: S) (done: every catalog entry exposes a version-qualified `id@version` ref accepted by the compliance API, scoring routes reject mismatched versions, and `deprecated`/`superseded_by` metadata keeps retired mappings scorable for historical rescoring with a warning)
- [x] 76 — [P2] `auto` distro detection: test + document fallback chain; explicit `unknown-distro` verdict path. `compliance` (effort: S) (done: auto-detection tries Debian, RHEL-family markers, then Ubuntu; unknown/empty OS strings fall back to Ubuntu 22.04 but return a `detection` block with matched/fallback/reason so the fallback is explicit, with tests and README docs)
- [x] 77 — [P2] Unmapped-checks transparency report per framework (never silent — already policy; add UI surface). `ui` (effort: S) (done: dashboard Compliance coverage card selects a framework, shows mapped test-ID counts, and lists every extended check with its documented reason via `/api/compliance/controls`)
- [x] 78 — [P2] Compliance PDF attestation pack (auditor-ready: scope, method, versions, hashes). `reports` (effort: M) (done: `auditless compliance attestation REPORT.json` emits a deterministic offline PDF (or JSON) with scope, method, limitations, pinned framework and tool versions, control verdicts, extended reasons, optional `--redact`, and SHA-256 hashes of the report, mapping and evidence)
- [x] 79 — [P2] Waivers/exceptions workflow (risk-accepted control with expiry + approver in audit trail). `compliance` (effort: M) (done: `/api/compliance/v1/hosts/{id}/waivers` and `/api/compliance/v1/waivers/{id}` persist a time-boxed control waiver with named approver, exclude active waivers from score denominators without hiding the original verdict, expire/revoke automatically, and record creation/revocation in the audit trail; `ApiClient` methods and the dashboard Compliance waivers card expose the full workflow)
- [x] 80 — [P2] Control → remediation linkage (every failed control links to a propose/approve fix). `remediation` (effort: M) (done: compliance controls and evidence include matched fix ids, risk badges and approval policy for failed/warn checks, host compliance carries its `report_id`, and dashboard control rows open the propose/approve flow filtered to that fix)
- [ ] 81 — [P2] Multi-framework diff (same host scored against CIS+STIG+NIST side-by-side). `ui` (effort: M)
- [x] 82 — [P2] Compliance API versioning (`/api/compliance/v1/...`, framework catalog endpoint tests). `api` (effort: S) (done: `/api/compliance/v1/frameworks` returns pinned benchmark ids/versions/counts, `/v1/controls` and `/v1/hosts/{id}` mirror the legacy routes behind a stable `api_version`, client methods and offline route tests cover every versioned path, and the unversioned routes stay as aliases)

---

## v3.0.0 — Remediation engine (83–102)

- [ ] 83 — [P2] 20 additional `Remediation` entries (sshd, sysctl, pwquality, firewall, cron perms, logrotate, journald, PHP, DB anon-users) **plus** entries for shipped checks (udev `authorized_default=0`, `aideinit`/`tripwire --init` + schedule, USBGuard baseline). `remediation` (effort: L)
- [x] 84 — [P2] Risk-badge taxonomy expansion (`safe`/`service` today → + `reboot`, `data-loss-risk`, `irreversible`) with per-badge approval policy. `remediation` (effort: M) (done: `RISK_BADGES` adds `reboot`, `data-loss-risk` and `irreversible` as primary or secondary `risk_badges`; `APPROVAL_POLICIES` escalates those badges to typed confirmation and refuses non-interactive config-management exports, while shell export prompts and catalog/proposal/UI metadata expose badges and policy)
- [x] 85 — [P2] Dry-run diff preview (unified diff of files the fix would change, fetched first). `remediation` (effort: M) (done: `POST /api/remediations/{proposal_id}/preview` fetches each target file read-only over SSH and renders deterministic unified diffs from pure transforms matching the fix scripts; proposals/catalog list `preview_files`, the dashboard offers a Preview diff action, and offline tests cover idempotence, missing files and read-only fetches)
- [x] 86 — [P2] Automatic rollback snapshot (backup touched files, one-click revert, revert verified by rescan). `remediation` (effort: M) (done: apply captures pre-fix contents of every preview target over SSH and refuses to run if the snapshot fails; `POST /api/remediations/{proposal_id}/rollback` restores or removes each file as root, starts a verification rescan, records `remediation.rollback`/`rollback_verify` in the audit chain, and the dashboard shows a Rollback fix action after apply)
- [x] 87 — [P2] Least-privilege sudo scoping docs + scoped sudoers example (exact commands remediator needs, nothing more). `docs` (effort: S) (done: `docs/SUDO_SCOPING.md` and `examples/sudoers/auditless` grant only root-owned per-fix wrappers, with no passwordless shells or blanket ALL)
- [ ] 88 — [P2] Approval workflow: propose → second-operator approve → apply (4-eyes for `service`+ risk). `api` (effort: M)
- [ ] 89 — [P2] Scheduled remediation windows (apply only in maintenance window, auto-verify after). `scheduler` (effort: M)
- [x] 90 — [P2] Remediation history per host (what ran, when, by whom, before/after index). `dashboard` (effort: M) (done: `GET /api/hosts/{id}/remediation-history` reconstructs each proposal from the audit trail with actor, timestamps, verification status and before/after hardening index plus delta; the dashboard Remediation history card renders it and client parity tests cover the route)
- [x] 91 — [P2] `REMEDIATION_AUTHORING.md` conformance test (every entry has risk, idempotence proof, verify-check mapping). `tests` (effort: S) (done: every catalog entry carries an explicit `idempotence` proof, and the conformance test checks risk, non-empty metadata, unique IDs, and that `test_ids` are real registry checks)
- [x] 92 — [P2] Idempotence guarantee: re-applying a fix is a no-op (tested per remediation). `remediation` (effort: M) (done: every catalog entry's actual shell script runs twice in a sandboxed temp root with root-only commands stubbed; the first pass must match the preview transform and the second pass must leave every file byte-identical)
- [ ] 93 — [P2] Fix-plan bundles (one approval applies N related fixes as a transaction with per-step results). `api` (effort: M)
- [x] 94 — [P2] Pre-flight safety checks (disk space, config syntax `sshd -t`/`visudo -c`, service existence) before apply. `remediation` (effort: M) (done: every fix declares read-only `preflight` probes — 50 MB free disk plus sshd binary and `sshd -t` for service fixes — and a failing probe aborts the apply with `409` and an audit record before any fix command runs)
- [x] 95 — [P2] Post-apply service reload discipline (only touched services, `systemctl reload` preferred over restart). `remediation` (effort: S) (done: catalog entries declare `services`, SSH fixes prefer `systemctl reload` over legacy `service`/restart, and a conformance test rejects undeclared services or restarts in every fix script)
- [x] 96 — [P2] Remediation audit-trail linkage (proposal/approval/apply/verify all hash-chained). `trust` (effort: S) (done: propose, approve, apply, preflight-failure and verify actions append hash-chained audit records, and the remediation test verifies the chain)
- [x] 97 — [P2] Ansible/Puppet/Chef export of approved fixes (take the verified fix to config management). `integrations` (effort: M) (done: `auditless fix export --format ansible|puppet|chef` renders reviewable playbook/manifest/recipe artifacts with the same preflight guards, root-run commands without interactive `sudo -S`, and dangerous-fix refusal; offline tests validate YAML and generated command strings)
- [x] 98 — [P2] Shell-script export (`auditless fix export --format sh`) for air-gapped hosts. `cli` (effort: S) (done: `auditless fix export` renders every catalog fix, or a repeatable/comma-separated `--id` subset, as one reviewable POSIX shell script to stdout or `--output`, with risk/test-ID/precondition comments and tests)
- [x] 99 — [P2] Remediation coverage matrix in docs (check → fix → risk → verify). `docs` (effort: S) (done: `docs/REMEDIATION_COVERAGE.md` is generated from the live catalog by `scripts/remediation_coverage.py`, lists every check/risk/verify mapping, and a test fails when the document is stale)
- [x] 100 — [P2] Dangerous-fix guardrails (blocklist patterns like `rm -rf`, require typed confirmation). `remediation` (effort: S)
- [ ] 101 — [P2] Fix testing against weakened-target fixtures (prove each fix flips its check in e2e). `tests` (effort: M)
- [x] 102 — [P2] Remediation metrics (MTTR per check, fix success rate) on fleet view. `dashboard` (effort: M) (done: `GET /api/remediation/metrics` aggregates the latest audit trail into per-fix proposals, applies, preflight failures, verification success/failure/pending counts, success rate and apply-to-verify MTTR, and the dashboard Remediation metrics card renders them with a zero-activity empty state)

---

## P3 — Reports, integrations, CLI (103–120)

- [x] 103 — [P3] Standalone HTML. `reports` (effort: M) (done: `--format html`)
- [x] 104 — [P3] PDF report export (via HTML → print pipeline, no new runtime dep if possible). `reports` (effort: M) (done: `--format pdf` writes a deterministic PDF 1.4 report with built-in fonts, automatic wrapping and pagination, redaction-before-render, and stored-report re-rendering via `/api/reports/{id}/report?format=pdf`)
- [x] 105 — [P3] CI machine-readable outputs: SARIF (`--format sarif`) for code-scanning ingestion + JUnit XML for test-tab ingestion. `reports` (effort: M) (done: `--format sarif` emits valid SARIF 2.1.0 with test IDs, severity levels, fingerprints and rules for all checks, while `--format junit` maps fail/warn/unknown to failure/pass-with-output/skipped; both stay offline and redaction-aware)
- [x] 106 — [P3] CycloneDX + SPDX report artifacts alongside existing SBOM attestation. `reports` (effort: S) (done: `auditless sbom --format cyclonedx|spdx` emits deterministic BOMs; merged in #225)
- [x] 107 — [P3] Prometheus metrics endpoint (`/metrics`: scans, scores, durations). `api` (effort: S) (done: guarded Prometheus text exposition with report counts by status, hardening-index and scan-duration aggregates, and in-memory queue depth; only aggregate values are exposed, never hostnames or payloads)
- [x] 108 — [P3] Grafana dashboard JSON + ELK/Splunk field mapping docs. `integrations` (effort: M) (done: `examples/grafana/auditless-dashboard.json` imports as a five-panel Grafana 10 dashboard over the aggregate `/metrics` gauges, and `docs/OBSERVABILITY.md` maps audit records and scan reports to Elastic ECS and Splunk CIM fields with guarded-scrape guidance)
- [x] 109 — [P3] Slack/Teams/PagerDuty notifiers in addition to generic webhook. `integrations` (effort: M) (done: receiver URLs select a native envelope — Slack `text`, Teams MessageCard, PagerDuty Events API v2 trigger with dedup key — while generic URLs keep the raw payload; detection, formatting and signed body tests stay offline and `docs/NOTIFIERS.md` documents setup)
- [ ] 110 — [P3] Jira/ServiceNow auto-ticketing for failed criticals (dedupe by test-ID + host). `integrations` (effort: M)
- [ ] 111 — [P3] CI components pack: GitHub Action (`auditless-scan@v1`) + GitLab component + Jenkins shared library + Azure DevOps task. `integrations` (effort: L)
- [x] 112 — [P3] OPA/Rego policy gate example (fail pipeline on FAIL in category X). `integrations` (effort: S) (done: `examples/opa/auditless.rego` plus a stdlib `scripts/policy_gate.py` fail pipelines on FAIL/WARN in selected categories or below a minimum hardening index, with docs and offline tests)
- [x] 113 — [P3] Report redaction mode (`--redact ips,users`) for sharing/pasting. `reports` (effort: S) (done: `--redact ips,users` scrubs rendered text, Markdown and JSON reports and is reused by compliance evidence export; merged in #175)
- [x] 114 — [P3] Executive-summary template (one-page: index, delta, top-5 risks ranked by severity × exposure, trend). `reports` (effort: S) (done: `auditless summary REPORT.json [--previous OLD.json]` renders Markdown or text from archived JSON reports, ranks FAIL/WARN findings by severity × category exposure, and requires matching hostnames for delta/trend)
- [ ] 115 — [P3] i18n scaffolding for UI strings (en first, community locales later). `ui` (effort: M)
- [ ] 116 — [P3] CLI interactive TUI (`auditless interactive`: pick host → scan → browse results). `cli` (effort: L)
- [x] 117 — [P3] Shell completions (bash/zsh/fish) for CLI flags + test IDs. `cli` (effort: S) (done: `auditless completions bash|zsh|fish` generates completions from the live parser and canonical test-ID registry, with comma-aware test-ID completion in bash and file completion for path options)
- [x] 118 — [P3] `--watch` mode (rescan on interval with terminal dashboard). `cli` (effort: M) (done: `auditless ... --watch SECONDS` rescans on an interval with a live terminal dashboard showing hardening index, delta, counts, top risks and next actions; one password prompt is reused across cycles, failed cycles retry while keeping the last successful baseline for deltas, and `--output` writes the latest JSON report)
- [x] 119 — [P3] Public status/health page for the dashboard service (`/healthz` extended: version, uptime, queue depth). `api` (effort: S) (done: `/healthz` stays public and reports status, version, uptime_seconds, and in-memory queued+running scan queue_depth)
- [ ] 120 — [P3] MCP server (Model Context Protocol) exposing scans/reports to AI assistants, reusing bearer auth. `integrations` (effort: M)

---

## P3 — Supply chain, release & ops (121–139)

- [ ] 121 — [P3] Publish to PyPI (`auditless` sdist+wheels) with Trusted Publishing (OIDC); needs `PYPI_API_TOKEN` decision recorded. `release` (effort: M)
- [ ] 122 — [P3] Sign git tags (`git tag -s`) + verify in release workflow. `release` (effort: S)
- [ ] 123 — [P3] Attach SBOM + provenance to GitHub Release assets (not just image attestations). `release` (effort: S)
- [ ] 124 — [P3] SLSA Build Level 3 provenance for Python artifacts (not just container). `release` (effort: M)
- [ ] 125 — [P3] Reproducible-builds check (two builds → identical digests, CI gate). `release` (effort: M)
- [ ] 126 — [P3] Container minimalism: distroless/slim variant, non-root verified, `no-new-privileges`. `docker` (effort: M)
- [ ] 127 — [P3] Image vulnerability SLO (Trivy HIGH/CRITICAL → block release; document exceptions). `security` (effort: S)
- [ ] 128 — [P3] Dependency-floor policy (monthly `pip-audit` CI job; floors already raised for past OSVs). `security` (effort: S)
- [ ] 129 — [P3] Pinned-action freshness SLO (Dependabot weekly, semver-grouped, auto-merge patch). `ci` (effort: S)
- [ ] 130 — [P3] Release-drafter / auto-notes curated from `CHANGELOG.md` (single source of truth). `release` (effort: S)
- [ ] 131 — [P3] Version-bump automation (`bumpver` config: one command bumps `__init__`+`pyproject`+changelog stub). `ci` (effort: S)
- [ ] 132 — [P3] Docker multi-registry (GHCR + Docker Hub mirrors) with cosign signing on both. `release` (effort: M)
- [ ] 133 — [P3] Helm chart + Kubernetes CronJob example for fleet scans. `ops` (effort: M)
- [x] 134 — [P3] Systemd unit + logrotate example for `--serve` on bare metal. `ops` (effort: S) (done: `ops/auditless.service` runs `--serve` as a hardened service user and `ops/auditless.logrotate` rotates its log, both covered by `tests/test_ops_examples.py`)
- [ ] 135 — [P3] Backup/restore runbook tested quarterly in CI (restore into scratch volume, verify). `ops` (effort: M)
- [x] 136 — [P3] Incident-response runbook (`docs/IR_RUNBOOK.md`: compromised-host scan profile + evidence capture). `docs` (effort: M) (done: `docs/IR_RUNBOOK.md` sequences volatile-evidence capture, the shipped `examples/profiles/incident-response.yaml` triage profile, provenance/hash recording, triage and handoff; a conformance test keeps the profile lint-clean and the workflow documented)
- [ ] 137 — [P3] Scorecard remediation inbox-zero (keep score high; track deltas per release). `security` (effort: S)
- [ ] 138 — [P3] Fuzz `verify-release` failure paths (bad digest, expired cert) with negative tests. `tests` (effort: M)
- [ ] 139 — [P3] Release smoke matrix (amd64+arm64 boot test already — add `--serve` boot + one API call). `release` (effort: S)

---

## P4 — Quality, docs & community (140–158)

- [x] 140 — [P4] Coverage ratchet: hold the line from the current baseline, then push to 90%+ (exclude `dashboard.py` HTML template strings honestly; cover logic). `tests` (effort: S) (done: coverage runs with `fail_under = 90` in `pyproject.toml` and the suite currently holds about 99.7% line coverage)
- [ ] 141 — [P4] Mutation testing baseline (mutmut/cosmic-ray on `checks.py` pure parsers). `tests` (effort: M)
- [ ] 142 — [P4] Property-based tests (Hypothesis) for parsers (sysctl, fstab, sshd_config, resolv.conf). `tests` (effort: M)
- [ ] 143 — [P4] Windows/macOS CI parity audit — fix/flake-hunt slow tests (known flake classes: registry pull failures, Windows loopback resets, e2e timing/channel pressure; rerun-once policy for proven infra flakes). `ci` (effort: M)
- [ ] 144 — [P4] E2E live-fire range expansion (more distros in `tests/test_e2e.py`, weakened-target matrix). `tests` (effort: L)
- [ ] 145 — [P4] Performance regression suite (per-check timings published as artifact). `perf` (effort: M)
- [x] 146 — [P4] Type-strictness ratchet (mypy `disallow_untyped_defs` on new modules, grandfather old). `quality` (effort: M) (done: mypy enforces `disallow_untyped_defs` and `disallow_incomplete_defs` across the package)
- [x] 147 — [P4] Pylint custom checker for check-authoring rules (every check has test ID, category, remediation link). `quality` (effort: M) (done: `auditless/pylint_check_authoring.py` loaded by `.pylintrc` enforces a literal category, registry/literal test ID and non-empty remediation hint on every `check_*` function via `W9701`–`W9703`, with synthetic and live-module tests)
- [ ] 148 — [P4] Docs site (MkDocs + `docs/` as source, versioned per release, hosted on GH Pages). `docs` (effort: M)
- [x] 149 — [P4] Check-authoring cookbook (`docs/CHECK_AUTHORING.md` mirroring `REMEDIATION_AUTHORING.md`) + template generator (`auditless new-check`). `docs` (effort: M) (done: `docs/CHECK_AUTHORING.md` documents the probe, registry, runner, compliance and test workflow, and `auditless new-check NAME --test-id ID` emits a validated, copy-paste scaffold using the live registry while refusing duplicate names and IDs)
- [x] 150 — [P4] Architecture Decision Records (`docs/adr/`: naming, scheduler, store backend, auth model). `docs` (effort: S) (done: `docs/adr/` records Accepted decisions for naming, scheduler split, SQLite persistence, and bearer-token auth, with an index and a conformance test)
- [x] 151 — [P4] `PROJECT_STRUCTURE.md` + `FEATURES_ADDED.md` refresh + README badge-freshness guard (static shields drifted once already: test or automation) + remaining `Auditless` stragglers in README body + fleet note that stock kernels report `authorized_default=-1` + `NAMING.md` upkeep. `docs` (effort: M) (done: project-structure and feature pages are current, the self-referential "formerly Auditless" labels are gone, the USB default-allow fleet note is documented, and offline freshness tests pin README version/workflow badges plus the full module inventory)
- [ ] 152 — [P4] Demo environment (`docker compose --profile demo`: scanner + vulnerable target + seeded data). `docs` (effort: M)
- [ ] 153 — [P4] Video/GIF quickstart in README (60-second scan-to-report). `docs` (effort: S)
- [x] 154 — [P4] Community health: `CODE_OF_CONDUCT` enforcement contact, issue/PR templates triage, `good-first-issue` label pass. `community` (effort: S) (done: Code of Conduct points at the confidential GitHub report form instead of a placeholder mailbox, issue/PR templates link to live files and current distros, and `.github/labels.yml` plus `scripts/sync_labels.py` define and apply the `good first issue` label set)
- [ ] 155 — [P4] Telemetry (opt-in, anonymous): check runtimes + error rates to prioritize work; privacy policy. `product` (effort: M)
- [ ] 156 — [P4] Plugin system (entry-point `auditless.checks` third-party checks, sandboxed, profile-filterable) — Lynis parity item. `product` (effort: L)
- [ ] 157 — [P4] Multi-system central reporting (fleet rollup dashboard already partial → hardened, exportable). `product` (effort: L)
- [ ] 158 — [P4] CIS-CAT/Lynis report import (migrate existing audit history into Auditless store). `integrations` (effort: M)
- [x] 159 — [P4] v4.0 major: complete package rename to `auditless` with migration guide, dropping deprecated aliases (shim, console script, legacy config paths). `product` (effort: L)

---

## v2.6.x — Delivered follow-ups (160–164)

Added during the 2026-12-13 refresh: small, offline-testable follow-ups that
do not depend on release/CI configuration. All five were merged in the
2026-12-13 loop (#258–#262).

- [x] 160 — [P3] `auditless report verify REPORT.json`: validate the schema version and required fields before ingest or archival, with a non-zero exit on invalid input. `cli` (effort: S)
  (done: `auditless report verify` validates `scan_info.schema_version`
  (emitted as `1.0`), every required section, check status and open-port
  entry offline, prints all problems, and exits 1 on invalid input or 2
  on unreadable/malformed JSON; `-` reads stdin)
- [x] 161 — [P3] CI exit-policy flags (`--fail-on-warn`, `--fail-on-unknown`) so pipelines can gate on more than FAILs without parsing JSON. `cli` (effort: S)
  (done: `--fail-on-fail`, `--fail-on-warn` and `--fail-on-unknown` gate the
  CLI exit status on selected findings; any flag includes FAIL, WARN/UNKNOWN
  opt in additively, and a default completed scan still exits 0. Tests cover
  every status and combination, and the counted violation summary goes to
  stderr)
- [x] 162 — [P3] `auditless checks list --format json` to expose test IDs, categories, severities and remediation links to inventory tooling. `cli` (effort: S)
  (done: `auditless checks list --format json` emits a sorted catalog of
  every registered check with its test ID, category, severity and
  remediation links; metadata is derived from the live registry and check
  source so it cannot drift, and the default plain-text table lists the
  same fields)
- [x] 163 — [P4] Regression fixtures for report redaction edge cases (IPv6-mapped IPv4, MAC addresses, CIDR suffixes) plus a short limitations note. `tests` (effort: S)
  (done: `--redact ips` replaces an IPv6-mapped IPv4 literal as one
  placeholder instead of leaving its `::ffff:` prefix, offline fixtures
  lock mapped/CIDR/MAC behaviour, and the README notes the best-effort
  limitations)
- [x] 164 — [P4] Dashboard empty-state audit: every card explains the next action when no hosts, reports, schedules or tokens exist. `ui` (effort: S)
  (done: search, recent scans, tokens, audit trail, fleet, compliance trend,
  heatmap, schedules, compare, saved reports and saved hosts all show a
  concrete next action instead of a bare "none" message, locked by a
  dashboard HTML test)

---

## v2.6.x — Next up (165–169)

Cut during the 2026-12-13 post-#262 refresh. The remaining backlog is
mostly M/L or depends on release/CI/auth/cloud configuration, so these
small CLI/report follow-ups keep the loop productive without touching
those areas. Each is offline-testable and scoped to one iteration.

- [x] 165 — [P3] `auditless checks show TEST-ID`: print one registered check's category, strongest verdict, description and remediation links, with a non-zero exit and a known-ID hint for unknown IDs. `cli` (effort: S)
- [x] 166 — [P3] `auditless fix list [--format json]`: expose remediation catalog ids, risk, services, test IDs and preconditions from the live catalog so operators can discover fixes without exporting scripts. `cli` (effort: S)
- [x] 167 — [P3] `auditless summary --format json`: emit the executive summary fields (index, delta, ranked risks, trend) as deterministic JSON for dashboards and ticketing. `reports` (effort: S)
- [x] 168 — [P3] `--redact hosts`: add hostname redaction to rendered reports and exports so shared reports do not expose fleet names, alongside the existing `ips`/`users` kinds. `reports` (effort: S)
- [x] 169 — [P4] Catalog filters: `auditless checks list --category CATEGORY --severity SEV` to narrow inventory output without post-processing JSON. `cli` (effort: S)

---

## v2.6.x — Next up (170–174)

Cut during the 2026-12-17 refresh, ordered basics first: correctness and
input validation, then packaging hygiene and setup docs. Each item is
small, offline-testable, and independent of held categories.

- [ ] 170 — [P3] Fix duplicate text report summary rows. `reports` (effort: S)
  `auditless/report.py::render_report_text` appends the Passed/Warnings/
  Failed/Unknown block twice (lines 175–182), so every text report prints
  the counts twice. Remove the duplicate and add a regression test that
  asserts each summary line appears once.
- [x] 171 — [P3] Validate profile loading and YAML. `config` (effort: S)
  `auditless/config.py::load_profile` accepts non-mapping YAML (raises
  `AttributeError`), turns string `skip_tests` into a character set, and
  keeps invalid `timeout`/`command_timeout` despite `lint_profile`; the
  CLI `--profile` path catches only `FileNotFoundError`/`ValueError`, so
  malformed YAML (`yaml.YAMLError`) crashes with a traceback. Reject bad
  fields with readable `ValueError`/warnings and cover both paths offline.
  (done: `load_profile` rejects non-mapping YAML, string list fields and
  non-integer or non-positive `timeout`/`command_timeout` with
  `ValueError`, warns on unknown test IDs and overlapping filters, and
  still falls back for invalid `fim_max_age_days`/`tls_cert_warn_days`;
  `--profile` catches `yaml.YAMLError` and continues without a traceback)
- [x] 172 — [P3] Bounds-check port inputs everywhere. `validation` (effort: S)
  `auditless/scanner.py::scan_ports` filters only `>0`, so port 70000
  reaches `socket.getaddrinfo` and wraps to 4464; `parse_ports` and the
  `--port`/`--jump-port`/`--serve-port` flags accept 0/negative/large
  values, and `HostCreate`/`HostUpdate`/`ScanRequest`/`RangeScanRequest`
  plus `Store.upsert_host` store them unvalidated. Enforce 1–65535 with
  argparse/field/store checks and offline tests (the existing
  `test_scan_ports_filters_invalid` only passes `[80]`).
  (done: `scan_ports` drops values outside 1–65535 before
  `socket.getaddrinfo`; `parse_ports`, `--port`/`--jump-port`/`--serve-port`,
  `HostCreate`/`HostUpdate`/`ScanRequest`/`RangeScanRequest` and
  `Store.upsert_host` reject them, including 0, negatives, 65536, 70000
  and non-integers, while 1 and 65535 stay valid)
- [ ] 173 — [P3] Sync PyYAML dependency floor. `packaging` (effort: S)
  `pyproject.toml` declares `pyyaml>=6.0` while `requirements.txt` pins
  `pyyaml>=6.0.3`; `setup.py` mirrors requirements, so wheel/sdist metadata
  disagree. Raise the pyproject floor to `>=6.0.3` and extend
  `tests/test_packaging_meta.py::test_requirements_match_pyproject_deps` to
  compare version specifiers, not just package names.
- [ ] 174 — [P3] Refresh stale setup and authoring docs. `docs` (effort: S)
  README "From Source"/Development setup omits `pip install -e .` so the
  documented `auditless` console script is not installed, and "Adding
  Custom Security Checks" still shows the legacy `_run`/no-test_id flow and
  `run_all_checks` wiring instead of `auditless new-check`, `CHECK_TEST_IDS`
  and `_check_thunks` (`docs/CHECK_AUTHORING.md`); its Runtime Requirements
  table also says paramiko 3.0.0+ and PyYAML optional. `.github/CONTRIBUTING.md`
  links a dead `#adding-security-checks` anchor and repeats the old
  checklist; bring both in line with current docs.

---

## Release plan

- **v2.6.0 (platform):** sections Checks wave 2 + Platform API/UI + Platform fleet/SSH/store + Reports/CLI (items 12–62, 103–120) — dashboard/API hardening, scheduler observability, machine-readable outputs. Release decision is a maintainer call, not loop work.
- **v3.0.0 (compliance + remediation):** sections Compliance + Remediation (items 63–102) — framework expansion, bundles/approvals, attestation packs.
- **Continuous:** Supply chain/ops (121–139) and Quality/backlog (140–174) ride every release; next milestone review at 90.

## Supersedes

`docs/IMPLEMENTATION_ROADMAP_V3.md` (v3.0 Lynis-parity plan, largely delivered) remains as historical reference, as do `ROADMAP-REVIEW-*.md` (written against v1 numbering). This file is authoritative going forward.

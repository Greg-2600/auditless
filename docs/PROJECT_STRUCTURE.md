# Project Structure

```text
auditless/
├── auditless/              # Main package
│   ├── __init__.py         # Version + package docstring
│   ├── __main__.py         # Entry point
│   ├── check_authoring.py  # `auditless new-check` scaffold generator
│   ├── check_catalog.py    # `auditless checks list|show` catalog
│   ├── checks.py           # Core security checks + parallel runner
│   ├── checks_audit.py     # Logging, auditd, logrotate, journald
│   ├── checks_container.py # Container runtime + kubelet checks
│   ├── checks_database.py  # Database exposure and auth checks
│   ├── checks_dns.py       # Resolver and DNSSEC checks
│   ├── checks_filesystem.py # SUID/world-writable triage
│   ├── checks_packages.py  # Package-management checks
│   ├── checks_tls.py       # Local service certificate expiry
│   ├── checks_webserver.py # Web server checks
│   ├── ci_outputs.py       # SARIF and JUnit rendering
│   ├── cli.py              # Command-line interface + subcommands
│   ├── client.py           # First-party ApiClient (stdlib)
│   ├── completions.py      # Bash/zsh/fish completion generation
│   ├── compliance.py       # CIS mapping, catalog and scoring
│   ├── compliance_authoring.py  # Custom framework YAML linting
│   ├── compliance_attestation.py # Compliance PDF attestation pack
│   ├── config.py           # Profile/configuration system
│   ├── cron.py             # 5-field cron parser (stdlib)
│   ├── dashboard.py        # FastAPI app + UI + all API routes
│   ├── discovery.py        # Range/target discovery helpers
│   ├── distro.py           # Distribution detection
│   ├── executive.py        # Executive summary renderer
│   ├── fastapi_app.py      # FastAPI/OpenTelemetry compatibility shim
│   ├── heatmap.py          # Fleet heatmap aggregation
│   ├── host_import.py      # CSV/JSON host inventory import and export
│   ├── html_report.py      # Standalone HTML report output
│   ├── maintenance.py      # UTC maintenance windows for alert suppression
│   ├── notifiers.py        # Slack/Teams/PagerDuty webhook envelopes
│   ├── pdf_report.py       # Dependency-free PDF report output
│   ├── php_hardening.py    # PHP-FPM/opcache hardening checks
│   ├── pylint_check_authoring.py # Check-authoring Pylint rules
│   ├── redaction.py        # `--redact hosts,ips,users` report redaction
│   ├── remediations.py     # Fix catalog (dry-run scripts)
│   ├── report.py           # Report formatting (text/md/json)
│   ├── report_verify.py    # JSON report schema validation
│   ├── sbom.py             # CycloneDX and SPDX SBOM generation
│   ├── scanner.py          # Port scanning functionality
│   ├── scheduler.py        # Unattended schedule loop + webhooks
│   ├── secrets.py          # Encrypted key/webhook storage
│   ├── ssh_client.py       # SSH connection wrapper
│   ├── store.py            # SQLite hosts/reports/schedules + key files
│   └── test_ids.py         # Canonical test-ID registry
│
├── tests/                  # Offline unit suite + containerized e2e
│   ├── conftest.py         # Shared live-server fixture
│   ├── test_auditless.py / test_dashboard.py / test_store.py
│   ├── test_scheduler.py / test_compliance.py / test_remediations.py
│   ├── test_checks_*.py    # Per-module check tests
│   └── test_e2e.py         # Containerized live-fire (AUDITLESS_E2E=1)
│
├── docs/                   # Documentation
│   ├── README.md           # Documentation index
│   ├── CHECK_AUTHORING.md  # Writing new checks
│   ├── COMPLIANCE_AUTHORING.md  # Writing custom framework YAML
│   ├── REMEDIATION_AUTHORING.md  # Writing new fixes
│   ├── PROJECT_STRUCTURE.md
│   └── adr/                # Architecture decision records
│
├── examples/               # Profiles, OPA policy and Grafana dashboard
├── ops/                    # systemd unit, logrotate, operator scripts
├── scripts/                # Development and CI helper scripts
│
├── .github/                # Workflows and community guidelines
├── README.md               # Main documentation
├── CHANGELOG.md            # Version history
├── SECURITY.md             # Security policies
├── LICENSE                 # MIT License
├── requirements.txt        # Runtime dependencies
├── requirements-dev.txt    # Development dependencies
├── pyproject.toml          # Build configuration
├── setup.py                # Package setup shim
├── MANIFEST.in             # sdist contents
├── Dockerfile              # Docker image definition
└── docker-compose.yml      # Persistent UI service + volume
```

## Key Files

- **Main Entry Point**: `auditless/__main__.py`
- **CLI Interface**: `auditless/cli.py`
- **Security Checks**: `auditless/checks.py` plus the `checks_*.py` modules
- **Configuration**: `auditless/config.py` (YAML profile system)
- **Report Engine**: `auditless/report.py`, `html_report.py`, `pdf_report.py`, `ci_outputs.py`
- **Web API + UI**: `auditless/dashboard.py` (FastAPI routes and UI)
- **Persistence**: `auditless/store.py` (SQLite + 0600 key files)
- **Test Suite**: `tests/` (offline unit tests + optional containerized e2e)

## Development Directories

- **docs/** - All project documentation and release notes
- **examples/** - Example profiles, policies and dashboards
- **ops/** - Bare-metal service and onboarding helpers
- **scripts/** - Development utilities and CI helpers
- **.github/** - CI/CD workflows and community guidelines

## Build Artifacts (Ignored by Git)

- `.venv/` - Python virtual environment
- `__pycache__/` - Compiled Python files
- `.pytest_cache/` - Test cache
- `*.egg-info/` - Package build metadata
- `reports/` - Generated scan reports

# AGENTS.md

## Project

Auditless is an agentless SSH-based Linux security scanner in Python 3.11+.
It runs read-only hardening, malware, vulnerability and compliance checks
through a CLI, FastAPI dashboard/API, SQLite store, and text, Markdown,
JSON, HTML and PDF reports. Keep work offline, deterministic and read-only.

## Repo layout

- `auditless/`: main package. `checks*.py` hold checks, `cli.py` the CLI,
  `dashboard.py` the FastAPI app/UI, `client.py` the first-party
  `ApiClient`, `store.py` persistence, `report*.py` reports, and
  `test_ids.py` the canonical check/test-ID registry.
- `tests/`: offline pytest suite, fixtures in `conftest.py`, optional
  container e2e (`test_e2e.py`) and browser UI tests (`test_ui_selenium.py`).
- `docs/`: authoring guides, project structure, ops/runbooks, ADRs under
  `docs/adr/`, and the docs index `docs/README.md`.
- `scripts/`, `examples/`, `ops/`: dev/CI helpers (`roadmap.py`,
  `check_markdown_baseline.py`, `bench_checks.py`), sample configs and
  operator scripts.
- `.github/`: CI workflows, issue/PR templates, contributor guides.
- Root docs/config: `README.md`, `CHANGELOG.md`, `ROADMAP.md`,
  `SECURITY.md`, `docs/PROJECT_STRUCTURE.md`, `pyproject.toml`,
  `requirements*.txt`, `.pre-commit-config.yaml`, `.markdownlint-cli2.jsonc`.

## Setup and commands

Use a local `.venv/` (never commit it); commands below then run offline.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install -e .
```

### Tests

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest tests/ --cov=auditless --cov-report=term-missing
.venv/bin/python -m pytest \
  tests/test_docs_freshness.py tests/test_docs_naming.py \
  tests/test_markdown_baseline.py -q
```

The default suite is offline: mocked SSH/commands plus a local ephemeral
uvicorn API server. `tests/test_e2e.py` skips unless `AUDITLESS_E2E=1` and
Docker are available; Selenium UI tests skip without Selenium or a browser.
The CI perf gate is `scripts/bench_checks.py` (see `scripts/README.md`).

### Linters and formatters

```bash
.venv/bin/python -m ruff check auditless/ tests/
.venv/bin/python -m black --check auditless/ tests/
.venv/bin/python -m pylint auditless/ --fail-under=10.0
.venv/bin/python -m mypy auditless/
.venv/bin/python -m bandit -r auditless/ -q -lll
```

Format with `.venv/bin/python -m black auditless/ tests/`; pre-commit hooks
run these same gates against `.venv/bin/python`.

### Docs lint

```bash
python scripts/check_markdown_baseline.py
```

Wraps `markdownlint-cli2` v0.24.2 and compares findings against
`.markdownlint-baseline.json`. If the CLI is missing locally, install it
with `npm install --global markdownlint-cli2@0.24.2` or lint a changed
file with `markdownlint-cli2 AGENTS.md`. Never refresh the baseline to
hide new findings.

## Code style and conventions

- Python 3.11+ with Black formatting (88-char limit). Ruff uses E/F/W
  rules with E501 ignored; mypy is strict-ish (untyped defs are errors).
  Add type hints and Google-style docstrings on public functions.
- Pylint must stay at 10.00/10. Bandit gates HIGH severity only; accepted
  risks need an inline `# nosec` justification, as in `ssh_client.py`.
- Checks follow `docs/CHECK_AUTHORING.md`: read-only probes, a registered
  test ID in `CHECK_TEST_IDS`, runner wiring, a compliance stance, and
  offline tests. Scaffold with `auditless new-check`. The custom Pylint
  checker enforces literal categories/test IDs and remediation hints.
- New modules must be listed in `docs/PROJECT_STRUCTURE.md` (test-locked).
- Version bumps touch `auditless/__init__.py` and `pyproject.toml` plus
  `CHANGELOG.md`; the README version badge must match. Keep live docs on
  the canonical `Auditless` name; historical docs keep era naming (see
  `docs/NAMING.md`).

## Testing expectations

- Tests must be offline, deterministic and cross-platform (CI runs Linux,
  macOS and Windows on Python 3.11 and 3.12). Mock SSH and remote commands;
  never require a live host, network service or external API.
- Isolate persistence/runtime data with `tmp_path` and
  `AUDITLESS_DATA_DIR` (see `tests/conftest.py`); avoid fixed ports.
- Every behavior change needs tests: cover pass/warn/fail and error paths,
  extend fixtures instead of testing only happy paths, and never delete,
  skip or weaken a test to make a gate pass. Do not lower coverage;
  `pyproject.toml` sets the coverage floor to 90.
- Docs/config changes still run the relevant docs/workflow tests and the
  markdown baseline check.

## Docs conventions

- `CHANGELOG.md` follows Keep a Changelog. Add entries under
  `## [Unreleased]` in the matching heading (`Added`, `Changed`, `Fixed`,
  `Removed`, `Security`). Keep bullets short and mention the roadmap item
  number when applicable.
- `ROADMAP.md` is the single prioritized backlog. Numbering is sequential
  1..N and locked by tests; never renumber items. Check a box only after
  the work is merged, using `.venv/bin/python scripts/roadmap.py mark NNN`.
  New entries keep the shape: description, backticked area, and
  `(effort: S|M|L)`. Future candidates go in `ROADMAP-REVIEW-<NNN>.md` as
  `C-NN` items.
- Update relevant docs in `docs/` and `docs/README.md` when behavior or
  setup changes. Keep Markdown lint-clean against the baseline, with
  fenced code languages and blank lines around headings and lists.

## Lessons and gotchas

- Merge conflicts usually happen only in `CHANGELOG.md` and `ROADMAP.md`
  because most PRs append to them. Resolve by keeping both sides: keep all
  added changelog bullets and both roadmap checkbox/status changes, then
  rerun the docs/roadmap tests.
- `markdownlint-cli2`, `shellcheck`, `actionlint`, `hadolint`, Docker and
  a browser may be missing locally. Do not claim a gate passed unless it
  ran, and do not add network-dependent tooling to work around missing
  local tools.
- `tests/test_roadmap.py` checks the status line against the checkboxes;
  edit checkboxes through `scripts/roadmap.py`, not by hand.
- `tests/conftest.py` starts a local uvicorn server on an ephemeral port;
  keep tests localhost-only. Windows runners can be slow to serve first
  bytes, so keep timeouts generous.
- Do not commit local-only files such as `.venv/`, `opencode.json`,
  `*.egg-info/`, build output, coverage files or local runtime data.

## Do not change without the owner's approval

- CI workflows (`.github/workflows/`) and release or deploy config.
- Secrets, credentials, or authentication/authorization behavior.
- Licenses and legal metadata.
- Database migrations or persisted store schema changes.
- Dependency majors (`requirements*.txt`, `pyproject.toml` build/runtime
  dependencies).

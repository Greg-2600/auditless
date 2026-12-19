# Contributing to Auditless Security Scanner

Thank you for your interest in contributing! We welcome contributions of all kinds: bug reports, feature requests, documentation improvements, and code contributions.

## Code of Conduct

Please read and follow our [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) to ensure a respectful and inclusive environment for all contributors.

## Getting Started

### Prerequisites

- Python 3.11+
- Git
- Docker (optional, for testing)

### Development Setup

```bash
# Clone the repository
git clone https://github.com/Greg-2600/auditless.git
cd auditless

# Create virtual environment
python3.11 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
pip install -r requirements-dev.txt

# Verify setup
python -m pytest tests/ -v
```

## Making Contributions

### Reporting Bugs

**Before opening an issue, please:**
1. Check existing [issues](https://github.com/Greg-2600/auditless/issues)
2. Review [Troubleshooting](../README.md#troubleshooting) section

**When reporting, include:**
- Clear title and description
- Python version (`python --version`)
- Target OS (e.g., Ubuntu 22.04)
- Steps to reproduce
- Expected vs actual behavior
- Error messages/logs

Use the bug report template when creating an issue.

### Suggesting Features

**Before suggesting, check:**
1. [Open issues](https://github.com/Greg-2600/auditless/issues)
2. [Discussions](https://github.com/Greg-2600/auditless/discussions)

**When suggesting, describe:**
- What you want to do
- Why it would be useful
- Possible implementation approach

Use the feature request template when creating an issue.

### Code Contributions

#### Process

1. **Fork** the repository
2. **Create a branch**: `git checkout -b feature/my-feature` or `git checkout -b fix/my-bug`
3. **Make changes** following the code standards below
4. **Write tests** for your changes
5. **Run quality checks**: `make test lint format` (or manually)
6. **Commit** with clear messages: `git commit -m "feat: description"`
7. **Push** to your fork
8. **Open a Pull Request** with description

#### Code Standards

We enforce:
- **Formatter:** Black (88-char line length)
- **Linter:** Ruff (E, F, W rules)
- **Type hints** on all functions
- **Docstrings** on public functions (Google style)
- **Test coverage** >70% for new code

#### Quality Checks

```bash
# Format code
black auditless/ tests/

# Lint code
ruff check --fix auditless/ tests/

# Run tests
pytest tests/ -v

# Check coverage
pytest tests/ --cov=auditless --cov-report=term-missing
```

Or use the convenient Makefile (if available):

```bash
make format
make lint
make test
make coverage
```

#### Writing Tests

- Use `pytest` framework
- Use `unittest.mock` for SSH mocking
- Test pass/warn/fail scenarios
- Test error handling
- Aim for >70% new code coverage

**Test file location:** `tests/test_auditless.py`

```python
class TestMyFeature:
    """Tests for my feature."""
    
    def test_normal_case(self):
        """Test normal operation."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(return_value=(0, "output", ""))
        
        result = my_function(mock_ssh)
        
        assert result.status == "pass"
    
    def test_error_case(self):
        """Test error handling."""
        mock_ssh = Mock()
        mock_ssh.run = MagicMock(side_effect=Exception("SSH error"))
        
        result = my_function(mock_ssh)
        
        assert result.status == "fail"
```

### Adding Security Checks

See [Adding Security Checks](#adding-security-checks) in README.md for detailed steps.

**Checklist:**
- [ ] Check function in `auditless/checks.py`
- [ ] Check registered in `run_all_checks()`
- [ ] Unit tests covering pass/warn/fail
- [ ] Error handling tested
- [ ] Type hints added
- [ ] Docstring included
- [ ] All tests passing
- [ ] Coverage >70%

### Documentation

- Update `README.md` if you change CLI args or add features
- Add examples for new functionality
- Update CHANGELOG.md with your contribution
- Use clear, concise language

Markdown changes are checked by the `Markdown (markdownlint baseline)`
CI job against `.markdownlint-baseline.json`. Keep new prose, list items
and CHANGELOG entries wrapped to 80 characters or less, keep table rows
short enough to fit in 80 columns, and leave blank lines around
headings, lists and fenced code blocks. Run
`python scripts/check_markdown_baseline.py` before pushing; each new
finding is reported as `file:line error RULE`, so fix that line rather
than refreshing the baseline.

### Release Hygiene

- `*.egg-info/` is gitignored build output — never commit it. If yours
  looks stale (`Name: auditless`, old version), delete it and rebuild:
  `rm -rf auditless.egg-info && python -m build`.
- Version bumps touch `auditless/__init__.py` (`__version__`) and
  `pyproject.toml` together, plus a CHANGELOG entry.
- After bumping, verify wheel metadata before tagging:
  `python -m build`, then confirm the `.whl` METADATA shows
  `Name: auditless`, the new version, and `Greg-2600/auditless` URLs.
- Releases cut from `main` via `v*` tags; the release workflow builds,
  signs (cosign), and verifies — see `.github/workflows/release.yml`.

## Pull Request Guidelines

**Your PR should:**

1. ✅ Have a descriptive title: `feat: add sudo audit check` or `fix: handle SSH timeouts`
2. ✅ Link related issues: `Fixes #123` or `Relates to #123`
3. ✅ Include description of changes
4. ✅ Pass all CI checks (tests, lint)
5. ✅ Have 70%+ coverage for new code
6. ✅ Include updated documentation

**PR template:**

```markdown
## Description
Brief description of changes.

## Related Issues
Fixes #123

## Type of Change
- [ ] Bug fix (non-breaking)
- [ ] New feature (non-breaking)
- [ ] Breaking change
- [ ] Documentation update

## Testing
- [ ] Added new tests
- [ ] All tests passing
- [ ] Coverage >70%

## Checklist
- [ ] Code formatted with black
- [ ] Linted with ruff
- [ ] Tests pass
- [ ] Documentation updated
- [ ] CHANGELOG updated
```

## Commit Message Format

We follow conventional commits for clarity:

```
type(scope): brief description

Detailed explanation if needed.

Fixes #123
```

**Types:**
- `feat` - New feature
- `fix` - Bug fix
- `docs` - Documentation
- `test` - Test additions/changes
- `refactor` - Code restructuring
- `perf` - Performance improvement
- `chore` - Build, deps, etc.

**Examples:**
```
feat(checks): add SSH key strength audit
fix(cli): handle non-standard SSH ports
docs: add Kubernetes deployment guide
test: improve crypto miner detection tests
```

## Review Process

1. Maintainers review your PR
2. Feedback provided via comments
3. Update your PR based on feedback
4. Once approved, maintainers merge

Expect 3-7 days for initial review during business hours.

## Development Tips

### Running Specific Tests
```bash
# Test specific class
pytest tests/test_auditless.py::TestMyFeature -v

# Test matching pattern
pytest tests/ -k "crypto" -v

# Show print output
pytest tests/ -s
```

### Docker Testing
```bash
# Build dev image
docker build -t auditless:dev .

# Test scan
docker run --rm auditless:dev --help
```

### Local Testing Against Real Host
```bash
python -m auditless 192.168.1.100 user password \
  --timeout 30 --command-timeout 120
```

## Questions?

- 💬 **Discussions:** [GitHub Discussions](https://github.com/Greg-2600/auditless/discussions)
- 📖 **Docs:** [README.md](../README.md)
- 🔒 **Security:** See [SECURITY.md](../SECURITY.md)

## Recognition

All contributors will be:
- Added to CHANGELOG.md
- Credited in releases
- Listed in contributors section

---

**Thank you for making Auditless better!** 🚀

## Labels and triage

Every new issue starts with `triage`. Maintainers then apply one or more
of these labels from [`.github/labels.yml`](labels.yml):

- `bug` — confirmed defect with a reproduction.
- `enhancement` — new feature or improvement.
- `documentation` — docs-only work.
- `good first issue` — small, well-scoped, newcomer-friendly work.
- `help wanted` — maintainers would welcome a contributor.
- `roadmap` — implements a numbered `ROADMAP.md` item.
- `security` — sensitive work; do not include exploit details publicly.

The label file is the source of truth. Apply it with
`python scripts/sync_labels.py --apply` (dry-run by default).

Looking for a first contribution? Filter issues by the
[`good first issue` label](https://github.com/Greg-2600/auditless/labels/good%20first%20issue)
and comment that you would like to take it. Open a draft pull request
early so a maintainer can confirm the scope before you invest a lot of
time.

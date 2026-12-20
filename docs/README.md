# 📚 Auditless - Documentation

Welcome to the comprehensive documentation for **Auditless**
(agentless Linux security scanner).

## Quick Navigation

### 🚀 Getting Started
- **[../README.md](../README.md)** - Main project README with quick start guide
- **[../SECURITY.md](../SECURITY.md)** - Security policies and vulnerability reporting

### 📖 Project Documentation

#### Release & Features
- **[MIGRATION_v4.md](MIGRATION_v4.md)** - Upgrade guide for the 4.0 package rename (from 3.x); **[RELEASE_NOTES_v2.0.0.md](RELEASE_NOTES_v2.0.0.md)** - v2.0.0 highlights (historical)
- **[FEATURES_ADDED.md](FEATURES_ADDED.md)** - Detailed v2.0.0 feature documentation
- **[../CHANGELOG.md](../CHANGELOG.md)** - Complete version history and changes

#### Development & Architecture
- **[PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md)** - Project organization and directory structure
- **[COMPLIANCE_AUTHORING.md](COMPLIANCE_AUTHORING.md)** - Framework YAML
- **[../.github/CONTRIBUTING.md](../.github/CONTRIBUTING.md)** - Contribution guidelines
- **[../.github/CODE_OF_CONDUCT.md](../.github/CODE_OF_CONDUCT.md)** - Community code of conduct

#### Planning & Roadmap (v3.0+)
- **[ANALYSIS_SUMMARY.md](ANALYSIS_SUMMARY.md)** - Executive summary of Auditless vs Lynis analysis (written under the former Auditless name)
- **[LYNIS_COMPARISON.md](LYNIS_COMPARISON.md)** - Detailed feature-by-feature comparison with Lynis
- **[IMPLEMENTATION_ROADMAP_V3.md](IMPLEMENTATION_ROADMAP_V3.md)** - Comprehensive roadmap for expanding to 70+ checks
- **[TEST_ID_REFERENCE.md](TEST_ID_REFERENCE.md)** - Lynis-compatible test ID allocation scheme

### 📝 Version Information

**Current Version:** 4.0.1 (Latest)  
**Release Date:** November 2026  
**Status:** ✅ Production Ready  
**Lynis Parity:** 95%

### ✨ What's New in v2.0.0

#### Major Features
- 🆔 **Test ID System** - Lynis-compatible test identifiers for all checks
- 📊 **JSON Output** - Machine-readable structured reports
- ⚙️ **Profile System** - YAML-based configuration and test filtering
- 🔍 **100+ Security Checks** - Comprehensive coverage across 24 categories
- 📈 **Hardening Index** - 0-100 score with per-category breakdown

## Remediation coverage

The generated check-to-fix matrix lives in
[REMEDIATION_COVERAGE.md](REMEDIATION_COVERAGE.md).

## Compliance attestation

Auditor-ready PDF and JSON attestation packs (scope, method, versions and
SHA-256 hashes) are generated offline from archived reports with
`auditless compliance attestation REPORT.json`. See the compliance
section in [../README.md](../README.md#cis-compliance-mapping).

## Compliance waivers

Time-boxed risk acceptance with a named approver and audit-trail records is
available through `/api/compliance/v1/hosts/{id}/waivers` and the dashboard
Compliance waivers card. See the compliance section in
[../README.md](../README.md#cis-compliance-mapping).

## Privilege scoping

Fix application and privileged scan probes should use the least privilege
that works. See [SUDO_SCOPING.md](SUDO_SCOPING.md) for the interactive
default and the scoped example in `examples/sudoers/auditless`.

## Incident response

Compromised-host triage and evidence capture live in
[IR_RUNBOOK.md](IR_RUNBOOK.md); the matching scan profile is
`examples/profiles/incident-response.yaml`.

## Check authoring

New checks follow one function, registry, runner-wiring, and test
workflow. See [CHECK_AUTHORING.md](CHECK_AUTHORING.md) for the guide and
the `auditless new-check` scaffold generator.

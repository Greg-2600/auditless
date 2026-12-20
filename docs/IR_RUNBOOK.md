# Incident-response runbook

Compromised-host triage with Auditless. This runbook covers the first
hours: preserve volatile evidence, take a reproducible baseline, keep
the evidence verifiable, then hand off without destroying the trail.

Auditless is an agentless scanner, not a forensic imager. It runs
read-only checks over SSH, but the target is still a live compromised
host: commands can be observed by an attacker, and any remediation
destroys evidence. Coordinate with the incident lead before connecting.

## 1. Prepare the case

- Open a case ID and record the authorisation for access.
- Record the operator, UTC start time, target hostname and reason.
- Use a trusted workstation for evidence storage and hashing.
- Prefer key authentication and strict host-key checking.
- Never paste credentials or private keys into notes or tickets.

Set the case directory on the trusted workstation:

```bash
export CASE="INC-2026-001"
mkdir -p "incident-${CASE}/evidence"
```

## 2. Preserve volatile evidence first

Capture the short-lived state before running a broad scan. Save command
output under the case directory and keep the exact commands used.

```bash
date -u
uptime
w
last -a
ss -tunap
ps auxww
lsof -nP -i
```

Also collect the time window around the suspected compromise from the
host's own logs, for example `journalctl --since`, authentication logs
and web-server access logs. Copy, do not truncate, log sources.

If the incident lead needs a memory or disk image, take it before any
cleanup or reboot. This runbook does not replace that process.

## 3. Run the compromised-host scan

The example profile is a conservative full scan: no checks are
skipped, and rootkit plus package-hygiene checks are enabled.

```bash
auditless profile lint \
  examples/profiles/incident-response.yaml

auditless "$TARGET" "$USER" --key-file "$KEY" \
  --profile examples/profiles/incident-response.yaml \
  --no-cache \
  --format json \
  --output "incident-${CASE}/evidence/auditless-scan.json"
```

`--no-cache` forces fresh remote command output for this run. Keep the
JSON report as the authoritative machine-readable record and render a
readable summary without rescanning:

```bash
auditless summary \
  "incident-${CASE}/evidence/auditless-scan.json" \
  --output "incident-${CASE}/evidence/summary.md"
```

If the report must be shared outside the incident team, redact it:
`--redact hosts,ips,users`. Keep the unredacted original in the evidence
store.

## 4. Record provenance and integrity

Capture the tool and target metadata next to the report, then hash every
evidence file. Hashes let reviewers prove the files did not change.

```bash
{
  date -u
  auditless --version
  ssh -V
} > "incident-${CASE}/evidence/metadata.txt"

sha256sum "incident-${CASE}"/evidence/* \
  > "incident-${CASE}/evidence/SHA256SUMS"
```

Store the command lines, profile contents, case ID and hashes in the
handoff note. Include the report's hardening index and scan timestamp.

## 5. Triage the findings

Start with categories that indicate an active compromise rather than a
hardening gap: malware and rootkit findings, unexpected UID 0 accounts,
SSH key or sudo changes, listening services, world-writable files in
system paths, and disabled auditing. Treat `fail` as active risk,
`warn` as a gap, and `unknown` as unproven, not safe.

Correlate the report with the volatile evidence from step 2. A process
or socket seen in `ss` and `ps` is stronger evidence than a config
finding alone. Record each conclusion with the supporting file name
and line.

## 6. Contain and hand off

- Contain the host only after the incident lead confirms evidence is
  preserved; network isolation can erase remote access to logs.
- Rotate credentials and keys from a trusted host, not the suspect one.
- Do not apply remediation scripts during evidence capture.
- Hand off the case ID, timeline, evidence hashes, scan JSON, summary,
  operator name and the exact Auditless version and profile used.

## Known limitations

- The scanner does not image disks or acquire memory.
- Commands run on the compromised host and may be visible to an
  attacker; coordinate timing with the incident lead.
- Distro-specific checks can return `unknown` when tooling is missing.
  Unknown results are excluded from scoring and require manual review.
- A clean scan does not prove a host is uncompromised. Use it as one
  evidence source alongside host and network forensics.

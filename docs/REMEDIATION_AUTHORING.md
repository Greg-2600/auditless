# Remediation Authoring Guide

Fixes live in `auditless/remediations.py` as `Remediation` entries.
A fix runs **only** after a user approves the exact rendered script, and
every apply is followed by an automatic verification rescan.

## Rules for a good remediation

1. **Idempotent.** Re-applying must be a no-op (guard with `grep -q`
   before appending, `cp -n` before backing up).
2. **Every privileged line is self-sufficient.** The runner pipes the
   approval password only to `sudo -S` invocations, and sudo timestamps
   do not reliably cross SSH exec channels — so each line carries its
   own `sudo -S`. Redirections must attach *inside* `sh -c` (never
   `echo | sudo` or heredocs on the sudo command itself: both steal
   sudo's stdin, so it reads data instead of the password).
3. **Validate and reload only what changed.** Any service config change
   ends with a config test (`sshd -t`). Prefer `systemctl reload <svc>`,
   fall back to `service <svc> reload` or `kill -HUP`, and never restart.
   Declare every touched service in `services`; safe fixes leave it empty.
   Add read-only `preflight` probes that run before the script: disk space
   is mandatory, and service fixes also check the binary exists and the
   current config passes `sshd -t`. A sudoers edit would add a
   `visudo -cf <file>` probe instead. A non-zero probe aborts the apply
   with `409` before any fix command runs (the shell export stops too).
4. **Narrow matching.** `test_ids` + `match_item` must select exactly the
   finding the script fixes — never a sibling finding under a shared ID.
5. **Honest risk.** `safe` = file writes with no service impact.
   `service` = touches a running service; spell out preconditions (e.g.
   "key auth already works") because a bad sshd reload locks people out.
   The expanded taxonomy adds `reboot` (needs a host restart),
   `data-loss-risk` (can overwrite or destroy data) and `irreversible`
   (cannot be restored from a backup). An entry may also carry secondary
   `risk_badges`, for example a `service` fix that also requires
   `reboot`. Per-badge `APPROVAL_POLICIES` escalate `reboot`,
   `data-loss-risk` and `irreversible` to typed confirmation and refuse
   non-interactive Ansible/Puppet/Chef exports; the shell export prompts.
6. **Verifiable.** The fix must flip its check on rescan in the
   containerized e2e range (`tests/test_e2e.py`). If it cannot flip
   there (needs reboot, bare metal, absent tooling), say so in the
   description instead of shipping it.

**No silent destructive operations.** The blocklist in
`DANGEROUS_PATTERNS` covers recursive deletes, filesystem formats,
raw device writes, firewall flushes, account deletion, power changes,
and similar. A matching fix is still reviewable, but approval requires
typing the exact remediation id and `auditless fix export` prompts for
the same confirmation before executing it. Config-management exports
(`--format ansible|puppet|chef`) refuse dangerous fixes because they
cannot prompt interactively; use the shell export for those. Prefer
adding a narrowly scoped fix over widening the blocklist.

## Anatomy of an entry

```python
Remediation(
    id="ssh-password-auth",          # stable slug for API/UI/tests
    title="Disable SSH password authentication",
    risk="service",                  # one of RISK_BADGES
    risk_badges=[],                  # optional secondary badges
    description="What it changes and how verification looks.",
    preconditions="Key-based auth already works for one account.",
    idempotence="cp -n keeps the first backup; grep -q guards the append.",
    services=["sshd", "ssh"],        # exact services the fix may reload
    test_ids=["SSH-7408"],           # findings it may address
    match_item="PasswordAuthentication",  # substring of the check item
    script=[                        # the exact commands, in order
        "sudo cp -n /etc/ssh/sshd_config /etc/ssh/sshd_config.auditless.bak",
        "...",
    ],
    preflight=[                     # read-only go/no-go probes (disk mandatory)
        PREFLIGHT_DISK,
        PREFLIGHT_SSHD_BINARY,
        PREFLIGHT_SSHD_SYNTAX,
    ],
    preview=[                       # dry-run unified diff targets (read-only fetch)
        PreviewSpec(
            "/etc/ssh/sshd_config",
            _set_sshd_directive("PasswordAuthentication", "no"),
        )
    ],
)
```

## Checklist before opening a PR

- [ ] Entry has `risk`, an `idempotence` proof, and a `test_ids` + `match_item`
      verify mapping (enforced by `test_catalog_conforms_to_authoring_guide`).
- [ ] `preflight` is read-only, includes `PREFLIGHT_DISK`, and service fixes
      also validate the current config before touching it.
- [ ] Dry-run (`GET /api/remediations`, propose endpoint) shows the script,
      preflight probes and `preview` targets; preview transforms match the
      script and are idempotent (a second pass produces an empty diff).
      Applying snapshots those preview targets first, and
      `POST /api/remediations/{proposal_id}/rollback` restores them before a
      verification rescan, so rollback stays deterministic too.
- [ ] Unit test: propose matches the finding; preflight failures abort; apply
      executes lines in order with `use_cache=False` (see
      `tests/test_remediations.py`). The shared
      `test_every_remediation_script_is_idempotent` runs each catalog script
      twice against a sandboxed temp root and fails if the second pass
      changes any file or drifts from its preview transform.
- [ ] Live-fire: apply against the throwaway SSH target, rescan, and
      show the finding flip warn/fail → pass.
- [ ] `services` lists every touched service; reloads prefer systemctl and
      never restart; `service`-risk entries reviewed twice.

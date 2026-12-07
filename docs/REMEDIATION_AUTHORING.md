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
4. **Narrow matching.** `test_ids` + `match_item` must select exactly the
   finding the script fixes — never a sibling finding under a shared ID.
5. **Honest risk.** `safe` = file writes with no service impact.
   `service` = touches a running service; spell out preconditions (e.g.
   "key auth already works") because a bad sshd reload locks people out.
6. **Verifiable.** The fix must flip its check on rescan in the
   containerized e2e range (`tests/test_e2e.py`). If it cannot flip
   there (needs reboot, bare metal, absent tooling), say so in the
   description instead of shipping it.

**No silent destructive operations.** The blocklist in
`DANGEROUS_PATTERNS` covers recursive deletes, filesystem formats,
raw device writes, firewall flushes, account deletion, power changes,
and similar. A matching fix is still reviewable, but approval requires
typing the exact remediation id and `auditless fix export` prompts for
the same confirmation before executing it. Prefer adding a narrowly
scoped fix over widening the blocklist.

## Anatomy of an entry

```python
Remediation(
    id="ssh-password-auth",          # stable slug for API/UI/tests
    title="Disable SSH password authentication",
    risk="service",                  # safe | service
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
)
```

## Checklist before opening a PR

- [ ] Entry has `risk`, an `idempotence` proof, and a `test_ids` + `match_item`
      verify mapping (enforced by `test_catalog_conforms_to_authoring_guide`).
- [ ] Dry-run (`GET /api/remediations`, propose endpoint) shows the script.
- [ ] Unit test: propose matches the finding; apply executes lines in
      order with `use_cache=False` (see `tests/test_remediations.py`).
- [ ] Live-fire: apply against the throwaway SSH target, rescan, and
      show the finding flip warn/fail → pass.
- [ ] `services` lists every touched service; reloads prefer systemctl and
      never restart; `service`-risk entries reviewed twice.

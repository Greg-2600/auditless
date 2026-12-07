# Least-Privilege Sudo Scoping

Auditless scans with the SSH account you provide and only calls `sudo`
for privileged checks and approved fixes. The scan never needs a
persistent root shell, and the recommended default is interactive sudo
with the account's normal password.

The example in
[`examples/sudoers/auditless`](../examples/sudoers/auditless) is the only
passwordless configuration this project recommends. It grants one
root-owned wrapper per remediation, and nothing else.

## What Auditless Actually Needs

- **Read-only checks.** Privileged probes run as `sudo -S <command>`
  while the scan is in progress. Supplying the SSH/sudo password for the
  run is enough; no sudoers change is required.
- **Remediation apply.** Each approved line runs as `sudo -S <command>`
  over the SSH session. The account may enter its password interactively,
  or use a narrowly scoped wrapper described below.
- **No root login.** Do not enable SSH root login or share a root key to
  avoid sudo. Use a named account with sudo rights instead.

## Never Grant These

The following rules defeat the purpose of using sudo and should not be
installed, even for convenience:

- `NOPASSWD: ALL` or `ALL=(ALL:ALL) NOPASSWD: ALL`.
- Passwordless shells such as `/bin/sh`, `/bin/bash`, `/bin/dash`, or
  `/usr/bin/env`.
- Command prefixes with wildcards, for example `/usr/bin/systemctl *`
  or `/usr/bin/apt-get *`. A wildcard lets the account run every
  subcommand, not just the one a fix needs.
- Editable files or `sudoedit` entries for `/etc/sudoers*`,
  `/etc/ssh/sshd_config`, or `/etc/sysctl.d/`.

`sudo -S sh -c '...'` is especially important: sudoers cannot safely
constrain the arguments inside the quoted shell string, so allowing the
`sh` binary is equivalent to unrestricted root.

## Recommended Unattended Setup

Use the root-owned wrapper pattern when scans must remediate without an
interactive password.

- Export the exact fix on a trusted workstation, then copy it to the
  target. The export contains only catalog commands for that fix.
- Install it as `/usr/local/sbin/auditless-fix-<id>`, owned by
  `root:root`, mode `0755`. The SSH account must not be able to write
  this path or its parent directories.
- Install the scoped sudoers fragment from
  [`examples/sudoers/auditless`](../examples/sudoers/auditless) as
  `/etc/sudoers.d/auditless`, owned by `root:root`, mode `0440`.
- Validate and inspect the effective rules:

```bash
sudo visudo -cf /etc/sudoers.d/auditless
sudo -l -U auditless
```

- Prove the limits before relying on them. Listing a wrapper must
  succeed without running it, and a shell must be rejected:

```bash
sudo -n -l /usr/local/sbin/auditless-fix-ssh-password-auth
sudo -n /bin/sh -c id   # must be rejected
```

Replace `auditless` with the SSH account name. The example lists one
wrapper for every remediation currently in the catalog. Regenerate the
list when the catalog changes; a missing wrapper only blocks that fix,
it does not widen access.

## Installing The Fragment

```bash
sudo install -o root -g root -m 0440 \
  examples/sudoers/auditless /etc/sudoers.d/auditless
sudo visudo -cf /etc/sudoers.d/auditless
```

Do not edit `/etc/sudoers` directly. Remove the fragment to revoke the
wrappers:

```bash
sudo rm /etc/sudoers.d/auditless
sudo visudo -c
```

## Verification Checklist

- [ ] The SSH account has a normal password or key, not root.
- [ ] `sudo -l -U <account>` lists only the intended wrappers.
- [ ] No rule contains `NOPASSWD: ALL`, a bare shell, or a wildcard.
- [ ] Wrappers and `/etc/sudoers.d/auditless` are root-owned and not
      writable by the SSH account.
- [ ] `visudo -c` passes after every change.
- [ ] Failed fixes and denied sudo attempts are reviewed in the audit log.

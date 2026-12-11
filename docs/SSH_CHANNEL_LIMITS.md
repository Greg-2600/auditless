# SSH channel limits and retry behaviour

Auditless runs one SSH exec channel per remote command. OpenSSH bounds how
many channels a single connection may have open at once with `MaxSessions`
(default `10`), and how many unauthenticated connections may start at once
with `MaxStartups` (default `10:30:100`). A parallel scan (`--jobs`) or a
fleet scan against a small target can briefly exceed `MaxSessions`; paramiko
then raises `SSHException: Unable to open channel.` instead of a
`ChannelException`.

## What Auditless retries

`_run()` makes up to three attempts for transient channel-open failures:

- `paramiko.ssh_exception.ChannelException`
- `EOFError`
- `SSHException` whose message contains `Unable to open channel.` or
  `Timeout opening channel.`

The backoff sleeps `0.5s` then `1.0s` between attempts; there is no sleep
after the final attempt. Other SSH errors (authentication, host-key, and
protocol negotiation failures) surface immediately and are never retried.

This is separate from `--retries`, which retries the initial TCP connect and
SSH handshake. No extra flag is needed for channel retries.

## If channel-open errors persist

Raise the per-connection limit on the target and reload sshd:

```bash
# /etc/ssh/sshd_config
MaxSessions 30
```

Validate before reloading with `sshd -t`, then use `systemctl reload sshd`
(or `sshd` on RHEL-family hosts). Also review:

- `MaxStartups 10:30:100` (start:rate-full:rate-limit) for connection
  bursts from fleet scans.
- Per-user process limits (`ulimit -u`, `/etc/security/limits.conf`); sshd
  forks a process per session, so a low limit manifests as channel
  exhaustion.
- Lower `--jobs` for very small targets while keeping scan concurrency
  higher for normal hosts.

The retry is bounded so a genuinely misconfigured or overloaded target
fails the check rather than hanging the scan indefinitely.

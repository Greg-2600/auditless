"""Additional offline coverage for remaining branches in ``auditless.checks``.

Every test stubs the SSH transport with a ``Mock`` returning scripted
``(code, stdout, stderr)`` tuples, so no host or network access is required.
"""

from datetime import datetime, timedelta
from unittest.mock import MagicMock, Mock, patch

import pytest
from paramiko.ssh_exception import ChannelException, SSHException

from auditless import checks


@pytest.fixture(autouse=True)
def _disable_cache():
    """Keep scripted command outputs isolated between tests."""
    checks.disable_command_cache()
    checks.reset_command_cache()
    yield
    checks.enable_command_cache()
    checks.reset_command_cache()


def _ssh(*results):
    ssh = Mock()
    ssh._client = None
    ssh.hostname = "extended-coverage"
    ssh.run = MagicMock(side_effect=list(results))
    return ssh


class _FakeChannel:
    def __init__(self, ready=True):
        self._ready = ready
        self.closed = False

    def exit_status_ready(self):
        return self._ready

    def recv_exit_status(self):
        return 0

    def close(self):
        self.closed = True


class _FakeStdout:
    def __init__(self, ready=True):
        self.channel = _FakeChannel(ready)

    def read(self):
        return b"ok"


class _FakeStderr:
    def read(self):
        return b""


class _FakeStdin:
    def write(self, data):
        pass

    def flush(self):
        pass

    def close(self):
        pass


class TestRunTransportBranches:
    def test_run_retries_channel_errors_then_succeeds(self):
        ssh = Mock()
        ssh.hostname = "retry-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[
                ChannelException("busy", "busy"),
                ChannelException("busy", "busy"),
                (_FakeStdin(), _FakeStdout(), _FakeStderr()),
            ]
        )
        with patch("auditless.checks.time.sleep") as sleep:
            result = checks._run(ssh, "echo ok")
        assert result == (0, "ok", "")
        assert sleep.call_count == 2

    def test_run_retries_channel_open_exhaustion_then_succeeds(self):
        """Paramiko's plain "Unable to open channel." is retryable.

        OpenSSH's ``MaxSessions`` limit surfaces under parallel bursts as a
        non-``ChannelException`` SSHException; it must not abort the scan.
        """
        ssh = Mock()
        ssh.hostname = "channel-open-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[
                SSHException("Unable to open channel."),
                (_FakeStdin(), _FakeStdout(), _FakeStderr()),
            ]
        )
        with patch("auditless.checks.time.sleep") as sleep:
            result = checks._run(ssh, "echo ok")
        assert result == (0, "ok", "")
        assert sleep.call_count == 1

    def test_run_retries_channel_open_timeout(self):
        """paramiko also reports a channel-open timeout as plain SSHException."""
        ssh = Mock()
        ssh.hostname = "channel-timeout-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[
                SSHException("Timeout opening channel."),
                (_FakeStdin(), _FakeStdout(), _FakeStderr()),
            ]
        )
        with patch("auditless.checks.time.sleep") as sleep:
            result = checks._run(ssh, "echo ok")
        assert result == (0, "ok", "")
        assert sleep.call_count == 1

    def test_run_does_not_retry_unrelated_ssh_errors(self):
        """Auth/negotiation errors surface immediately instead of flapping."""
        ssh = Mock()
        ssh.hostname = "ssh-error-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[SSHException("Authentication failed.")]
        )
        with patch("auditless.checks.time.sleep") as sleep:
            with pytest.raises(SSHException, match="Authentication failed"):
                checks._run(ssh, "echo ok")
        assert sleep.call_count == 0

    def test_run_raises_after_all_channel_open_retries_fail(self):
        """Exhausting channel-open retries preserves the original error."""
        ssh = Mock()
        ssh.hostname = "channel-open-fail-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[SSHException("Unable to open channel.")] * 3
        )
        with patch("auditless.checks.time.sleep") as sleep:
            with pytest.raises(SSHException, match="Unable to open channel"):
                checks._run(ssh, "echo ok")
        assert sleep.call_count == 2

    def test_run_times_out_when_exit_status_never_ready(self):
        ssh = Mock()
        ssh.hostname = "timeout-host"
        ssh._client = Mock()
        stdout = _FakeStdout(ready=False)
        ssh._client.exec_command = MagicMock(
            return_value=(_FakeStdin(), stdout, _FakeStderr())
        )
        with patch("auditless.checks.time.monotonic", side_effect=[0.0, 2.0]):
            result = checks._run(ssh, "sleep", command_timeout=1.0)
        assert result == (-1, "", "command timeout after 1.0s")
        assert stdout.channel.closed is True

    def test_run_raises_after_all_retries_fail(self):
        ssh = Mock()
        ssh.hostname = "retry-fail-host"
        ssh._client = Mock()
        ssh._client.exec_command = MagicMock(
            side_effect=[
                ChannelException("busy", "busy"),
                ChannelException("busy", "busy"),
                ChannelException("busy", "busy"),
            ]
        )
        with patch("auditless.checks.time.sleep"):
            with pytest.raises(ChannelException):
                checks._run(ssh, "echo ok")

    def test_run_sleeps_while_exit_status_is_not_ready(self):
        ssh = Mock()
        ssh.hostname = "wait-host"
        ssh._client = Mock()
        stdout = _FakeStdout()
        stdout.channel.exit_status_ready = MagicMock(side_effect=[False, True])
        ssh._client.exec_command = MagicMock(
            return_value=(_FakeStdin(), stdout, _FakeStderr())
        )
        with patch("auditless.checks.time.monotonic", side_effect=[0.0, 0.5]):
            with patch("auditless.checks.time.sleep") as sleep:
                result = checks._run(ssh, "echo ok", command_timeout=1.0)
        assert result == (0, "ok", "")
        sleep.assert_called_once_with(0.001)


class TestSshAndNetworkChecks:
    def test_ssh_config_password_fallback_and_good_rating(self):
        fallback = (
            "PasswordAuthentication no\n"
            "PermitRootLogin no\n"
            "AllowUsers admin\n"
            "Port 22\n"
            "MaxAuthTries 6\n"
            "LoginGraceTime 120\n"
        )
        results = checks.check_ssh_config(_ssh((1, "", ""), (0, fallback, "")), "pw")
        rating = results[-1]
        assert rating.status == "pass"
        assert "Good" in rating.details

    def test_firewall_command_failure_warns(self):
        result = checks.check_firewall(_ssh((1, "", "boom")))
        assert result.status == "warn"
        assert "failed" in result.details.lower()

    def test_time_sync_chrony_nts_configured(self):
        timedatectl = "NTP=yes\nNTPSynchronized=yes\n"
        chrony = (
            "CHRONY_PRESENT\n"
            "System time    0.125000 seconds fast of NTP time\n"
            "===AUTHDATA\n"
            "Name/IP Address  KeyID  NTS\n"
        )
        config = "server time.example iburst nts\n"
        result = checks.check_time_sync_extended(
            _ssh(
                (0, timedatectl, ""),
                (0, chrony, ""),
                (0, config, ""),
                (0, "", ""),
            )
        )
        assert result.status == "pass"
        assert "NTS sources configured" in result.details

    def test_accounts_passwd_read_failure_warns(self):
        result = checks.check_accounts(_ssh((1, "", "denied")))
        assert result.status == "warn"
        assert "read failed" in result.details.lower()


class TestListeningAndSudo:
    def test_parse_attribution_skips_empty_pid(self):
        info = checks._parse_attribution(
            "PID:\nEXE:/bin/x\ncmd\nPID:42\nEXE:/bin/y\narg\nPKG:pkg\n"
        )
        assert info == {"42": ("/bin/y", "arg", "PKG:pkg")}

    def test_listening_services_classifies_https_db_dns_and_other(self):
        out = (
            "tcp LISTEN 0 0 0.0.0.0:443 0.0.0.0:*\n"
            "tcp LISTEN 0 0 0.0.0.0:3306 0.0.0.0:*\n"
            "tcp LISTEN 0 0 0.0.0.0:53 0.0.0.0:*\n"
            "tcp LISTEN 0 0 0.0.0.0:12345 0.0.0.0:*\n"
        )
        result = checks.check_listening_services(_ssh((0, out, "")))
        assert result.status == "unknown"
        assert "4 public listeners" in result.details

    def test_listening_services_skips_kernel_threads_without_binary(self):
        out = 'tcp LISTEN 0 0 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))'
        attr = "PID:10\nEXE:\n\n"
        result = checks.check_listening_services(_ssh((0, out, ""), (0, attr, "")))
        assert result.status == "pass"
        assert "0/1 attributed to packages" in result.details

    def test_abnormal_network_processes_netstat_and_custom_ports(self):
        out = (
            "\n"
            "Local Address Foreign Address State LISTEN\n"
            "tcp 0 0 0.0.0.0:12345 0.0.0.0:* LISTEN 100/foo\n"
            "tcp 0 0 0.0.0.0:12346 0.0.0.0:* LISTEN 101/foo\n"
            "tcp 0 0 0.0.0.0:12347 0.0.0.0:* LISTEN 102/foo\n"
            "tcp 0 0 0.0.0.0:12348 0.0.0.0:* LISTEN 103/foo\n"
        )
        result = checks.check_abnormal_network_processes(_ssh((0, out, "")))
        assert result.status == "warn"
        assert "+1 more" in result.details

    def test_unexpected_sudo_usage_unrestricted_all(self):
        result = checks.check_unexpected_sudo_usage(
            _ssh((0, "deploy ALL=(ALL) ALL\n", ""), (0, "", ""))
        )
        assert result.status == "warn"
        assert "Unrestricted" in result.details

    def test_sudoers_d_auditing_reports_extra_critical_and_syntax(self):
        perms = (
            "0666 0 /etc/sudoers\n"
            "0666 0 /a\n"
            "0666 0 /b\n"
            "0666 0 /c\n"
            "zzz 0 /bad\n"
        )
        ssh = _ssh(
            (0, "/usr/bin/sudo", ""),
            (0, "root ALL=(ALL:ALL) ALL\n", ""),
            (0, perms, ""),
            (0, "syntax error\n", ""),
        )
        result = checks.check_sudoers_d_auditing(ssh, "pw")
        assert result.status == "fail"
        assert "+1 more" in result.details

    def test_sudoers_d_auditing_warns_nonroot_owner_and_syntax(self):
        perms = (
            "0440 1000 /etc/sudoers.d/a\n"
            "0440 1000 /etc/sudoers.d/b\n"
            "0440 1000 /etc/sudoers.d/c\n"
            "0440 1000 /etc/sudoers.d/d\n"
            "0440 1000 /etc/sudoers.d/e\n"
        )
        ssh = _ssh(
            (0, "/usr/bin/sudo", ""),
            (0, "root ALL=(ALL:ALL) ALL\n", ""),
            (0, perms, ""),
            (0, "syntax error\n", ""),
        )
        result = checks.check_sudoers_d_auditing(ssh, "pw")
        assert result.status == "warn"
        assert "+3 more" in result.details


class TestAccountAndProcessBranches:
    def test_recently_created_accounts_skips_bad_dates_and_summarizes(self):
        now = datetime.now()
        lines = [
            f"{(now - timedelta(days=day)).strftime('%Y-%m-%d %H:%M:%S')}.000|u{day}"
            for day in range(1, 5)
        ]
        lines.append("not-a-date|broken")
        result = checks.check_recently_created_accounts(_ssh((0, "\n".join(lines), "")))
        assert result.status == "warn"
        assert "+1 more" in result.details

    def test_system_binary_modifications_summarizes_more_than_three(self):
        out = "/bin/bash\n/bin/sh\n/bin/ls\n/usr/bin/sudo\n"
        result = checks.check_system_binary_modifications(_ssh((0, out, "")))
        assert result.status == "warn"
        assert "+1 more" in result.details

    def test_cron_and_timers_command_failure_warns(self):
        result = checks.check_cron_and_timers(_ssh((1, "", "nope")))
        assert result.status == "warn"
        assert "Could not" in result.details

    def test_stale_user_accounts_skips_blank_and_bad_dates(self):
        out = "bad Jan XX 2024 10:00:00\n\nbad Feb XX 2024 10:00:00"
        result = checks.check_stale_user_accounts(_ssh((0, out, "")))
        assert result.status == "pass"

    def test_process_resource_usage_ignores_non_numeric_values(self):
        result = checks.check_process_resource_usage(
            _ssh((0, "root nope 50 /bin/x|", ""))
        )
        assert result.status == "pass"


class TestGatherHelpers:
    def test_gather_suid_binaries_error_and_success(self):
        assert "Could not" in checks.gather_suid_binaries(_ssh((1, "", "x")))
        assert checks.gather_suid_binaries(_ssh((0, " /bin/su \n", ""))) == "/bin/su"

    def test_gather_root_logins_error_and_success(self):
        assert "No recent" in checks.gather_root_logins(_ssh((1, "", "x")))
        assert checks.gather_root_logins(_ssh((0, "root pts/0\n", ""))) == "root pts/0"

    def test_gather_ssh_logins_password_and_errors(self):
        assert "No successful" in checks.gather_successful_ssh_logins(
            _ssh((1, "", "x")), "pw"
        )
        assert (
            checks.gather_successful_ssh_logins(
                _ssh((0, "Accepted publickey\n", "")), "pw"
            )
            == "Accepted publickey"
        )
        assert "No failed" in checks.gather_failed_ssh_logins(_ssh((1, "", "x")), "pw")
        assert (
            checks.gather_failed_ssh_logins(_ssh((0, "Failed password\n", "")), "pw")
            == "Failed password"
        )

    def test_gather_top_processes_and_disk_usage(self):
        assert "Could not" in checks.gather_top_processes(_ssh((1, "", "x")))
        assert checks.gather_top_processes(_ssh((0, "1 bash\n", ""))) == "1 bash"
        assert "Could not" in checks.gather_disk_usage_dirs(_ssh((1, "", "x")), "pw")
        assert checks.gather_disk_usage_dirs(_ssh((0, "1G /\n", "")), "pw") == "1G /"

    def test_gather_available_updates_and_firewall_rules(self):
        assert "Could not" in checks.gather_available_updates(_ssh((1, "", "x")), "pw")
        assert (
            checks.gather_available_updates(_ssh((0, "7", "")), "pw")
            == "7 packages available for update"
        )
        assert "Could not" in checks.gather_firewall_rules(_ssh((1, "", "x")), "pw")
        assert (
            checks.gather_firewall_rules(_ssh((0, "ufw active", "")), "pw")
            == "ufw active"
        )

    def test_gather_sshd_config_check_password_and_error(self):
        assert (
            checks.gather_sshd_config_check(_ssh((0, "port 22\n", "")), "pw")
            == "port 22"
        )
        assert "Could not" in checks.gather_sshd_config_check(_ssh((1, "", "x")), "")

    def test_gather_failed_systemd_units_error_none_and_classification(self):
        assert "Could not" in checks.gather_failed_systemd_units(_ssh((1, "", "x")))
        assert (
            checks.gather_failed_systemd_units(_ssh((0, "No failed units", "")))
            == "No failed units"
        )
        out = (
            "systemd-networkd.service failed\n"
            "snap-foo.service failed\n"
            "custom.service failed\n"
        )
        result = checks.gather_failed_systemd_units(_ssh((0, out, "")))
        assert "=== CRITICAL UNITS ===" in result
        assert "=== WARNING UNITS ===" in result
        assert "=== INFO UNITS ===" in result

    def test_gather_sudoers_info_password_and_error(self):
        assert (
            checks.gather_sudoers_info(_ssh((0, "Sudoers syntax: OK", "")), "pw")
            == "Sudoers syntax: OK"
        )
        assert "Could not" in checks.gather_sudoers_info(_ssh((1, "", "x")), "pw")

    def test_gather_critical_file_permissions_error_and_success(self):
        assert "Could not" in checks.gather_critical_file_permissions(
            _ssh((1, "", "x"))
        )
        assert (
            checks.gather_critical_file_permissions(
                _ssh((0, "-rw-r--r-- /etc/passwd", ""))
            )
            == "-rw-r--r-- /etc/passwd"
        )

    def test_gather_unused_packages_apt_bloat_and_yum_password(self):
        apt = _ssh(
            (0, "apt", ""),
            (0, "Remov foo\n", ""),
            (0, "", ""),
            (0, "telnet\ncups\n", ""),
        )
        assert "Potentially Unnecessary Packages" in checks.gather_unused_packages(apt)
        yum = _ssh((0, "yum", ""), (0, "duplicate pkg\n", ""))
        assert "Duplicate/Orphaned Packages" in checks.gather_unused_packages(yum, "pw")


class TestSecurityCheckBranches:
    def test_suspicious_connections_failure_and_warn_threshold(self):
        assert (
            checks.check_suspicious_network_connections(_ssh((1, "", "x"))).status
            == "warn"
        )
        result = checks.check_suspicious_network_connections(
            _ssh((0, "21", ""), (0, "detail", ""))
        )
        assert result.status == "warn"
        assert "21 external" in result.details

    def test_hidden_files_search_failure_and_small_count(self):
        assert (
            checks.check_hidden_files_in_system_dirs(_ssh((1, "", "x"))).status
            == "warn"
        )
        result = checks.check_hidden_files_in_system_dirs(
            _ssh((0, "2", ""), (0, "/tmp/.x", ""))
        )
        assert result.status == "warn"
        assert "2 hidden" in result.details

    def test_kernel_modules_failure_and_high_count(self):
        assert checks.check_kernel_module_integrity(_ssh((1, "", "x"))).status == "warn"
        result = checks.check_kernel_module_integrity(_ssh((0, "200", ""), (0, "", "")))
        assert result.status == "warn"
        assert "high count" in result.details

    def test_weak_password_policy_short_minlen_warns(self):
        result = checks.check_weak_password_policy(_ssh((0, "minlen = 6\n", "")))
        assert result.status == "warn"
        assert "6" in result.details

    def test_pam_faillock_non_numeric_values_warn(self):
        ssh = _ssh(
            (0, "auth required pam_faillock.so preauth", ""),
            (0, "deny = many\nunlock_time = 600\n", ""),
            (0, "retry = lots\n", ""),
        )
        result = checks.check_pam_faillock(ssh, "")
        assert result.status == "warn"
        assert "non-numeric" in result.details

    def test_container_escape_invalid_docker_count_and_overlay_warning(self):
        invalid = _ssh(
            (0, "none", ""),
            (0, "0", ""),
            (0, "restricted", ""),
            (0, "many", ""),
        )
        assert checks.check_container_escape_indicators(invalid).status == "pass"
        active = _ssh(
            (0, "none", ""),
            (0, "3", ""),
            (0, "restricted", ""),
            (0, "2", ""),
        )
        result = checks.check_container_escape_indicators(active)
        assert result.status == "warn"
        assert "overlay" in result.details

    def test_arp_spoofing_failure_and_large_table(self):
        assert checks.check_arp_spoofing(_ssh((1, "", "x"))).status == "warn"
        result = checks.check_arp_spoofing(_ssh((0, "", ""), (0, "101", "")))
        assert result.status == "warn"
        assert "101" in result.details

    def test_dns_tampering_read_failure_and_blank_nameserver(self):
        assert checks.check_dns_tampering(_ssh((1, "", "x"))).status == "warn"
        result = checks.check_dns_tampering(_ssh((0, "10.0.0.1\n\n10.0.0.2", "")))
        assert result.status == "pass"

    def test_crypto_miners_port_cpu_parse_and_high_cpu(self):
        port = checks.check_crypto_miners(
            _ssh((0, "", ""), (0, "tcp 0 0 1.2.3.4:3333", ""), (0, "0", ""))
        )
        assert port.status == "fail"
        bad_cpu = checks.check_crypto_miners(
            _ssh((0, "", ""), (0, "", ""), (0, "not-a-number", ""))
        )
        assert bad_cpu.status == "pass"
        hot = checks.check_crypto_miners(
            _ssh((0, "", ""), (0, "", ""), (0, "95.0", ""))
        )
        assert hot.status == "warn"

    def test_critical_binary_world_writable_fails(self):
        result = checks.check_file_integrity_critical_binaries(
            _ssh((0, "", ""), (0, "-rwxrwxrwx /bin/bash", ""))
        )
        assert result.status == "fail"

    def test_log_tampering_few_entries_and_unparseable_syslog(self):
        assert checks.check_log_tampering(_ssh((0, "10", ""))).status == "warn"
        result = checks.check_log_tampering(
            _ssh((0, "100", ""), (0, "not-a-number", "")), "pw"
        )
        assert result.status == "warn"
        assert "System logs are empty" in result.details

    def test_privilege_escalation_capability_and_writable_passwd(self):
        cap = _ssh(
            (0, "", ""),
            (0, "/usr/bin/x cap_setuid+ep", ""),
            (0, "protected", ""),
            (0, "", ""),
        )
        result = checks.check_privilege_escalation_vectors(cap)
        assert result.status == "warn"
        assert "capabilities" in result.details
        writable = _ssh((0, "", ""), (0, "", ""), (0, "writable", ""), (0, "", ""))
        result = checks.check_privilege_escalation_vectors(writable)
        assert result.status == "warn"
        assert "passwd" in result.details

    def test_privilege_escalation_sudo_versions_and_multiple_vectors(self):
        for version, expected in (
            ("Sudo version 1.8.31", "warn"),
            ("Sudo version 1.9.3", "warn"),
            ("Sudo version 1.9.5", "pass"),
        ):
            ssh = _ssh((0, "", ""), (0, "", ""), (0, "protected", ""), (0, version, ""))
            assert checks.check_privilege_escalation_vectors(ssh).status == expected
        multi = _ssh(
            (0, "deploy ALL=(ALL) NOPASSWD: ALL", ""),
            (0, "", ""),
            (0, "writable", ""),
            (0, "", ""),
        )
        assert checks.check_privilege_escalation_vectors(multi).status == "fail"

    def test_world_writable_and_deleted_handles_failures(self):
        assert (
            checks.check_world_writable_system_files(_ssh((1, "", "x"))).status
            == "warn"
        )
        assert checks.check_deleted_file_handles(_ssh((1, "", "x"))).status == "warn"

    def test_sysctl_extended_non_numeric_paranoid(self):
        ssh = _ssh(
            (0, "net.ipv4.ip_forward = 0\n", ""),
            (0, "kernel.perf_event_paranoid = abc\n", ""),
        )
        assert checks.check_sysctl_extended(ssh).status == "warn"

    def test_file_integrity_tools_edge_cases(self):
        invalid_now = _ssh((0, "aide\n", ""), (0, "NOW:not-a-number\n", ""))
        assert checks.check_file_integrity_tools(invalid_now).status == "unknown"

        tripwire_unscheduled = _ssh(
            (0, "tripwire\n", ""), (0, "NOW:100\nTRIPWIRE_DB:50\n", "")
        )
        result = checks.check_file_integrity_tools(tripwire_unscheduled)
        assert result.status == "warn"
        assert "no scheduled checks" in result.details.lower()

        tripwire_missing = _ssh((0, "tripwire\n", ""), (0, "NOW:100\n", ""))
        result = checks.check_file_integrity_tools(tripwire_missing)
        assert result.status == "warn"
        assert "not initialized" in result.details.lower()

        samhain_missing = _ssh((0, "samhain\n", ""), (0, "NOW:100\n", ""))
        result = checks.check_file_integrity_tools(samhain_missing)
        assert result.status == "warn"
        assert "database not initialized" in result.details.lower()

        samhain_unmonitored = _ssh(
            (0, "samhain\n", ""), (0, "NOW:100\nSAMHAIN_DB:50\n", "")
        )
        result = checks.check_file_integrity_tools(samhain_unmonitored)
        assert result.status == "warn"
        assert "neither running nor scheduled" in result.details

        unknown_tool = _ssh((0, "mystery-tool\n", ""), (0, "NOW:100\n", ""))
        result = checks.check_file_integrity_tools(unknown_tool)
        assert result.status == "unknown"
        assert "no freshness evidence" in result.details

    def test_selinux_permissive_with_apparmor_enabled_warns(self):
        result = checks.check_selinux_apparmor(_ssh((0, "Permissive", ""), (0, "", "")))
        assert result.status == "warn"
        assert "Permissive" in result.details

    def test_filesystem_mounts_var_tmp_and_dev_shm_missing_noexec(self):
        out = (
            "/dev/sda1 on / type ext4 (rw)\n"
            "tmpfs on /var/tmp type tmpfs (rw,nosuid,nodev)\n"
            "tmpfs on /dev/shm type tmpfs (rw,nodev)\n"
        )
        result = checks.check_filesystem_mounts(_ssh((0, out, "")))
        assert result.status == "warn"
        assert "/var/tmp missing noexec" in result.details
        assert "/dev/shm missing noexec" in result.details
        assert "/dev/shm missing nosuid" in result.details

    def test_usb_storage_invalid_rule_count_and_inactive_rules(self):
        invalid = _ssh(
            (0, "", ""),
            (
                0,
                "AUTH_DEFAULT:-1\nusb1\nUSBGUARD_RULES:many\n"
                "USBGUARD_ACTIVE:inactive\n",
                "",
            ),
        )
        result = checks.check_usb_storage(invalid, "")
        assert result.status == "warn"
        assert "authorized_default=-1" in result.details

        inactive = _ssh(
            (0, "", ""),
            (
                0,
                "AUTH_DEFAULT:-1\nusb1\nUSBGUARD_RULES:2\n"
                "USBGUARD_ACTIVE:inactive\n",
                "",
            ),
        )
        result = checks.check_usb_storage(inactive, "")
        assert result.status == "warn"
        assert "daemon inactive" in result.details

    def test_web_server_apache_password_paths(self):
        ssh = _ssh(
            (0, "apache2", ""),
            (0, "ServerTokens Prod", ""),
            (0, "ServerSignature Off", ""),
            (0, "LISTEN 443", ""),
        )
        result = checks.check_web_server_security(ssh, "pw")
        assert result.status == "pass"

    def test_mail_server_exim_sendmail_and_missing_relay(self):
        assert (
            checks.check_mail_server_security(_ssh((0, "exim", ""), (0, "", ""))).status
            == "pass"
        )
        assert (
            checks.check_mail_server_security(
                _ssh((0, "sendmail", ""), (0, "", ""))
            ).status
            == "pass"
        )
        result = checks.check_mail_server_security(
            _ssh(
                (0, "postfix", ""),
                (0, "smtpd_relay_restrictions = permit_sasl_authenticated", ""),
                (0, "smtpd_use_tls = yes", ""),
                (0, "", ""),
            )
        )
        assert result.status == "warn"
        assert "Relay restrictions" in result.details


class TestRegistryAndPrivilege:
    def test_attach_test_ids_is_idempotent(self):
        checks._attach_test_ids()

    def test_get_privilege_sudo_probe_exception(self):
        ssh = _ssh((0, "1000", ""))
        ssh.run = MagicMock(side_effect=[(0, "1000", ""), RuntimeError("probe failed")])
        info = checks.get_privilege(ssh)
        assert info.uid == "1000"
        assert info.sudo_no_password is False

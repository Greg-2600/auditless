"""Unit tests for DNS security checks module."""

# pylint: disable=protected-access,duplicate-code,line-too-long,too-many-lines,too-few-public-methods,redefined-outer-name,import-outside-toplevel,trailing-newlines

from unittest.mock import MagicMock

import pytest

from auditless.checks import disable_command_cache, reset_command_cache
from auditless.checks_dns import (
    check_dns_server_installed,
    check_dns_service_configuration,
    check_dnssec_configured,
    check_tsig_authentication,
    check_zone_transfer_restrictions,
    run_all_dns_checks,
)


@pytest.fixture(scope="session", autouse=True)
def _disable_cache_for_tests():
    """Disable command cache during testing."""
    disable_command_cache()
    yield
    reset_command_cache()


def create_mock_ssh(return_values):
    """Helper to create properly structured SSH mock.

    Args:
        return_values: List of tuples (exit_code, stdout_str, stderr_str)

    Returns:
        MagicMock SSH session with properly configured exec_command
    """
    ssh = MagicMock()
    ssh._client = MagicMock()

    responses = []
    for exit_code, stdout_str, stderr_str in return_values:
        stdin = MagicMock(write=MagicMock(), flush=MagicMock(), close=MagicMock())
        stdout = MagicMock(
            read=MagicMock(return_value=stdout_str.encode()),
            channel=MagicMock(
                exit_status_ready=MagicMock(return_value=True),
                recv_exit_status=MagicMock(return_value=exit_code),
            ),
        )
        stderr = MagicMock(read=MagicMock(return_value=stderr_str.encode()))
        responses.append((stdin, stdout, stderr))

    ssh._client.exec_command.side_effect = responses
    return ssh


class TestCheckDNSServerInstalled:
    """Tests for check_dns_server_installed function."""

    def test_bind_installed(self):
        """Test when BIND is installed."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named
                (0, "BIND 9.16.1", ""),  # named -v
                (1, "", ""),  # which dnsmasq
                (1, "", ""),  # dnsmasq --version (not reached)
                (1, "", ""),  # which unbound
                (1, "", ""),  # unbound -V (not reached)
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "BIND" in result.details

    def test_dnsmasq_installed(self):
        """Test when dnsmasq is installed."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (0, "/usr/sbin/dnsmasq", ""),  # which dnsmasq
                (0, "Dnsmasq version 2.80", ""),  # dnsmasq --version
                (1, "", ""),  # which unbound
                (1, "", ""),  # unbound -V (just in case, shouldn't be called)
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "dnsmasq" in result.details

    def test_unbound_installed(self):
        """Test when Unbound is installed."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (0, "/usr/sbin/unbound", ""),  # which unbound
                (0, "Version 1.9.4", ""),  # unbound -V
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "Unbound" in result.details

    def test_no_dns_server(self):
        """Test when no DNS server is installed."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (1, "", ""),  # which unbound
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "pass"


class TestCheckDNSSECConfigured:
    """Tests for check_dnssec_configured function."""

    def test_dnssec_configured(self):
        """Test when DNSSEC is configured."""
        ssh = create_mock_ssh(
            [
                (0, "2", ""),  # grep dnssec-validation wc -l
                (0, "3", ""),  # find DNSSEC keys wc -l
                (0, "0", ""),  # grep unbound dnssec wc -l
            ]
        )
        result = check_dnssec_configured(ssh, "password")
        assert result.status == "pass"

    def test_dnssec_not_configured(self):
        """Test when DNSSEC is not configured."""
        ssh = create_mock_ssh(
            [
                (0, "0", ""),  # grep dnssec-validation wc -l
                (0, "0", ""),  # find DNSSEC keys wc -l
                (0, "0", ""),  # grep unbound dnssec wc -l
            ]
        )
        result = check_dnssec_configured(ssh, "password")
        assert result.status == "warn"

    def test_unbound_dnssec_only(self):
        """Test when only Unbound DNSSEC is configured."""
        ssh = create_mock_ssh(
            [
                (0, "0", ""),  # grep dnssec-validation wc -l
                (0, "0", ""),  # find DNSSEC keys wc -l
                (0, "1", ""),  # grep unbound dnssec wc -l
            ]
        )
        result = check_dnssec_configured(ssh, "password")
        assert result.status == "pass"


class TestCheckZoneTransferRestrictions:
    """Tests for check_zone_transfer_restrictions function."""

    def test_zone_transfers_restricted(self):
        """Test when zone transfers are properly restricted."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named (BIND installed)
                (0, "2", ""),  # grep allow-transfer wc -l
                (0, "0", ""),  # grep allow-transfer any wc -l
                (1, "", ""),  # pgrep dnsmasq
            ]
        )
        result = check_zone_transfer_restrictions(ssh, "password")
        assert result.status == "pass"

    def test_zone_transfers_to_any(self):
        """Test when zone transfers allow 'any'."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named (BIND installed)
                (0, "1", ""),  # grep allow-transfer wc -l
                (0, "1", ""),  # grep allow-transfer any wc -l (security issue)
                (1, "", ""),  # pgrep dnsmasq
            ]
        )
        result = check_zone_transfer_restrictions(ssh, "password")
        assert result.status == "fail"
        assert "allows transfers to 'any'" in result.details

    def test_no_restrictions_configured(self):
        """Test when BIND is installed but has no zone transfer restrictions."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named (BIND installed)
                (0, "0", ""),  # grep allow-transfer wc -l (none)
                (0, "0", ""),  # grep allow-transfer any wc -l
                (1, "", ""),  # pgrep dnsmasq
            ]
        )
        result = check_zone_transfer_restrictions(ssh, "password")
        # Missing restrictions is a security issue on a BIND host.
        assert result.status == "fail"
        assert "BIND missing allow-transfer" in result.details

    def test_dnsmasq_running(self):
        """Test when dnsmasq is running (no AXFR support)."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named (no BIND)
                (0, "0", ""),  # grep allow-transfer wc -l (none - it's dnsmasq)
                (0, "0", ""),  # grep allow-transfer any wc -l
                (0, "1234", ""),  # pgrep dnsmasq (running)
            ]
        )
        result = check_zone_transfer_restrictions(ssh, "password")
        # dnsmasq does not support AXFR, so there is nothing to restrict.
        assert result.status == "pass"
        assert "dnsmasq" in result.details

    def test_no_dns_server_installed(self):
        """A host without a DNS server has no zone transfers to restrict."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named (no BIND)
                (0, "0", ""),  # grep allow-transfer wc -l (none)
                (0, "0", ""),  # grep allow-transfer any wc -l
                (1, "", ""),  # pgrep dnsmasq (not running)
            ]
        )
        result = check_zone_transfer_restrictions(ssh, "password")
        assert result.status == "pass"
        assert "No DNS server running" in result.details


class TestCheckTSIGAuthentication:
    """Tests for check_tsig_authentication function."""

    def test_tsig_configured(self):
        """Test when TSIG is configured."""
        ssh = create_mock_ssh(
            [
                (0, "3", ""),  # grep key definitions wc -l
                (0, "2", ""),  # find key files wc -l
                (0, "1", ""),  # grep server with keys wc -l
            ]
        )
        result = check_tsig_authentication(ssh, "password")
        assert result.status == "pass"

    def test_tsig_not_configured(self):
        """Test when TSIG is not configured."""
        ssh = create_mock_ssh(
            [
                (0, "0", ""),  # grep key definitions wc -l
                (0, "0", ""),  # find key files wc -l
                (0, "0", ""),  # grep server with keys wc -l
            ]
        )
        result = check_tsig_authentication(ssh, "password")
        assert result.status == "warn"

    def test_tsig_keys_only(self):
        """Test when TSIG keys exist but not fully configured."""
        ssh = create_mock_ssh(
            [
                (0, "1", ""),  # grep key definitions wc -l
                (0, "0", ""),  # find key files wc -l
                (0, "0", ""),  # grep server with keys wc -l
            ]
        )
        result = check_tsig_authentication(ssh, "password")
        assert result.status == "pass"


class TestCheckDNSServiceConfiguration:
    """Tests for check_dns_service_configuration function."""

    def test_well_configured_dns(self):
        """Test when DNS is well-configured with multiple security features."""
        ssh = create_mock_ssh(
            [
                (0, "1", ""),  # grep version hiding wc -l
                (0, "1", ""),  # grep recursion wc -l
                (0, "1", ""),  # grep rate-limit wc -l
                (0, "1", ""),  # grep query logging wc -l
                (0, "1", ""),  # ps non-root processes wc -l
            ]
        )
        result = check_dns_service_configuration(ssh, "password")
        assert result.status == "pass"

    def test_poorly_configured_dns(self):
        """Test when DNS has minimal security features."""
        ssh = create_mock_ssh(
            [
                (0, "0", ""),  # grep version hiding wc -l
                (0, "1", ""),  # grep recursion wc -l
                (0, "0", ""),  # grep rate-limit wc -l
                (0, "0", ""),  # grep query logging wc -l
                (0, "0", ""),  # ps non-root processes wc -l
            ]
        )
        result = check_dns_service_configuration(ssh, "password")
        assert result.status == "warn"

    def test_no_dns_service(self):
        """Test when no DNS service is configured."""
        ssh = create_mock_ssh(
            [
                (0, "0", ""),  # grep version hiding wc -l
                (0, "0", ""),  # grep recursion wc -l
                (0, "0", ""),  # grep rate-limit wc -l
                (0, "0", ""),  # grep query logging wc -l
                (0, "0", ""),  # ps non-root processes wc -l
            ]
        )
        result = check_dns_service_configuration(ssh, "password")
        # Implementation returns 'warn' with recommendations, not 'pass'
        assert result.status == "warn"

    def test_version_and_recursion_only(self):
        """Test with only version hiding and recursion controls."""
        ssh = create_mock_ssh(
            [
                (0, "1", ""),  # grep version hiding wc -l
                (0, "1", ""),  # grep recursion wc -l
                (0, "0", ""),  # grep rate-limit wc -l
                (0, "0", ""),  # grep query logging wc -l
                (0, "0", ""),  # ps non-root processes wc -l
            ]
        )
        result = check_dns_service_configuration(ssh, "password")
        assert result.status == "warn"


class TestVersionReporting:
    """Tests for the installed-server version branches."""

    def test_bind_version_reported(self):
        """BIND's version is included when ``named -v`` succeeds."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (1, "", ""),  # which unbound
                (0, "BIND 9.18.1", ""),  # named -v
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "BIND (BIND 9.18.1)" in result.details

    def test_dnsmasq_version_reported(self):
        """dnsmasq's version is included when its version probe succeeds."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (0, "/usr/sbin/dnsmasq", ""),  # which dnsmasq
                (1, "", ""),  # which unbound
                (0, "Dnsmasq version 2.90", ""),  # dnsmasq --version
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "dnsmasq (Dnsmasq version 2.90)" in result.details

    def test_unbound_version_reported(self):
        """Unbound's version is included when its version probe succeeds."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (0, "/usr/sbin/unbound", ""),  # which unbound
                (0, "Version 1.17.0", ""),  # unbound -V
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "Unbound (Version 1.17.0)" in result.details

    def test_bind_version_failed(self):
        """BIND version fallback when named -v fails."""
        ssh = create_mock_ssh(
            [
                (0, "/usr/sbin/named", ""),  # which named
                (1, "", "error"),  # named -v fails
                (1, "", ""),  # which dnsmasq
                (1, "", ""),  # which unbound
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "BIND" in result.details

    def test_dnsmasq_version_failed(self):
        """dnsmasq version fallback when --version fails."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (0, "/usr/sbin/dnsmasq", ""),  # which dnsmasq
                (1, "", "error"),  # dnsmasq --version fails
                (1, "", ""),  # which unbound
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "dnsmasq" in result.details

    def test_unbound_version_failed(self):
        """Unbound version fallback when -V fails."""
        ssh = create_mock_ssh(
            [
                (1, "", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (0, "/usr/sbin/unbound", ""),  # which unbound
                (1, "", "error"),  # unbound -V fails
            ]
        )
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "warn"
        assert "Unbound" in result.details

    def test_dns_server_edge_cases(self):
        """No detected DNS servers is reported as a pass."""
        ssh = create_mock_ssh([(1, "", ""), (1, "", ""), (1, "", "")])
        result = check_dns_server_installed(ssh, "password")
        assert result.status == "pass"
        assert result.details == "No DNS server software detected"
        assert ssh._client.exec_command.call_count == 3

    def test_dns_server_timeout_propagates(self):
        """An SSH timeout is raised instead of being reported as a clean result."""
        ssh = MagicMock()
        ssh._client = MagicMock()
        ssh._client.exec_command.side_effect = TimeoutError("Resolver timeout")
        with pytest.raises(TimeoutError, match="Resolver timeout"):
            check_dns_server_installed(ssh, "password")


class TestTypeCheckingBranch:
    """Coverage for the type-checking-only import branch."""

    def test_type_checking_imports_ssh_session(self, monkeypatch):
        """The ``TYPE_CHECKING`` branch remains importable for type checkers."""
        import importlib.util
        import sys
        import typing
        from pathlib import Path

        from auditless import checks_dns

        probe_name = "auditless._checks_dns_typecheck_probe"
        spec = importlib.util.spec_from_file_location(
            probe_name, Path(checks_dns.__file__)
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setattr(typing, "TYPE_CHECKING", True)
        try:
            spec.loader.exec_module(module)
        finally:
            sys.modules.pop(probe_name, None)
        assert module.SSHSession.__name__ == "SSHSession"


class TestRunAllDNSChecks:
    """Tests for run_all_dns_checks function."""

    def test_run_all_checks(self):
        """Test that run_all_dns_checks executes all checks."""
        # Provide responses for all 5 checks in order
        ssh = create_mock_ssh(
            [
                # check_dns_server_installed (4 _run calls)
                (0, "/usr/sbin/named", ""),  # which named
                (1, "", ""),  # which dnsmasq
                (1, "", ""),  # which unbound
                (0, "BIND 9.16.1", ""),  # named -v
                # check_dnssec_configured (3 _run calls)
                (0, "1", ""),  # grep dnssec-validation wc -l
                (0, "2", ""),  # find DNSSEC keys wc -l
                (0, "0", ""),  # grep unbound dnssec wc -l
                # check_zone_transfer_restrictions (4 _run calls)
                (0, "/usr/sbin/named", ""),  # which named (BIND installed)
                (0, "1", ""),  # grep allow-transfer wc -l
                (0, "0", ""),  # grep allow-transfer any wc -l
                (1, "", ""),  # pgrep dnsmasq
                # check_tsig_authentication (3 _run calls)
                (0, "2", ""),  # grep key definitions wc -l
                (0, "1", ""),  # find key files wc -l
                (0, "1", ""),  # grep server with keys wc -l
                # check_dns_service_configuration (5 _run calls)
                (0, "1", ""),  # grep version hiding wc -l
                (0, "1", ""),  # grep recursion wc -l
                (0, "1", ""),  # grep rate-limit wc -l
                (0, "0", ""),  # grep query logging wc -l
                (0, "1", ""),  # ps non-root processes wc -l
            ]
        )
        results = run_all_dns_checks(ssh, "password")

        assert len(results) == 5
        for result in results:
            assert result.test_id.startswith("DNS-")
            assert result.status in ("pass", "warn", "fail")

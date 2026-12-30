"""Unit tests for local service TLS certificate expiry checks (TLS-4500)."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

import auditless.checks_tls as tls_module
from auditless.checks import disable_command_cache, reset_command_cache
from auditless.checks_tls import (
    _certificate_label,
    _expand_cert_path,
    _extract_tls_cert_paths,
    _parse_not_after,
    _strip_config_value,
    check_tls_certificate_expiry,
    get_tls_cert_warn_days,
    run_all_tls_checks,
    set_tls_cert_warn_days,
)


@pytest.fixture(scope="session", autouse=True)
def _disable_cache_for_tests():
    """Disable command cache during testing."""
    disable_command_cache()
    yield
    reset_command_cache()


def mock_ssh_exec(return_values):
    """Create a mock SSH session backed by the production .run interface."""
    ssh = MagicMock()
    ssh._client = None
    ssh.hostname = "tls-test"
    ssh.run.side_effect = return_values
    return ssh


def _config_line(path: str, key: str, value: str, line: int = 1) -> str:
    return f"{path}:{line}:{key} = {value}\n"


def _expiry(days: float) -> str:
    when = datetime.now(timezone.utc) + timedelta(days=days)
    return f"notAfter={when.strftime('%b %d %H:%M:%S %Y GMT')}\n"


#: Fixed clock used by the boundary-threshold tests.
_FROZEN_NOW = datetime(2030, 6, 15, 12, 0, 0, tzinfo=timezone.utc)


def _freeze_now(monkeypatch, frozen: datetime) -> None:
    """Pin ``checks_tls`` clock reads to a fixed instant."""

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return frozen

    monkeypatch.setattr(tls_module, "datetime", FrozenDatetime)


def _frozen_expiry(delta: timedelta) -> str:
    when = _FROZEN_NOW + delta
    return f"notAfter={when.strftime('%b %d %H:%M:%S %Y GMT')}\n"


class TestCheckTlsCertificateExpiry:
    """Tests for check_tls_certificate_expiry."""

    def test_no_referenced_certificates_skips_cleanly(self):
        ssh = mock_ssh_exec([(0, "", "")])

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert result.test_id == "TLS-4500"
        assert "No TLS certificates" in result.details

    def test_expired_certificate_fails(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/postfix/main.cf",
                        "smtpd_tls_cert_file",
                        "/etc/postfix/cert.pem",
                    ),
                    "",
                ),
                (0, _expiry(-1), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert result.test_id == "TLS-4500"
        assert "Expired certificate(s)" in result.details
        assert "/etc/postfix/cert.pem" in result.details

    def test_certificate_expiring_within_default_threshold_warns(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/dovecot/conf.d/10-ssl.conf",
                        "ssl_cert",
                        "</etc/dovecot/cert.pem",
                    ),
                    "",
                ),
                (0, _expiry(10), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "warn"
        assert "expiring within 30 days" in result.details
        assert "dovecot" in result.details

    def test_certificate_beyond_threshold_passes(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/postgresql/15/main/postgresql.conf",
                        "ssl_cert_file",
                        "'/etc/ssl/pg.crt'",
                    ),
                    "",
                ),
                (0, _expiry(90), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert "valid for more than 30 days" in result.details
        assert "postgresql" in result.details

    def test_custom_threshold_changes_verdict(self):
        probe = _config_line(
            "/etc/mysql/mysql.conf.d/mysqld.cnf",
            "ssl-cert",
            "/etc/mysql/server.crt",
        )
        ssh = mock_ssh_exec(
            [
                (0, probe, ""),
                (0, _expiry(45), ""),
                (0, probe, ""),
                (0, _expiry(45), ""),
            ]
        )

        assert check_tls_certificate_expiry(ssh).status == "pass"
        result = check_tls_certificate_expiry(ssh, warn_days=60)
        assert result.status == "warn"
        assert "expiring within 60 days" in result.details

    def test_multiple_services_are_all_assessed(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/dovecot/dovecot.conf", "ssl_cert", "</etc/dovecot/c.pem"
                    )
                    + _config_line(
                        "/etc/postgresql/15/main/postgresql.conf",
                        "ssl_cert_file",
                        "/etc/ssl/pg.crt",
                    )
                    + _config_line("/etc/mysql/my.cnf", "ssl-cert", "/etc/mysql/c.pem"),
                    "",
                ),
                (0, _expiry(200), ""),
                (0, _expiry(200), ""),
                (0, _expiry(200), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert "3 local service certificate(s)" in result.details
        assert "dovecot" in result.details
        assert "postgresql" in result.details
        assert "mysql/mariadb" in result.details

    def test_unreadable_reference_is_unknown(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/cert.pem;",
                    ),
                    "",
                ),
                (1, "", "Permission denied"),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "unknown"
        assert "/etc/nginx/cert.pem" in result.details

    def test_unreadable_certificate_does_not_hide_valid_one(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/good.pem;",
                    )
                    + _config_line(
                        "/etc/apache2/sites-enabled/default-ssl.conf",
                        "SSLCertificateFile",
                        "/etc/apache2/missing.pem",
                    ),
                    "",
                ),
                (0, _expiry(200), ""),
                (1, "", "No such file"),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert "unreadable: apache /etc/apache2/missing.pem" in result.details

    def test_execution_error_fails(self):
        ssh = mock_ssh_exec([RuntimeError("transport gone")])

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert "Error checking local service certificate expiry" in result.details


class TestTlsConfigParsing:
    """Tests for certificate reference extraction from config output."""

    def test_common_service_directives_are_extracted(self):
        output = (
            "/etc/postfix/main.cf:10:smtpd_tls_cert_file = "
            "${config_directory}/cert.pem\n"
            "/etc/postfix/main.cf:11:smtpd_tls_chain_files = "
            "${config_directory}/cert.pem, ${config_directory}/key.pem\n"
            "/etc/dovecot/conf.d/10-ssl.conf:5:ssl_cert = "
            "</etc/dovecot/cert.pem\n"
            "/etc/postgresql/15/main/postgresql.conf:100:ssl_cert_file = "
            "'/etc/ssl/pg.crt'\n"
            "/etc/mysql/mysql.conf.d/mysqld.cnf:20:ssl-cert = "
            "/etc/mysql/server.crt\n"
            "/etc/nginx/nginx.conf:30:ssl_certificate /etc/nginx/cert.pem;\n"
            "/etc/apache2/sites-enabled/default-ssl.conf:5:"
            "SSLCertificateFile /etc/apache2/cert.pem\n"
        )

        assert _extract_tls_cert_paths(output) == [
            ("postfix", "/etc/postfix/cert.pem"),
            ("postfix", "/etc/postfix/key.pem"),
            ("dovecot", "/etc/dovecot/cert.pem"),
            ("postgresql", "/etc/ssl/pg.crt"),
            ("mysql/mariadb", "/etc/mysql/server.crt"),
            ("nginx", "/etc/nginx/cert.pem"),
            ("apache", "/etc/apache2/cert.pem"),
        ]

    def test_comments_keys_and_duplicates_are_ignored(self):
        output = (
            "/etc/nginx/nginx.conf:30:ssl_certificate /etc/nginx/cert.pem;\n"
            "/etc/nginx/nginx.conf:31:ssl_certificate_key "
            "/etc/nginx/key.pem;\n"
            "/etc/mysql/my.cnf:5:ssl_key = /etc/mysql/key.pem\n"
            "/etc/postfix/main.cf:9:# smtpd_tls_cert_file = /old.pem\n"
            "/etc/apache2/sites-enabled/default-ssl.conf:6:"
            "SSLCertificateFile /etc/nginx/cert.pem\n"
            "malformed line without a line number\n"
        )

        assert _extract_tls_cert_paths(output) == [("nginx", "/etc/nginx/cert.pem")]

    def test_relative_paths_resolve_against_config_directory(self):
        output = "/etc/dovecot/dovecot.conf:4:ssl_cert = <cert.pem\n"

        assert _extract_tls_cert_paths(output) == [("dovecot", "/etc/dovecot/cert.pem")]

    def test_parse_not_after_rejects_missing_or_bad_values(self):
        assert _parse_not_after("") is None
        assert _parse_not_after("notAfter=not a date") is None
        parsed = _parse_not_after("notAfter=Jan  1 00:00:00 2030 GMT")
        assert parsed is not None
        assert parsed.year == 2030


class TestTlsConfigParsingEdgeCases:
    """Coverage for parsing fallbacks that the common directives do not hit."""

    def test_service_label_falls_back_to_config_directory(self):
        output = (
            "/etc/mysql/my.cnf:2:ssl_cert = /etc/mysql/server.pem\n"
            "/etc/my.cnf:2:ssl_cert = /etc/mysql/alt.pem\n"
            "/etc/postgresql/15/main/postgresql.conf:2:ssl_cert = /etc/ssl/pg.pem\n"
            "/etc/nginx/conf.d/ssl.conf:2:ssl_cert = /etc/nginx/site.pem\n"
            "/etc/apache2/sites-enabled/ssl.conf:2:ssl_cert = /etc/apache2/site.pem\n"
            "/etc/httpd/conf/ssl.conf:2:ssl_cert = /etc/httpd/site.pem\n"
            "/etc/custom/service.conf:2:ssl_cert = /opt/service/site.pem\n"
        )

        assert _extract_tls_cert_paths(output) == [
            ("mysql/mariadb", "/etc/mysql/server.pem"),
            ("mysql/mariadb", "/etc/mysql/alt.pem"),
            ("postgresql", "/etc/ssl/pg.pem"),
            ("nginx", "/etc/nginx/site.pem"),
            ("apache", "/etc/apache2/site.pem"),
            ("apache", "/etc/httpd/site.pem"),
            ("local service", "/opt/service/site.pem"),
        ]

    def test_inline_comment_is_removed_from_directive_value(self):
        output = (
            "/etc/nginx/nginx.conf:30:ssl_certificate "
            "/etc/nginx/cert.pem # managed by certbot\n"
        )

        assert _extract_tls_cert_paths(output) == [("nginx", "/etc/nginx/cert.pem")]

    def test_unresolved_variable_reference_is_discarded(self):
        output = (
            "/etc/nginx/nginx.conf:30:ssl_certificate ${cert_dir}/cert.pem\n"
            "/etc/nginx/nginx.conf:31:ssl_certificate /etc/nginx/valid.pem\n"
        )

        assert _extract_tls_cert_paths(output) == [("nginx", "/etc/nginx/valid.pem")]

    def test_value_less_and_malformed_directives_are_ignored(self):
        output = (
            "/etc/nginx/nginx.conf:32:ssl_certificate\n"
            "/etc/nginx/nginx.conf:33:123ssl_certificate /etc/nginx/bad.pem\n"
            "/etc/nginx/nginx.conf:34:ssl_certificate /etc/nginx/good.pem;\n"
        )

        assert _extract_tls_cert_paths(output) == [("nginx", "/etc/nginx/good.pem")]

    def test_parse_not_after_assumes_utc_without_timezone(self):
        parsed = _parse_not_after("notAfter=Tue Jan  1 00:00:00 2030")

        assert parsed == datetime(2030, 1, 1, tzinfo=timezone.utc)


def test_configured_warn_days_apply_without_per_call_override(monkeypatch):
    monkeypatch.setattr(tls_module, "TLS_CERT_WARN_DAYS", 30)
    set_tls_cert_warn_days(60)
    assert get_tls_cert_warn_days() == 60

    ssh = mock_ssh_exec(
        [
            (
                0,
                _config_line(
                    "/etc/nginx/nginx.conf", "ssl_certificate", "/etc/nginx/cert.pem"
                ),
                "",
            ),
            (0, _expiry(45), ""),
        ]
    )

    result = check_tls_certificate_expiry(ssh)

    assert result.status == "warn"
    assert "expiring within 60 days" in result.details


def test_expired_and_unreadable_certificates_are_both_reported():
    ssh = mock_ssh_exec(
        [
            (
                0,
                _config_line(
                    "/etc/postfix/main.cf",
                    "smtpd_tls_cert_file",
                    "/etc/postfix/expired.pem",
                )
                + _config_line(
                    "/etc/apache2/sites-enabled/default-ssl.conf",
                    "SSLCertificateFile",
                    "/etc/apache2/missing.pem",
                ),
                "",
            ),
            (0, _expiry(-2), ""),
            (1, "", "No such file"),
        ]
    )

    result = check_tls_certificate_expiry(ssh, warn_days=30)

    assert result.status == "fail"
    assert "Expired certificate(s)" in result.details
    assert "unreadable: apache /etc/apache2/missing.pem" in result.details


def test_run_all_tls_checks_returns_one_result():
    ssh = mock_ssh_exec([(0, "", "")])

    results = run_all_tls_checks(ssh, "")

    assert len(results) == 1
    assert results[0].test_id == "TLS-4500"


class TestTlsExpiryBoundaryThresholds:
    """Exact pass/warn/fail boundaries with a frozen clock."""

    def test_expiry_exactly_now_is_treated_as_expired(self, monkeypatch):
        _freeze_now(monkeypatch, _FROZEN_NOW)
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/boundary.pem",
                    ),
                    "",
                ),
                (0, _frozen_expiry(timedelta(0)), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh, warn_days=1)

        assert result.status == "fail"
        assert "Expired certificate(s)" in result.details
        assert "0.0 days" in result.details

    def test_expiry_one_second_before_now_is_expired(self, monkeypatch):
        _freeze_now(monkeypatch, _FROZEN_NOW)
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/old.pem",
                    ),
                    "",
                ),
                (0, _frozen_expiry(timedelta(seconds=-1)), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh, warn_days=1)

        assert result.status == "fail"
        assert "Expired certificate(s)" in result.details

    def test_expiry_exactly_at_threshold_warns(self, monkeypatch):
        _freeze_now(monkeypatch, _FROZEN_NOW)
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/edge.pem",
                    ),
                    "",
                ),
                (0, _frozen_expiry(timedelta(days=1)), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh, warn_days=1)

        assert result.status == "warn"
        assert "expiring within 1 days" in result.details

    def test_expiry_one_second_past_threshold_passes(self, monkeypatch):
        _freeze_now(monkeypatch, _FROZEN_NOW)
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/far.pem",
                    ),
                    "",
                ),
                (0, _frozen_expiry(timedelta(days=1, seconds=1)), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh, warn_days=1)

        assert result.status == "pass"
        assert "valid for more than 1 days" in result.details

    def test_certificate_label_formats_remaining_days(self):
        now = _FROZEN_NOW

        label = _certificate_label(
            "nginx", "/etc/nginx/cert.pem", now + timedelta(days=10.5), now
        )
        assert label == (
            "nginx /etc/nginx/cert.pem (expires 2030-06-26 00:00 UTC, " "10.5 days)"
        )

        expired = _certificate_label(
            "apache", "/etc/apache2/cert.pem", now - timedelta(days=2), now
        )
        assert expired == (
            "apache /etc/apache2/cert.pem (expires 2030-06-13 12:00 UTC, " "-2.0 days)"
        )


class TestTlsMissingAndEmptyCertificateFields:
    """Certificates referenced by empty, quoted or placeholder values."""

    def test_empty_placeholder_values_produce_no_references(self):
        output = (
            '/etc/nginx/nginx.conf:1:ssl_certificate ""\n'
            "/etc/nginx/nginx.conf:2:ssl_certificate #\n"
            "/etc/nginx/nginx.conf:3:ssl_certificate <\n"
            '/etc/nginx/nginx.conf:4:ssl_certificate "   "\n'
            "/etc/postfix/main.cf:5:smtpd_tls_cert_file = ;\n"
        )

        assert _extract_tls_cert_paths(output) == []

    def test_host_with_only_empty_values_never_reads_certificates(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    '/etc/nginx/nginx.conf:1:ssl_certificate ""\n'
                    "/etc/postfix/main.cf:2:smtpd_tls_cert_file = ;\n",
                    "",
                ),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert "No TLS certificates" in result.details
        assert ssh.run.call_count == 1

    def test_empty_value_alongside_valid_reference_is_skipped(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    '/etc/nginx/nginx.conf:1:ssl_certificate ""\n'
                    "/etc/nginx/nginx.conf:2:ssl_certificate "
                    "/etc/nginx/real.pem\n",
                    "",
                ),
                (0, _expiry(200), ""),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "pass"
        assert "1 local service certificate(s)" in result.details
        assert "/etc/nginx/real.pem" in result.details
        assert ssh.run.call_count == 2

    def test_strip_config_value_edge_cases(self):
        assert _strip_config_value(";") == ""
        assert _strip_config_value('""') == ""
        assert _strip_config_value("<") == ""
        assert _strip_config_value(" # only a comment") == ""
        assert _strip_config_value("  /etc/cert.pem  ") == "/etc/cert.pem"

    def test_expand_cert_path_edge_cases(self):
        assert _expand_cert_path("$config_directory/cert.pem", "/x/main.cf") == (
            "/etc/postfix/cert.pem"
        )
        assert _expand_cert_path("", "/x/main.cf") == ""
        assert _expand_cert_path("$", "/x/main.cf") == ""
        assert _expand_cert_path("/abs/cert.pem", "/x/main.cf") == "/abs/cert.pem"

    def test_parse_not_after_rejects_empty_dates(self):
        assert _parse_not_after("notAfter=") is None
        assert _parse_not_after("notAfter=   ") is None

    def test_parse_not_after_uses_first_not_after_line(self):
        parsed = _parse_not_after(
            "notAfter=Jan  1 00:00:00 2030 GMT\nnotAfter=Jan  1 00:00:00 2040 GMT"
        )

        assert parsed is not None
        assert parsed.year == 2030


class TestTlsConnectionAndTimeoutErrors:
    """SSH failure handling around probe and per-certificate reads."""

    def test_probe_connection_error_fails(self):
        ssh = mock_ssh_exec([ConnectionError("connection reset by peer")])

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert "Error checking local service certificate expiry" in result.details
        assert "connection reset by peer" in result.details

    def test_probe_timeout_fails(self):
        ssh = mock_ssh_exec([TimeoutError("timed out")])

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert "timed out" in result.details

    def test_timeout_while_reading_a_certificate_fails(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/postfix/main.cf",
                        "smtpd_tls_cert_file",
                        "/etc/postfix/cert.pem",
                    ),
                    "",
                ),
                TimeoutError("openssl hung"),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert "Error checking local service certificate expiry" in result.details
        assert "openssl hung" in result.details

    def test_failure_midway_does_not_report_partial_success(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/ok.pem",
                    )
                    + _config_line(
                        "/etc/apache2/sites-enabled/default-ssl.conf",
                        "SSLCertificateFile",
                        "/etc/apache2/other.pem",
                    ),
                    "",
                ),
                (0, _expiry(200), ""),
                ConnectionError("channel closed"),
            ]
        )

        result = check_tls_certificate_expiry(ssh)

        assert result.status == "fail"
        assert "channel closed" in result.details
        assert "valid for more than" not in result.details

    def test_timeout_is_forwarded_to_ssh_runs(self):
        ssh = MagicMock()
        ssh._client = None
        ssh.hostname = "tls-test"
        ssh.run.return_value = (0, "", "")

        check_tls_certificate_expiry(ssh, timeout=7)

        assert ssh.run.call_count == 1
        for call in ssh.run.call_args_list:
            assert call.kwargs["timeout"] == 7

    def test_timeout_is_forwarded_to_certificate_reads(self):
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    _config_line(
                        "/etc/nginx/nginx.conf",
                        "ssl_certificate",
                        "/etc/nginx/cert.pem",
                    ),
                    "",
                ),
                (0, _expiry(200), ""),
            ]
        )

        check_tls_certificate_expiry(ssh, timeout=9)

        assert ssh.run.call_count == 2
        assert all(call.kwargs["timeout"] == 9 for call in ssh.run.call_args_list)


@pytest.mark.parametrize("bad_value", [0, -5, "30", True, 2.5])
def test_invalid_warn_days_falls_back_to_default(bad_value):
    ssh = mock_ssh_exec(
        [
            (
                0,
                _config_line(
                    "/etc/nginx/nginx.conf", "ssl_certificate", "/etc/nginx/cert.pem"
                ),
                "",
            ),
            (0, _expiry(10), ""),
        ]
    )

    result = check_tls_certificate_expiry(ssh, warn_days=bad_value)

    assert result.status == "warn"
    assert "expiring within 30 days" in result.details


def test_set_tls_cert_warn_days_rejects_bad_values(monkeypatch):
    monkeypatch.setattr(tls_module, "TLS_CERT_WARN_DAYS", 999)

    set_tls_cert_warn_days("not-a-number")
    assert get_tls_cert_warn_days() == 30

    set_tls_cert_warn_days(0)
    assert get_tls_cert_warn_days() == 30

    set_tls_cert_warn_days(45)
    assert get_tls_cert_warn_days() == 45

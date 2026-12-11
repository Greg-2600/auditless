"""Unit tests for Database Security Module (checks_database.py).

Tests all 9 database security checks (DBS-1000 through DBS-1008) with
pass/warn/fail scenarios and error handling.
"""

# pylint: disable=protected-access,duplicate-code,line-too-long,too-many-lines,too-few-public-methods,redefined-outer-name,import-outside-toplevel,trailing-newlines

from unittest.mock import MagicMock

import pytest

from auditless.checks import disable_command_cache, reset_command_cache
from auditless.checks_database import (
    _active_config_lines,
    _assess_datastore,
    _detect_datastores,
    _is_loopback_address,
    _listener_section,
    _normalize_host,
    _parse_elasticsearch_config,
    _parse_listeners,
    _parse_memcached_config,
    _parse_redis_config,
    _split_host_port,
    check_database_backup_configuration,
    check_database_service_hardening,
    check_datastore_auth,
    check_mongodb_authentication,
    check_mysql_anonymous_accounts,
    check_mysql_presence,
    check_mysql_remote_root,
    check_mysql_root_password,
    check_postgresql_security,
    run_all_database_checks,
)


# Disable command caching for tests to ensure fresh mocks
@pytest.fixture(scope="session", autouse=True)
def _disable_cache_for_tests():
    """Disable command cache during testing to prevent stale mock data."""
    disable_command_cache()
    yield
    reset_command_cache()


def mock_ssh_exec(return_values):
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


class TestCheckMySQLPresence:
    """Test check_mysql_presence function (DBS-1000)."""

    def test_mysql_not_installed(self):
        """Test when MySQL/MariaDB is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mysql
            ]
        )

        result = check_mysql_presence(ssh)

        assert result.status == "pass"
        assert "not installed" in result.details.lower()
        assert result.test_id == "DBS-1000"
        assert result.category == "Database"

    def test_mysql_running(self):
        """Test when MySQL is installed and running."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql\n/usr/sbin/mysqld", ""),  # which mysql
                (0, "active", ""),  # systemctl is-active
            ]
        )

        result = check_mysql_presence(ssh)

        assert result.status == "pass"
        assert "running" in result.details.lower()
        assert result.test_id == "DBS-1000"

    def test_mysql_installed_not_running(self):
        """Test when MySQL is installed but not running."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "inactive", ""),  # systemctl is-active
            ]
        )

        result = check_mysql_presence(ssh)

        assert result.status == "warn"
        assert "not running" in result.details.lower()
        assert "start" in result.recommendation.lower()


class TestCheckMySQLRootPassword:
    """Test check_mysql_root_password function (DBS-1001)."""

    def test_mysql_not_installed(self):
        """Test when MySQL is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mysql
            ]
        )

        result = check_mysql_root_password(ssh)

        assert result.status == "pass"
        assert "not installed" in result.details.lower()

    def test_passwordless_root_access(self):
        """Test when root can access MySQL without password."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (0, "1\n1", ""),  # mysql -u root -e 'SELECT 1'
            ]
        )

        result = check_mysql_root_password(ssh)

        assert result.status == "fail"
        assert "no password" in result.details.lower()
        assert "alter user" in result.recommendation.lower()
        assert result.test_id == "DBS-1001"

    def test_password_protected(self):
        """Test when root access requires password."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (
                    1,
                    "ERROR 1045 (28000): Access denied for user 'root'@'localhost'",
                    "",
                ),
            ]
        )

        result = check_mysql_root_password(ssh)

        assert result.status == "pass"
        assert "password-protected" in result.details.lower()


class TestCheckMySQLAnonymousAccounts:
    """Test check_mysql_anonymous_accounts function (DBS-1002)."""

    def test_mysql_not_installed(self):
        """Test when MySQL is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mysql
            ]
        )

        result = check_mysql_anonymous_accounts(ssh)

        assert result.status == "pass"

    def test_anonymous_accounts_found(self):
        """Test when anonymous accounts exist."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (0, "  localhost\n  %", ""),  # SELECT User, Host
            ]
        )

        result = check_mysql_anonymous_accounts(ssh, password="test")

        assert result.status == "fail"
        assert "anonymous" in result.details.lower()
        assert "delete from mysql.user" in result.recommendation.lower()
        assert result.test_id == "DBS-1002"

    def test_no_anonymous_accounts(self):
        """Test when no anonymous accounts exist."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (0, "", ""),  # SELECT User, Host (no results)
            ]
        )

        result = check_mysql_anonymous_accounts(ssh, password="test")

        assert result.status == "pass"
        assert "no anonymous" in result.details.lower()


class TestCheckMySQLRemoteRoot:
    """Test check_mysql_remote_root function (DBS-1003)."""

    def test_mysql_not_installed(self):
        """Test when MySQL is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mysql
            ]
        )

        result = check_mysql_remote_root(ssh)

        assert result.status == "pass"

    def test_bound_to_localhost(self):
        """Test when MySQL is bound to localhost."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (0, "bind-address = 127.0.0.1", ""),  # grep bind-address
                (1, "", ""),  # SELECT User, Host (no remote root)
            ]
        )

        result = check_mysql_remote_root(ssh, password="test")

        assert result.status == "pass"
        assert "localhost" in result.details.lower()
        assert result.test_id == "DBS-1003"

    def test_remote_root_access(self):
        """Test when root can connect remotely."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "", ""),  # grep bind-address (not found)
                (0, "root  %", ""),  # SELECT User, Host (root@%)
            ]
        )

        result = check_mysql_remote_root(ssh, password="test")

        assert result.status == "fail"
        assert "remotely" in result.details.lower()
        assert "delete from mysql.user" in result.recommendation.lower()


class TestCheckPostgreSQLSecurity:
    """Test check_postgresql_security function (DBS-1004)."""

    def test_postgresql_not_installed(self):
        """Test when PostgreSQL is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which psql postgres
            ]
        )

        result = check_postgresql_security(ssh)

        assert result.status == "pass"
        assert result.test_id == "DBS-1004"

    def test_postgresql_not_running(self):
        """Test when PostgreSQL is installed but not running."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/psql", ""),  # which psql
                (1, "inactive", ""),  # systemctl is-active
            ]
        )

        result = check_postgresql_security(ssh)

        assert result.status == "warn"
        assert "not running" in result.details.lower()

    def test_trust_authentication(self):
        """Test when PostgreSQL uses 'trust' authentication."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/psql", ""),  # which psql
                (0, "active", ""),  # systemctl is-active
                (0, "/etc/postgresql/14/main/pg_hba.conf", ""),  # find pg_hba.conf
                (0, "local   all   all   trust", ""),  # grep trust
            ]
        )

        result = check_postgresql_security(ssh, password="test")

        assert result.status == "fail"
        assert "trust" in result.details.lower()
        assert (
            "md5" in result.recommendation.lower()
            or "scram" in result.recommendation.lower()
        )

    def test_secure_authentication(self):
        """Test when PostgreSQL uses secure authentication."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/psql", ""),  # which psql
                (0, "active", ""),  # systemctl is-active
                (0, "/etc/postgresql/14/main/pg_hba.conf", ""),  # find pg_hba.conf
                (0, "local   all   all   scram-sha-256", ""),  # grep
            ]
        )

        result = check_postgresql_security(ssh, password="test")

        assert result.status == "pass"
        assert "secure" in result.details.lower()


class TestCheckMongoDBAuthentication:
    """Test check_mongodb_authentication function (DBS-1005)."""

    def test_mongodb_not_installed(self):
        """Test when MongoDB is not installed."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mongo mongod
            ]
        )

        result = check_mongodb_authentication(ssh)

        assert result.status == "pass"
        assert result.test_id == "DBS-1005"

    def test_mongodb_not_running(self):
        """Test when MongoDB is installed but not running."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mongod", ""),  # which mongod
                (1, "", ""),  # systemctl is-active
            ]
        )

        result = check_mongodb_authentication(ssh)

        assert result.status == "warn"
        assert "not running" in result.details.lower()

    def test_authentication_disabled(self):
        """Test when MongoDB authentication is disabled."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mongod", ""),  # which mongod
                (0, "12345", ""),  # pgrep mongod
                (0, "security:\n  # authorization: disabled", ""),  # grep security
            ]
        )

        result = check_mongodb_authentication(ssh, password="test")

        assert result.status == "fail"
        assert "disabled" in result.details.lower()
        assert "enable authentication" in result.recommendation.lower()

    def test_authentication_enabled(self):
        """Test when MongoDB authentication is enabled."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mongod", ""),  # which mongod
                (0, "12345", ""),  # pgrep mongod
                (0, "security:\n  authorization: enabled", ""),  # grep security
            ]
        )

        result = check_mongodb_authentication(ssh, password="test")

        assert result.status == "pass"
        assert "enabled" in result.details.lower()


class TestCheckDatabaseServiceHardening:
    """Test check_database_service_hardening function (DBS-1006)."""

    def test_database_running_as_root(self):
        """Test when database process runs as root."""
        ssh = mock_ssh_exec(
            [
                (0, "root     12345  mysqld\nroot     12346  postgres", ""),  # ps aux
                (1, "", ""),  # ls /var/log
                (1, "", ""),  # mysql SHOW DATABASES
            ]
        )

        result = check_database_service_hardening(ssh, password="test")

        assert result.status == "warn"
        assert "root" in result.details.lower()
        assert result.test_id == "DBS-1006"

    def test_test_databases_found(self):
        """Test when test databases are found."""
        ssh = mock_ssh_exec(
            [
                (0, "mysql    12345  mysqld", ""),  # ps aux (not root)
                (0, "/var/log/mysql.log", ""),  # ls /var/log
                (0, "test\ntest_db", ""),  # SHOW DATABASES
            ]
        )

        result = check_database_service_hardening(ssh, password="test")

        assert result.status == "warn"
        assert "test" in result.details.lower()

    def test_all_hardening_checks_pass(self):
        """Test when all hardening checks pass."""
        ssh = mock_ssh_exec(
            [
                (0, "mysql    12345  mysqld", ""),  # ps aux (not root)
                (0, "/var/log/mysql.log", ""),  # ls /var/log
                (1, "", ""),  # SHOW DATABASES (no test DB)
            ]
        )

        result = check_database_service_hardening(ssh, password="test")

        assert result.status == "pass"
        assert "best practices" in result.details.lower()


class TestCheckDatabaseBackupConfiguration:
    """Test check_database_backup_configuration function (DBS-1007)."""

    def test_no_backup_evidence(self):
        """Test when no backup configuration is found."""
        ssh = mock_ssh_exec(
            [
                (1, "", ""),  # which mysqldump
                (1, "", ""),  # grep cron
                (1, "", ""),  # find backup files
            ]
        )

        result = check_database_backup_configuration(ssh, password="test")

        assert result.status == "warn"
        assert "no" in result.details.lower() and "backup" in result.details.lower()
        assert result.test_id == "DBS-1007"

    def test_backup_tools_installed_only(self):
        """Test when backup tools are installed but not scheduled."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysqldump\n/usr/bin/pg_dump", ""),  # which
                (1, "", ""),  # grep cron (no cron jobs)
                (1, "", ""),  # find backup files (none)
            ]
        )

        result = check_database_backup_configuration(ssh, password="test")

        assert result.status == "warn"
        assert "limited" in result.details.lower()

    def test_comprehensive_backup_setup(self):
        """Test when backup tools, cron, and files are present."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysqldump", ""),  # which
                (
                    0,
                    "0 2 * * * /usr/bin/mysqldump -u root db > /backup/db.sql",
                    "",
                ),  # grep cron
                (
                    0,
                    "/var/backups/mysql/db-20240101.sql\n/var/backups/mysql/db-20240102.sql",
                    "",
                ),  # find
            ]
        )

        result = check_database_backup_configuration(ssh, password="test")

        assert result.status == "pass"
        assert "configured" in result.details.lower()


class TestCheckDatastoreAuth:
    """Test Redis/Memcached/Elasticsearch bind and auth checks (DBS-1008)."""

    @staticmethod
    def _probe(markers: str, listeners: str = "") -> str:
        """Build a combined presence/listener probe response."""
        header = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port"
        return f"{markers}\n===LISTENERS===\n{header}\n{listeners}"

    def test_no_datastore_installed_passes_cleanly(self):
        """Hosts without Redis/Memcached/Elasticsearch skip as not applicable."""
        ssh = mock_ssh_exec([(0, self._probe(""), "")])

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "No Redis, Memcached, or Elasticsearch" in result.details
        assert result.test_id == "DBS-1008"
        assert result.category == "Database"

    def test_redis_public_without_password_fails(self):
        """Redis on 0.0.0.0 without requirepass is remotely exposed."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:redis-server",
                        "tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*",
                    ),
                    "",
                ),
                (
                    0,
                    "FILE:/etc/redis/redis.conf\n"
                    "bind 0.0.0.0\n"
                    "protected-mode no\n"
                    "# requirepass should-be-uncommented\n",
                    "",
                ),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Redis listening on 0.0.0.0 without authentication" in result.details
        assert "requirepass" in result.recommendation

    def test_redis_loopback_with_password_passes(self):
        """Redis bound to loopback with requirepass is safe."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:redis-server",
                        "tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:*",
                    ),
                    "",
                ),
                (
                    0,
                    "bind 127.0.0.1 -::1\n"
                    "protected-mode yes\n"
                    "requirepass s3cret-value\n",
                    "",
                ),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "Redis listening on loopback with requirepass" in result.details
        assert "s3cret-value" not in result.details

    def test_redis_public_config_without_listener_fails(self):
        """An installed Redis configured for non-loopback access fails."""
        ssh = mock_ssh_exec(
            [
                (0, self._probe("BIN:redis-server"), ""),
                (0, "bind 0.0.0.0\nprotected-mode no\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "configured for non-loopback access" in result.details

    def test_redis_defaults_to_protected_loopback(self):
        """Missing Redis config keeps protected-mode loopback defaults."""
        ssh = mock_ssh_exec(
            [
                (0, self._probe("BIN:redis-server"), ""),
                (0, "", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "Redis bound to loopback" in result.details

    def test_redis_acl_password_counts_as_auth(self):
        """Redis 6 ACL passwords (not just requirepass) count as auth."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:redis-server",
                        "tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*",
                    ),
                    "",
                ),
                (0, "bind 0.0.0.0\nuser default on >s3cret ~* +@all\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "requirepass/ACL authentication" in result.details

    def test_memcached_public_without_sasl_fails(self):
        """Memcached listening on all interfaces without SASL is exposed."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:memcached",
                        "tcp LISTEN 0 128 0.0.0.0:11211 0.0.0.0:*",
                    ),
                    "",
                ),
                (0, "-l 0.0.0.0\n-p 11211\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Memcached listening on 0.0.0.0 without authentication" in (
            result.details
        )

    def test_memcached_loopback_with_sasl_passes(self):
        """Memcached bound to loopback with SASL is safe."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:memcached",
                        "tcp LISTEN 0 128 127.0.0.1:11211 0.0.0.0:*",
                    ),
                    "",
                ),
                (0, "-l 127.0.0.1\n-S\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "Memcached listening on loopback with SASL authentication" in (
            result.details
        )

    def test_memcached_default_bind_fails_without_listener(self):
        """Memcached without -l defaults to all interfaces and no auth."""
        ssh = mock_ssh_exec(
            [
                (0, self._probe("BIN:memcached"), ""),
                (0, "-p 11211\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Memcached configured for non-loopback access" in result.details

    def test_elasticsearch_public_without_security_fails(self):
        """Elasticsearch on 0.0.0.0 with xpack security off is exposed."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:elasticsearch",
                        "tcp LISTEN 0 128 0.0.0.0:9200 0.0.0.0:*",
                    ),
                    "",
                ),
                (
                    0,
                    "network.host: 0.0.0.0\nxpack.security.enabled: false\n",
                    "",
                ),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Elasticsearch listening on 0.0.0.0 without authentication" in (
            result.details
        )

    def test_elasticsearch_public_with_security_passes(self):
        """Elasticsearch exposed publicly with xpack security enabled is safe."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:elasticsearch",
                        "tcp LISTEN 0 128 0.0.0.0:9200 0.0.0.0:*",
                    ),
                    "",
                ),
                (
                    0,
                    "network.host: 0.0.0.0\nxpack.security.enabled: true\n",
                    "",
                ),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "Elasticsearch listening on 0.0.0.0 with xpack.security" in (
            result.details
        )

    def test_elasticsearch_local_default_passes(self):
        """Elasticsearch's default _local_ network.host stays on loopback."""
        ssh = mock_ssh_exec(
            [
                (0, self._probe("BIN:elasticsearch"), ""),
                (0, "network.host: _local_\nxpack.security.enabled: false\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "pass"
        assert "Elasticsearch bound to loopback" in result.details

    def test_elasticsearch_site_host_without_security_fails(self):
        """Elasticsearch _site_ binds beyond loopback and needs security."""
        ssh = mock_ssh_exec(
            [
                (0, self._probe("BIN:elasticsearch"), ""),
                (0, "network.host: _site_\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Elasticsearch configured for non-loopback access" in result.details

    def test_elasticsearch_transport_port_is_checked(self):
        """The 9300 transport port is covered as well as HTTP 9200."""
        ssh = mock_ssh_exec(
            [
                (
                    0,
                    self._probe(
                        "BIN:elasticsearch",
                        "tcp LISTEN 0 128 [::]:9300 [::]:*",
                    ),
                    "",
                ),
                (0, "network.host: _site_\n", ""),
            ]
        )

        result = check_datastore_auth(ssh)

        assert result.status == "fail"
        assert "Elasticsearch listening on :: without authentication" in (
            result.details
        )


class TestRunAllDatabaseChecks:
    """Test run_all_database_checks function."""

    def test_all_checks_executed(self):
        """Test that all 9 database checks are executed."""
        ssh = MagicMock()
        ssh.exec.return_value = (1, "", "")  # Default: not installed

        results = run_all_database_checks(ssh, password="test")

        assert len(results) == 9
        assert all(isinstance(r.test_id, str) for r in results)
        assert all(r.category in ["Database", "Accounting"] for r in results)

    def test_error_handling_in_checks(self):
        """Test that exceptions in individual checks are caught."""
        ssh = MagicMock()
        ssh.exec.side_effect = Exception("SSH connection lost")

        results = run_all_database_checks(ssh, password="test")

        # Should still return 9 results, all marked unknown (not fail)
        assert len(results) == 9
        assert all(r.status == "unknown" for r in results)
        assert all("error" in r.details.lower() for r in results)


class TestDatabaseCheckBranches:
    """Exercise warning/error branches and parser edge cases (DBS-1000..1008)."""

    def test_mysql_root_password_unverifiable_warns(self):
        """A non-auth failure while probing root access must warn, not pass."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "", "socket connection failed"),  # mysql probe, no ERROR text
            ]
        )

        result = check_mysql_root_password(ssh)

        assert result.status == "warn"
        assert "could not verify" in result.details.lower()

    def test_mysql_anonymous_accounts_permission_error_warns(self):
        """A MySQL error must not be reported as a clean no-anonymous result."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "", "ERROR 1045 (28000): Access denied"),  # SELECT users
            ]
        )

        result = check_mysql_anonymous_accounts(ssh, password="test")

        assert result.status == "warn"
        assert "cannot verify" in result.details.lower()

    def test_mysql_remote_root_permission_error_warns(self):
        """Permission failures while reading remote root rows must warn."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "", ""),  # grep bind-address (not found)
                (1, "", "ERROR 1045 (28000): Access denied"),  # SELECT users
            ]
        )

        result = check_mysql_remote_root(ssh, password="test")

        assert result.status == "warn"
        assert "cannot verify" in result.details.lower()

    def test_postgresql_plain_password_authentication_warns(self):
        """PostgreSQL password auth without md5/scram is weak but not trust."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/psql", ""),  # which psql
                (0, "active", ""),  # systemctl is-active
                (0, "/etc/postgresql/14/main/pg_hba.conf", ""),  # find
                (0, "host all all 10.0.0.0/8 password", ""),  # grep auth
            ]
        )

        result = check_postgresql_security(ssh, password="test")

        assert result.status == "warn"
        assert "plain 'password'" in result.details

    def test_postgresql_missing_config_warns(self):
        """A running PostgreSQL without a discoverable pg_hba.conf must warn."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/psql", ""),  # which psql
                (0, "active", ""),  # systemctl is-active
                (0, "", ""),  # find pg_hba.conf returns nothing
            ]
        )

        result = check_postgresql_security(ssh, password="test")

        assert result.status == "warn"
        assert "could not locate" in result.details.lower()

    def test_mongodb_security_section_without_authorization_warns(self):
        """A security block lacking an authorization directive is ambiguous."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mongod", ""),  # which mongod
                (0, "12345", ""),  # systemctl is-active / pgrep
                (0, "security:\n  keyFile: /etc/mongodb.key", ""),  # grep
            ]
        )

        result = check_mongodb_authentication(ssh, password="test")

        assert result.status == "warn"
        assert "authorization unclear" in result.details.lower()

    def test_detect_datastores_from_config_markers(self):
        """CONF: markers identify Redis, Memcached, and Elasticsearch."""
        output = (
            "CONF:/etc/redis/redis.conf\n"
            "CONF:/etc/memcached.conf\n"
            "CONF:/etc/elasticsearch/elasticsearch.yml\n"
            "CONF:/etc/other.conf\n"
        )

        assert _detect_datastores(output) == {
            "redis",
            "memcached",
            "elasticsearch",
        }

    def test_split_host_port_rejects_malformed_tokens(self):
        """Malformed address tokens return None instead of raising."""
        assert _split_host_port("   ") is None
        assert _split_host_port("[::1") is None
        assert _split_host_port("[::1]missing-colon") is None
        assert _split_host_port("host:not-a-port") is None
        assert _split_host_port("[2001:db8::1]:8080") == ("2001:db8::1", 8080)
        assert _split_host_port("127.0.0.1:80") == ("127.0.0.1", 80)

    def test_normalize_host_strips_zone_and_brackets(self):
        """IPv6 zone identifiers and brackets are removed for comparison."""
        assert _normalize_host("fe80::1%eth0") == "fe80::1"
        assert _normalize_host("-127.0.0.1") == "127.0.0.1"
        assert _normalize_host("[::1]") == "::1"

    def test_is_loopback_address_handles_names_and_mapped_ipv6(self):
        """Loopback names, invalid text, and IPv4-mapped IPv6 are classified."""
        assert _is_loopback_address("localhost") is True
        assert _is_loopback_address("not-an-address") is False
        assert _is_loopback_address("::ffff:127.0.0.1") is True
        assert _is_loopback_address("::ffff:8.8.8.8") is False
        assert _is_loopback_address("10.0.0.1") is False

    def test_parse_memcached_config_variants(self):
        """Memcached parser handles shlex errors plus --listen= and -lADDR."""
        assert _parse_memcached_config('-l "127.0.0.1\n-S\n') == (True, True)
        assert _parse_memcached_config("--listen=127.0.0.1\n") == (False, False)
        assert _parse_memcached_config("-l127.0.0.1\n") == (False, False)
        assert _parse_memcached_config("-l127.0.0.1,10.0.0.1\n") == (True, False)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("", (False, False)),
            ("bind 127.0.0.1\nbind ::1\n", (False, False)),
            ("bind 127.0.0.1 10.0.0.5\n", (True, False)),
            ("bind 127.0.0.1\nprotected-mode no\n", (False, False)),
            ("protected-mode no\n", (True, False)),
            ("protected-mode yes\n", (False, False)),
            ("appendonly no\nrequirepass hunter2\n", (False, True)),
            ("requirepass ''\n", (False, False)),
            ("requirepass hunter2\n", (False, True)),
            ("user default on nopass ~* +@all\nappendonly no\n", (False, False)),
            ("user default on >secret ~* +@all\nprotected-mode no\n", (True, True)),
        ],
    )
    def test_parse_redis_config_variants(self, text, expected):
        """Redis parser covers bind, protected-mode, requirepass, and ACL users."""
        assert _parse_redis_config(text) == expected

    @pytest.mark.parametrize(
        ("output", "expected"),
        [
            ("", {}),
            (
                "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n",
                {},
            ),
            (
                "tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:*\n",
                {6379: ["127.0.0.1"]},
            ),
            (
                "tcp LISTEN 0 128 [::1]:6379 [::]:*\n"
                "tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\n",
                {6379: ["::1", "0.0.0.0"]},
            ),
            ("tcp LISTEN 0 128 *:80 *:*\n", {80: ["*"]}),
            ("udp UNCONN 0 0 not-an-address:port\n", {}),
        ],
    )
    def test_parse_listeners_variants(self, output, expected):
        """Listener parser skips headers/malformed tokens and groups by port."""
        assert _parse_listeners(output) == expected

    def test_active_config_lines_filters_comments_and_file_markers(self):
        """Blank lines, FILE markers, and inline comments never reach parsers."""
        text = (
            "bind 127.0.0.1  # loopback only\n"
            "# full-line comment\n"
            "\n"
            "FILE:/etc/redis/redis.conf\n"
            "requirepass secret\n"
            "   \n"
        )

        assert _active_config_lines(text) == [
            "bind 127.0.0.1",
            "requirepass secret",
        ]

    def test_detect_datastores_from_binary_and_mixed_markers(self):
        """BIN markers, unknown binaries, and mixed marker order are handled."""
        output = (
            "BIN:redis-server\n"
            "BIN:redis-cli\n"
            "BIN:memcached\n"
            "BIN:elasticsearch\n"
            "BIN:postgres\n"
            "CONF:/etc/redis/redis.conf\n"
            "CONF:/etc/other.conf\n"
            "unrecognized marker line\n"
            "===LISTENERS===\n"
            "BIN:ignored-after-listener-marker\n"
        )

        assert _detect_datastores(output) == {
            "redis",
            "memcached",
            "elasticsearch",
        }

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("network.host\n", (False, False)),
            ("network.host: [_local_]\n", (False, False)),
            ('network.host: ["_site_"]\n', (True, False)),
            ("network.host: []\n", (False, False)),
            ("network.host: 0.0.0.0\nxpack.security.enabled: true\n", (True, True)),
            (
                "xpack.security.enabled: 'true'\nnetwork.host: [127.0.0.1, 10.0.0.1]\n",
                (True, True),
            ),
            (
                "path.data: /var/lib/elasticsearch\nxpack.security.enabled: true\n",
                (False, True),
            ),
            ('network.host: "localhost"\n', (False, False)),
        ],
    )
    def test_parse_elasticsearch_config_variants(self, text, expected):
        """Elasticsearch parser handles host lists and xpack security values."""
        assert _parse_elasticsearch_config(text) == expected

    def test_assess_datastore_auth_and_loopback_only_paths(self):
        """Assessor reports auth without listeners and loopback-only listeners."""
        assert _assess_datastore("Redis", (6379,), {}, False, True, "auth") == (
            [],
            ["Redis requires auth"],
        )
        assert _assess_datastore(
            "Redis", (6379,), {6379: ["127.0.0.1"]}, False, False, "auth"
        ) == ([], ["Redis listening on loopback only"])

    def test_mysql_remote_root_restricted_passes(self):
        """No remote root rows and no bind hint still passes as restricted."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mysql", ""),  # which mysql
                (1, "", ""),  # grep bind-address (not found)
                (1, "", ""),  # SELECT users returns no rows
            ]
        )

        result = check_mysql_remote_root(ssh, password="test")

        assert result.status == "pass"
        assert "restricted to localhost" in result.details.lower()

    def test_mongodb_missing_security_config_fails(self):
        """A MongoDB without any security section fails closed."""
        ssh = mock_ssh_exec(
            [
                (0, "/usr/bin/mongod", ""),  # which mongod
                (0, "12345", ""),  # systemctl is-active / pgrep
                (0, "net:\n  port: 27017", ""),  # grep security (no match)
            ]
        )

        result = check_mongodb_authentication(ssh, password="test")

        assert result.status == "fail"
        assert "configuration not found" in result.details.lower()

    def test_listener_section_absent_returns_empty(self):
        """Probe output without the listener marker yields an empty section."""
        assert _listener_section("BIN:redis-server\n") == ""

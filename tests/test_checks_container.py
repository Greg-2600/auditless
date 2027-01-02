"""Unit tests for container security checks module."""

import unittest
from unittest.mock import MagicMock

from auditless.checks_container import (
    check_container_runtime_socket_exposure,
    check_docker_container_runtime,
    check_docker_daemon_config,
    check_docker_image_security,
    check_docker_installed,
    check_docker_network_isolation,
    check_docker_resource_limits,
    check_docker_socket_permissions,
    check_kubelet_cis_lite,
    run_all_checks,
)


def mock_ssh_exec(return_values):
    """Create a mock SSH client that returns sequential responses.

    Uses the real SSHSession interface (.run) so tests fail if checks
    call methods that do not exist in production.
    """
    mock_client = MagicMock()
    mock_client.run.side_effect = return_values
    return mock_client


class TestCheckDockerInstalled(unittest.TestCase):
    """Tests for check_docker_installed function."""

    def test_docker_installed_with_version(self):
        """Test Docker is installed and version is readable."""
        client = mock_ssh_exec(
            [
                (0, "/usr/bin/docker\n", ""),
                (0, "Docker version 24.0.7, build afdd53b\n", ""),
            ]
        )
        result = check_docker_installed(client)
        assert result.status == "pass"
        assert "Docker is installed: Docker version 24.0.7" in result.details

    def test_docker_installed_no_version(self):
        """Test Docker is installed but version command fails."""
        client = mock_ssh_exec(
            [
                (0, "/usr/bin/docker\n", ""),
                (1, "", "command not found"),
            ]
        )
        result = check_docker_installed(client)
        assert result.status == "pass"
        assert result.details == "Docker is installed"

    def test_docker_not_installed(self):
        """Test Docker is not installed."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_installed(client)
        assert result.status == "warn"
        assert result.details == "Docker is not installed"

    def test_docker_check_exception(self):
        """Test exception handling during Docker check."""
        client = mock_ssh_exec(
            [
                Exception("Connection timeout"),
            ]
        )
        result = check_docker_installed(client)
        assert result.status == "fail"
        assert "Error checking Docker installation" in result.details


class TestCheckDockerSocketPermissions(unittest.TestCase):
    """Tests for check_docker_socket_permissions function."""

    def test_socket_secure_permissions(self):
        """Test Docker socket has secure permissions."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, "660 root:docker\n", ""),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "pass"
        assert "permissions are secure: 660 (root:docker)" in result.details

    def test_socket_not_found(self):
        """Test Docker socket does not exist."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "warn"
        assert "Docker socket not found" in result.details

    def test_socket_world_readable(self):
        """Test Docker socket has world-readable permissions."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, "666 root:docker\n", ""),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "fail"
        assert "insecure permissions: 666" in result.details

    def test_socket_world_writable(self):
        """Test Docker socket has world-writable permissions."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, "667 root:docker\n", ""),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "fail"
        assert "insecure permissions: 667" in result.details

    def test_socket_wrong_ownership(self):
        """Test Docker socket not owned by root."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, "660 dockeruser:docker\n", ""),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "warn"
        assert "not owned by root: dockeruser:docker" in result.details

    def test_socket_permission_read_error(self):
        """Test unable to read socket permissions."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (1, "", "Permission denied"),
            ]
        )
        result = check_docker_socket_permissions(client)
        assert result.status == "fail"
        assert "Unable to read Docker socket permissions" in result.details


class TestCheckContainerRuntimeSocketExposure(unittest.TestCase):
    """Tests for check_container_runtime_socket_exposure function."""

    def test_group_writable_docker_socket_passes(self):
        """The standard 660 root:docker socket is CIS-compliant."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 660 root:docker\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert result.test_id == "CONT-8107"
        assert "/var/run/docker.sock (660 root:docker)" in result.details
        assert (
            "membership in the root/docker/podman/containerd group is root-equivalent"
            in (result.details)
        )

    def test_group_write_bit_is_the_trigger(self):
        """Only group write marks a trusted-group socket as root-equivalent."""
        read_only = mock_ssh_exec([(0, "/var/run/docker.sock 640 root:docker\n", "")])
        result = check_container_runtime_socket_exposure(read_only)
        assert result.status == "pass"
        assert "root-equivalent" not in result.details

        read_write = mock_ssh_exec([(0, "/var/run/docker.sock 620 root:docker\n", "")])
        result = check_container_runtime_socket_exposure(read_write)
        assert result.status == "pass"
        assert "root-equivalent" in result.details

    def test_group_writable_runtime_group_sockets_pass(self):
        """Root-owned sockets in trusted runtime groups pass."""
        for group in ("root", "podman", "containerd"):
            with self.subTest(group=group):
                client = mock_ssh_exec(
                    [(0, f"/var/run/docker.sock 660 root:{group}\n", "")]
                )
                result = check_container_runtime_socket_exposure(client)
                assert result.status == "pass"
                assert f"(660 root:{group})" in result.details

    def test_docker_and_podman_world_accessible_sockets_fail_in_probe_order(self):
        """Docker and Podman sockets are both detected in stable path order."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 666 root:docker\n"
                    "/run/podman/podman.sock 666 root:root\n",
                    "",
                )
            ]
        )

        result = check_container_runtime_socket_exposure(client)

        assert result.status == "fail"
        assert result.details == (
            "World-accessible container runtime socket(s): "
            "/var/run/docker.sock (666 root:docker), "
            "/run/podman/podman.sock (666 root:root)"
        )
        client.run.assert_called_once()

    def test_root_owned_docker_and_podman_sockets_are_reported(self):
        """Root-equivalent Docker and Podman socket access is recognized."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 660 root:docker\n"
                    "/run/podman/podman.sock 660 root:podman\n",
                    "",
                )
            ]
        )

        result = check_container_runtime_socket_exposure(client)

        assert result.status == "pass"
        assert "/var/run/docker.sock (660 root:docker)" in result.details
        assert "/run/podman/podman.sock (660 root:podman)" in result.details
        assert "root-equivalent" in result.details

    def test_group_writable_root_users_socket_warns(self):
        """Group write outside the trusted runtime groups warns."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 660 root:users\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "warn"
        assert "Group-writable" in result.details
        assert "/var/run/docker.sock (660 root:users)" in result.details

    def test_group_writable_non_root_owner_warns(self):
        """A non-root owner with a runtime group still warns."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 660 alice:docker\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "warn"
        assert "Group-writable" in result.details
        assert "/var/run/docker.sock (660 alice:docker)" in result.details

    def test_world_writable_trusted_group_socket_fails(self):
        """World bits still fail even for a trusted runtime group."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 666 root:docker\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "World-accessible" in result.details

    def test_world_readable_socket_fails(self):
        """A world-readable runtime socket is a world-accessible exposure."""
        client = mock_ssh_exec(
            [
                (0, "/run/containerd/containerd.sock 644 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "World-accessible" in result.details
        assert "/run/containerd/containerd.sock (644 root:root)" in result.details

    def test_world_writable_podman_socket_fails(self):
        """A world-writable Podman socket fails."""
        client = mock_ssh_exec(
            [
                (0, "/run/podman/podman.sock 666 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "World-accessible" in result.details
        assert "/run/podman/podman.sock (666 root:root)" in result.details

    def test_world_execute_only_socket_fails(self):
        """Any world permission bit counts as world-accessible."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 601 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "World-accessible" in result.details

    def test_mixed_exposures_prefer_fail(self):
        """World access wins over group write when both are present."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 660 root:users\n"
                    "/run/podman/podman.sock 666 root:root\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "/run/podman/podman.sock (666 root:root)" in result.details
        assert "group-writable: /var/run/docker.sock (660 root:users)" in (
            result.details
        )

    def test_world_access_with_unreadable_socket_reports_both(self):
        """Known world access fails even when another socket cannot be read."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/run/podman/podman.sock 666 root:root\n"
                    "unreadable /run/user/1000/podman/podman.sock\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "/run/user/1000/podman/podman.sock" in result.details

    def test_group_write_with_unreadable_socket_reports_both(self):
        """Known group write warns and notes the unreadable socket."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 660 root:users\n"
                    "unreadable /run/user/1000/podman/podman.sock\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "warn"
        assert "/run/user/1000/podman/podman.sock" in result.details

    def test_blank_and_malformed_lines_are_ignored(self):
        """Blank or incomplete probe lines do not become findings."""
        client = mock_ssh_exec(
            [
                (0, "\n\nmalformed\n/var/run/docker.sock 600 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert "/var/run/docker.sock (600 root:root)" in result.details

    def test_unreadable_socket_is_unknown(self):
        """An unreadable socket is unknown, never a false pass."""
        client = mock_ssh_exec(
            [
                (0, "unreadable /run/user/1000/podman/podman.sock\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "unknown"
        assert "/run/user/1000/podman/podman.sock" in result.details

    def test_unreadable_and_secure_sockets_is_unknown(self):
        """Unreadable sockets keep the verdict honest even if others are safe."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 600 root:root\n"
                    "unreadable /run/user/1000/podman/podman.sock\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "unknown"
        assert "/run/user/1000/podman/podman.sock" in result.details

    def test_trusted_group_socket_with_unreadable_socket_is_unknown(self):
        """A compliant group socket cannot hide an unreadable one."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 660 root:docker\n"
                    "unreadable /run/user/1000/podman/podman.sock\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "unknown"
        assert "/run/user/1000/podman/podman.sock" in result.details

    def test_probe_failure_is_unknown(self):
        """A probe that cannot run does not claim a pass."""
        client = mock_ssh_exec(
            [
                (1, "", "Permission denied"),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "unknown"
        assert "Unable to probe" in result.details

    def test_malformed_mode_is_unknown(self):
        """A malformed stat mode cannot be assessed."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock not-a-mode root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "unknown"
        assert "/var/run/docker.sock" in result.details

    def test_check_exception_fails(self):
        """Test exception handling during socket exposure check."""
        client = mock_ssh_exec(
            [
                Exception("Connection timeout"),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "fail"
        assert "Error checking container runtime socket exposure" in result.details


class TestContainerRuntimeSocketFalsePositives(unittest.TestCase):
    """Benign runtime layouts must not be reported as exposure."""

    def test_no_runtime_sockets_passes(self):
        """Hosts without container runtimes pass as not applicable."""
        client = mock_ssh_exec([(0, "", "")])
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert result.details == "No container runtime sockets found"

    def test_root_only_sockets_pass(self):
        """Root-only Docker, Podman, and containerd sockets pass."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/var/run/docker.sock 600 root:root\n"
                    "/run/podman/podman.sock 600 root:root\n"
                    "/run/containerd/containerd.sock 600 root:root\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert "/var/run/docker.sock (600 root:root)" in result.details
        assert "/run/podman/podman.sock (600 root:root)" in result.details
        assert "/run/containerd/containerd.sock (600 root:root)" in result.details

    def test_group_read_only_socket_passes(self):
        """Group-readable without group write is not exposure."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 640 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert "(640 root:root)" in result.details

    def test_group_execute_only_socket_passes(self):
        """Group-execute without group write is not exposure."""
        client = mock_ssh_exec(
            [
                (0, "/run/containerd/containerd.sock 610 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"

    def test_rootless_podman_socket_0700_passes(self):
        """A rootless Podman socket in a private runtime dir passes."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "/run/user/1000/podman/podman.sock 700 alice:alice\n",
                    "",
                ),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"
        assert "/run/user/1000/podman/podman.sock (700 alice:alice)" in (result.details)

    def test_setgid_root_only_socket_passes(self):
        """Setgid without group write does not trip the exposure check."""
        client = mock_ssh_exec(
            [
                (0, "/var/run/docker.sock 2600 root:root\n", ""),
            ]
        )
        result = check_container_runtime_socket_exposure(client)
        assert result.status == "pass"


class TestCheckDockerDaemonConfig(unittest.TestCase):
    """Tests for check_docker_daemon_config function."""

    def test_daemon_config_secure(self):
        """Test Docker daemon has secure configuration."""
        config_content = """{
    "userns-remap": "default",
    "live-restore": true,
    "disable-legacy-registry": true,
    "tlsverify": true
}"""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, config_content, ""),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "pass"
        assert "user namespace remapping" in result.details
        assert "live restore" in result.details

    def test_daemon_config_userns_remap_only_passes(self):
        """User namespace remapping alone is a security feature, not a gap."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, '{"userns-remap": "default"}', ""),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "pass"
        assert "user namespace remapping" in result.details
        assert "lacks recommended security settings" not in result.details

    def test_daemon_config_missing(self):
        """Test Docker daemon.json does not exist."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "warn"
        assert "daemon config file not found" in result.details

    def test_daemon_config_missing_userns(self):
        """Test Docker daemon config missing user namespace remapping."""
        config_content = """{
    "live-restore": true
}"""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, config_content, ""),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "warn"
        assert "user namespace remapping not enabled" in result.details
        assert "live restore" in result.details

    def test_daemon_config_empty(self):
        """Test Docker daemon config is empty/minimal."""
        config_content = "{}"
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (0, config_content, ""),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "warn"
        assert "user namespace remapping not enabled" in result.details

    def test_daemon_config_read_error(self):
        """Test unable to read daemon config file."""
        client = mock_ssh_exec(
            [
                (0, "exists\n", ""),
                (1, "", "Permission denied"),
            ]
        )
        result = check_docker_daemon_config(client)
        assert result.status == "fail"
        assert "Unable to read Docker daemon configuration" in result.details


class TestCheckDockerImageSecurity(unittest.TestCase):
    """Tests for check_docker_image_security function."""

    def test_images_properly_tagged(self):
        """Test Docker images are properly tagged (no latest)."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (0, "nginx:1.21.6\nredis:7.0.5\npostgres:14.5\n", ""),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "pass"
        assert "properly tagged: 3 images" in result.details

    def test_docker_not_running(self):
        """Test Docker daemon is not running."""
        client = mock_ssh_exec(
            [
                (1, "", "Cannot connect to the Docker daemon"),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "warn"
        assert "Docker daemon is not running" in result.details

    def test_images_using_latest(self):
        """Test some images using latest tag."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "nginx:latest\nredis:7.0.5\nubuntu:latest\n", ""),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "warn"
        assert "2 images using 'latest' tag" in result.details

    def test_excessive_images(self):
        """Test excessive number of images."""
        images = "\n".join([f"image{i}:v1.0" for i in range(60)])
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, images, ""),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "warn"
        assert "excessive image count (60)" in result.details

    def test_no_images(self):
        """Test no Docker images on system."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "", ""),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "pass"
        assert result.details == "No Docker images found on system"

    def test_image_list_error(self):
        """Test unable to list Docker images."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (1, "", "permission denied"),
            ]
        )
        result = check_docker_image_security(client)
        assert result.status == "fail"
        assert "Unable to list Docker images" in result.details


class TestCheckDockerContainerRuntime(unittest.TestCase):
    """Tests for check_docker_container_runtime function."""

    def test_containers_secure(self):
        """Test running containers have secure configuration."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (0, "5\n", ""),  # container count
                (0, "0\n", ""),  # privileged count
                (0, "0\n", ""),  # host network count
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "pass"
        assert "5 containers running with secure configuration" in result.details

    def test_no_running_containers(self):
        """Test no running containers."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "0\n", ""),
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "pass"
        assert result.details == "No running containers found"

    def test_privileged_containers(self):
        """Test some containers running privileged."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "3\n", ""),
                (0, "2\n", ""),  # 2 privileged
                (0, "0\n", ""),
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "fail"
        assert "2 privileged containers" in result.details

    def test_missing_and_malformed_privileged_inspect_counts_fail_closed(self):
        """Missing or non-numeric inspect counts produce a failure result."""
        for inspect_count in ("", "not-a-count\n"):
            with self.subTest(inspect_count=inspect_count):
                client = mock_ssh_exec(
                    [
                        (0, "", ""),  # docker info
                        (0, "1\n", ""),  # running containers
                        (0, inspect_count, ""),  # privileged inspect count
                    ]
                )

                result = check_docker_container_runtime(client)

                assert result.status == "fail"
                assert "Error checking container runtime security" in result.details
                assert client.run.call_count == 3

    def test_runtime_findings_have_stable_order(self):
        """Combined runtime findings retain their documented order."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "150\n", ""),  # excessive container count
                (0, "2\n", ""),  # privileged containers
                (0, "1\n", ""),  # host-network containers
            ]
        )

        result = check_docker_container_runtime(client)

        assert result.status == "fail"
        assert result.details == (
            "Container runtime security issues: 2 privileged containers, "
            "1 containers using host network, excessive running containers (150)"
        )
        assert client.run.call_count == 4

    def test_host_network_containers(self):
        """Test some containers using host network."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "4\n", ""),
                (0, "0\n", ""),
                (0, "1\n", ""),  # 1 host network
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "fail"
        assert "1 containers using host network" in result.details

    def test_excessive_containers(self):
        """Test excessive number of running containers."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "150\n", ""),
                (0, "0\n", ""),
                (0, "0\n", ""),
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "fail"
        assert "excessive running containers (150)" in result.details

    def test_docker_not_running(self):
        """Test Docker daemon not running."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "warn"
        assert "Docker daemon is not running" in result.details

    def test_container_list_error(self):
        """Test unable to list running containers."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (1, "", "permission denied"),
            ]
        )
        result = check_docker_container_runtime(client)
        assert result.status == "fail"
        assert "Unable to list running containers" in result.details


class TestCheckDockerNetworkIsolation(unittest.TestCase):
    """Tests for check_docker_network_isolation function."""

    def test_custom_networks_configured(self):
        """Test custom Docker networks are configured."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (0, "bridge\nhost\nnone\napp-network\ndb-network\n", ""),
                (0, "0\n", ""),  # no containers on default bridge
            ]
        )
        result = check_docker_network_isolation(client)
        assert result.status == "pass"
        assert "2 custom networks in use" in result.details

    def test_no_custom_networks(self):
        """Test only default networks exist."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "bridge\nhost\nnone\n", ""),
            ]
        )
        result = check_docker_network_isolation(client)
        assert result.status == "warn"
        assert "No custom Docker networks found" in result.details

    def test_containers_on_default_bridge(self):
        """Test some containers still using default bridge."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "bridge\nhost\nnone\ncustom-net\n", ""),
                (0, "3\n", ""),  # 3 containers on default bridge
            ]
        )
        result = check_docker_network_isolation(client)
        assert result.status == "warn"
        assert "1 custom networks" in result.details
        assert "3 containers on default bridge" in result.details

    def test_docker_not_running(self):
        """Test Docker daemon not running."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_network_isolation(client)
        assert result.status == "warn"
        assert "Docker daemon is not running" in result.details

    def test_network_list_error(self):
        """Test unable to list Docker networks."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (1, "", "permission denied"),
            ]
        )
        result = check_docker_network_isolation(client)
        assert result.status == "fail"
        assert "Unable to list Docker networks" in result.details


class TestCheckDockerResourceLimits(unittest.TestCase):
    """Tests for check_docker_resource_limits function."""

    def test_all_containers_have_limits(self):
        """Test all containers have resource limits."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (0, "3\n", ""),  # 3 containers
                (0, "0\n", ""),  # no containers without memory limits
                (0, "0\n", ""),  # no containers without CPU limits
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "pass"
        assert "All 3 containers have resource limits configured" in result.details

    def test_no_running_containers(self):
        """Test no running containers."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "0\n", ""),
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "pass"
        assert result.details == "No running containers to check"

    def test_containers_without_memory_limits(self):
        """Test some containers without memory limits."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "5\n", ""),
                (0, "2\n", ""),  # 2 without memory limits
                (0, "0\n", ""),
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "warn"
        assert "2 containers without memory limits" in result.details

    def test_containers_without_cpu_limits(self):
        """Test some containers without CPU limits."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "4\n", ""),
                (0, "0\n", ""),
                (0, "3\n", ""),  # 3 without CPU limits
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "warn"
        assert "3 containers without CPU limits" in result.details

    def test_containers_without_any_limits(self):
        """Test containers without memory or CPU limits."""
        client = mock_ssh_exec(
            [
                (0, "", ""),
                (0, "10\n", ""),
                (0, "5\n", ""),  # 5 without memory limits
                (0, "7\n", ""),  # 7 without CPU limits
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "warn"
        assert "5 containers without memory limits" in result.details
        assert "7 containers without CPU limits" in result.details

    def test_docker_not_running(self):
        """Test Docker daemon not running."""
        client = mock_ssh_exec(
            [
                (1, "", ""),
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "warn"
        assert "Docker daemon is not running" in result.details

    def test_container_list_error(self):
        """Test unable to list running containers."""
        client = mock_ssh_exec(
            [
                (0, "", ""),  # docker info
                (1, "", "permission denied"),
            ]
        )
        result = check_docker_resource_limits(client)
        assert result.status == "fail"
        assert "Unable to list running containers" in result.details


class TestCheckKubeletCisLite(unittest.TestCase):
    """Tests for check_kubelet_cis_lite function."""

    def test_kubelet_absent_is_not_applicable(self):
        """Hosts without kubelet pass without inspecting node settings."""
        client = mock_ssh_exec([(0, "KUBELET_ABSENT\n", "")])
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "kubelet not detected" in result.details
        assert result.test_id == "CONT-8108"

    def test_secure_kubelet_config_passes(self):
        """Config-file settings that disable the risky defaults pass."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication:\n"
                    "  anonymous:\n"
                    "    enabled: false\n"
                    "readOnlyPort: 0\n"
                    "eventRecordQPS: 0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "anonymous-auth=false" in result.details
        assert "read-only-port=0" in result.details
        assert "event-qps=0" in result.details

    def test_insecure_flags_fail(self):
        """Flag files that expose kubelet fail the check."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/kubeadm-flags.env\n"
                    'KUBELET_KUBEADM_ARGS="--anonymous-auth=true '
                    '--read-only-port=10255 --event-qps=0"\n',
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "fail"
        assert "anonymous authentication is not disabled" in result.details
        assert "read-only port 10255 is exposed" in result.details

    def test_positive_event_qps_warns(self):
        """A positive event-qps is a warning even when auth is locked down."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication:\n"
                    "  anonymous:\n"
                    "    enabled: false\n"
                    "readOnlyPort: 0\n"
                    "eventRecordQPS: 5\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "warn"
        assert "event-qps=5" in result.details
        assert "event-qps should be 0" in result.details

    def test_unreadable_config_is_unknown(self):
        """A detected kubelet with no parsable settings is unknown."""
        client = mock_ssh_exec([(0, "### /etc/default/kubelet\n\n", "")])
        result = check_kubelet_cis_lite(client)
        assert result.status == "unknown"
        assert "no readable settings" in result.details

    def test_malformed_yaml_is_unknown(self):
        """Malformed kubelet YAML is treated as unreadable, not trusted."""
        client = mock_ssh_exec(
            [(0, "### /var/lib/kubelet/config.yaml\nauthentication: [\n", "")]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "unknown"

    def test_non_mapping_auth_keeps_other_settings(self):
        """A scalar authentication block must not hide numeric settings."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication: disabled\n"
                    "readOnlyPort: 0\n"
                    "eventRecordQPS: 0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "fail"
        assert "anonymous-auth=not set" in result.details
        assert "read-only-port=0" in result.details
        assert "event-qps=0" in result.details

    def test_non_scalar_settings_are_ignored(self):
        """Non-numeric ports/QPS and non-boolean auth are not trusted."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication:\n"
                    "  anonymous: enabled\n"
                    "readOnlyPort: '0'\n"
                    "eventRecordQPS: true\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "unknown"
        assert "no readable settings" in result.details

    def test_leading_output_before_first_section_is_ignored(self):
        """Probe noise before the first path marker does not shift sections."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "warning: deprecated kubelet flag\n"
                    "### /etc/default/kubelet\n"
                    "--anonymous-auth=false --read-only-port=0 --event-qps=0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "/etc/default/kubelet" in result.details

    def test_missing_read_only_port_is_not_treated_as_exposed(self):
        """An absent readOnlyPort setting means unset, not an exposed port."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication:\n"
                    "  anonymous:\n"
                    "    enabled: false\n"
                    "eventRecordQPS: 0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "anonymous-auth=false" in result.details
        assert "read-only-port=not set" in result.details

    def test_commented_flags_do_not_override_config(self):
        """Example flags in comments must not be treated as effective settings."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "# legacy: --anonymous-auth=true --read-only-port=10255 "
                    "--event-qps=5\n"
                    "authentication:\n"
                    "  anonymous:\n"
                    "    enabled: false\n"
                    "readOnlyPort: 0\n"
                    "eventRecordQPS: 0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "anonymous-auth=false" in result.details
        assert "read-only-port=0" in result.details
        assert "event-qps=0" in result.details

    def test_boolean_auth_and_string_port_are_tolerated(self):
        """Boolean auth shorthand is read; non-numeric ports are ignored."""
        client = mock_ssh_exec(
            [
                (
                    0,
                    "### /var/lib/kubelet/config.yaml\n"
                    "authentication:\n"
                    "  anonymous: false\n"
                    "readOnlyPort: '0'\n"
                    "eventRecordQPS: 0\n",
                    "",
                )
            ]
        )
        result = check_kubelet_cis_lite(client)
        assert result.status == "pass"
        assert "anonymous-auth=false" in result.details
        assert "read-only-port=not set" in result.details

    def test_probe_error_is_unknown(self):
        """A failed probe reports unknown, not a false pass."""
        client = mock_ssh_exec([(1, "", "permission denied")])
        result = check_kubelet_cis_lite(client)
        assert result.status == "unknown"
        assert "Unable to probe kubelet configuration" in result.details

    def test_exception_fails(self):
        """Transport exceptions are reported as failures."""
        client = mock_ssh_exec([Exception("Connection timeout")])
        result = check_kubelet_cis_lite(client)
        assert result.status == "fail"
        assert "Error checking kubelet configuration" in result.details


class TestRunAllChecks(unittest.TestCase):
    """Tests for run_all_checks function."""

    def test_run_all_checks(self):
        """Test running all container checks."""
        client = MagicMock()
        client.exec_command.return_value = (0, "output", "")

        results = run_all_checks(client)

        assert len(results) == 9
        # Check that all results are CheckResult objects with correct test_ids
        expected_test_ids = [
            "CONT-8100",
            "CONT-8101",
            "CONT-8102",
            "CONT-8103",
            "CONT-8104",
            "CONT-8105",
            "CONT-8106",
            "CONT-8107",
            "CONT-8108",
        ]
        actual_test_ids = [result.test_id for result in results]
        assert actual_test_ids == expected_test_ids


class TestRealSessionInterface(unittest.TestCase):
    """Regression: checks must only use the real SSHSession interface.

    Production passes a genuine SSHSession (which exposes .run, not
    .exec_command). A spec'd mock rejects any other attribute, so a
    recurrence of the exec_command bug fails here instead of in prod.
    """

    def test_run_all_checks_with_specd_session(self):
        """Full container suite runs against the true session API."""
        from auditless.checks import CheckResult
        from auditless.ssh_client import SSHSession

        client = MagicMock(spec=SSHSession)
        client.run.return_value = (0, "", "")
        results = run_all_checks(client)
        assert len(results) == 9
        assert all(isinstance(r, CheckResult) for r in results)

    def test_docker_installed_uses_run_not_exec_command(self):
        """Spot-check one probe goes through .run."""
        from auditless.ssh_client import SSHSession

        client = MagicMock(spec=SSHSession)
        client.run.return_value = (0, "/usr/bin/docker", "")
        result = check_docker_installed(client)
        assert result.status in ("pass", "warn", "fail")
        assert client.run.called


if __name__ == "__main__":
    unittest.main()

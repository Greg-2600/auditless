"""End-to-end suite: real containers, real SSH, every feature exercised.

Spins up a throwaway OpenSSH server and the auditless app (both Docker),
then drives CLI scans, key auth, the full HTTP API, persistence across
restarts, and report diffing — all through the first-party ApiClient.

Run locally:  AUDITLESS_E2E=1 .venv/bin/python -m pytest tests/test_e2e.py -v
CI runs the same via the `e2e` workflow job. Without AUDITLESS_E2E=1 (or
without a working docker daemon) the whole module skips cleanly.
"""

import json
import os
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from auditless.client import ApiClient, ApiError

E2E_PASSWORD = "e2e-pw-SENTINEL-7k7k"
E2E_KEY_COMMENT = "e2e-key-SENTINEL-9q9q"
# Pin the target image instead of tracking :latest, and pull it straight
# from GHCR (the registry behind the lscr.io proxy). The lscr.io hop has
# stalled past the pull timeout and reddened main; GitHub-hosted runners
# reach GHCR directly. Pinning also keeps the sshd fixture stable when
# upstream publishes a new latest.
SSH_IMAGE = "ghcr.io/linuxserver/openssh-server:version-10.3_p1-r2"
PULL_ATTEMPTS = 3
PULL_ATTEMPT_TIMEOUT = 180
PULL_RETRY_DELAY = 5.0
NETWORK = "auditless-e2e-net"
SSH_NAME = "auditless-e2e-ssh"
APP_NAME = "auditless-e2e-app"
HOOK_NAME = "auditless-e2e-hook"
ISO_NETWORK = "auditless-e2e-iso"
ISO_TARGET = "auditless-e2e-target"
VOLUME = "auditless-e2e-data"

HOOK_SERVER = (
    "import http.server\n"
    "class H(http.server.BaseHTTPRequestHandler):\n"
    "    def do_POST(self):\n"
    "        n = int(self.headers.get('Content-Length', 0))\n"
    "        print('HOOKPOST:' + self.rfile.read(n).decode(), flush=True)\n"
    "        self.send_response(200)\n"
    "        self.end_headers()\n"
    "    def log_message(self, *a):\n"
    "        pass\n"
    "http.server.HTTPServer(('0.0.0.0', 8080), H).serve_forever()\n"
)

pytestmark = pytest.mark.skipif(
    os.environ.get("AUDITLESS_E2E") != "1",
    reason="set AUDITLESS_E2E=1 to run containerized end-to-end tests",
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def docker(
    *args: str, check: bool = True, timeout: int = 300
) -> subprocess.CompletedProcess:
    """Run the docker CLI (colima-backed on macOS, native on CI)."""
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=check, timeout=timeout
    )


def docker_pull(
    image: str,
    attempts: int = PULL_ATTEMPTS,
    timeout: int = PULL_ATTEMPT_TIMEOUT,
) -> None:
    """Pull an image, retrying transient registry stalls.

    A single wedged registry connection used to consume the whole pull
    timeout and fail every e2e test at fixture setup. Each attempt has a
    bounded timeout, so a real outage still fails promptly after a few
    tries instead of hanging the job.
    """
    for attempt in range(1, attempts + 1):
        try:
            docker("pull", "--quiet", image, timeout=timeout)
            return
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
            if attempt == attempts:
                raise
            print(
                f"docker pull {image} failed on attempt {attempt}/{attempts} "
                f"({exc.__class__.__name__}); retrying",
                flush=True,
            )
            time.sleep(PULL_RETRY_DELAY * attempt)


def docker_available() -> bool:
    """Daemon reachable (None-safe for skip decisions)."""
    if shutil.which("docker") is None:
        return False
    proc = docker("info", check=False)
    return proc.returncode == 0


def reserve_ports(count: int) -> list[int]:
    """Reserve ``count`` distinct loopback ports, then release them.

    The sockets stay open together so the kernel cannot hand the same
    ephemeral port out twice. Callers still have to retry ``docker run``:
    the ports are free again before Docker binds them.
    """
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [int(sock.getsockname()[1]) for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def port_already_allocated(exc: BaseException) -> bool:
    """True when Docker lost the race for a host port we just released."""
    if not isinstance(exc, subprocess.CalledProcessError):
        return False
    text = f"{exc.stderr or ''}\n{exc.stdout or ''}".lower()
    return "address already in use" in text or "port is already allocated" in text


def parse_published_port(text: str) -> int:
    """Parse ``docker port`` output into the host port Docker actually bound.

    Loopback wins when Docker prints more than one address. An explicit
    ``-p 127.0.0.1:PORT:PORT`` mapping is what survives ``docker restart``;
    an ephemeral ``-p 127.0.0.1::PORT`` publish is renumbered on restart
    and every later client keeps talking to the dead port.
    """
    bindings: list[tuple[str, int]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        host, separator, port = line.rpartition(":")
        if separator and port.isdigit():
            bindings.append((host, int(port)))
    if not bindings:
        raise AssertionError(f"docker port returned no binding: {text!r}")
    for host, port in bindings:
        if host.startswith("127.0.0.1"):
            return port
    return bindings[0][1]


def published_port(container: str, private: int) -> int:
    """Host port Docker published for ``private`` on ``container``."""
    proc = docker("port", container, str(private))
    return parse_published_port(proc.stdout)


def run_published(private: int, *run_args: str) -> int:
    """Start a container with a host port that ``docker restart`` keeps.

    An ephemeral publish (``-p 127.0.0.1::PORT``) is renumbered on restart,
    so clients that saved the old port get connection refused. The host
    port is reserved and passed explicitly, and a stolen port is retried.
    """
    name = run_args[run_args.index("--name") + 1]
    last: BaseException | None = None
    for attempt in range(5):
        host_port = reserve_ports(1)[0]
        try:
            docker("run", "-p", f"127.0.0.1:{host_port}:{private}", *run_args)
        except subprocess.CalledProcessError as exc:
            last = exc
            if attempt == 4 or not port_already_allocated(exc):
                raise
            continue
        mapped = published_port(name, private)
        if mapped != host_port:
            raise AssertionError(f"docker published {mapped}, not {host_port}")
        return host_port
    assert last is not None
    raise last


def _assign_run_names() -> None:
    """Give this run its own containers, networks, and volume.

    Fixed names collide with a leftover stack from a killed run and with
    a second pytest process. A suffix keeps those fixtures from sharing
    a bridge, a published port, or the SQLite volume.
    """
    global NETWORK, SSH_NAME, APP_NAME, HOOK_NAME, ISO_NETWORK, ISO_TARGET, VOLUME
    suffix = uuid.uuid4().hex[:8]
    NETWORK = f"auditless-e2e-net-{suffix}"
    SSH_NAME = f"auditless-e2e-ssh-{suffix}"
    APP_NAME = f"auditless-e2e-app-{suffix}"
    HOOK_NAME = f"auditless-e2e-hook-{suffix}"
    ISO_NETWORK = f"auditless-e2e-iso-{suffix}"
    ISO_TARGET = f"auditless-e2e-target-{suffix}"
    VOLUME = f"auditless-e2e-data-{suffix}"


def _container_listens(name: str, port: int) -> bool:
    """True when ``name`` has ``port`` in the TCP LISTEN state."""
    proc = docker(
        "exec",
        name,
        "sh",
        "-c",
        "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null",
        check=False,
    )
    needle = f":{port:04X}"
    for line in proc.stdout.splitlines():
        fields = line.split()
        # local_address is field 1 (``0100007F:08AE``); state 0A is LISTEN.
        if (
            len(fields) >= 4
            and fields[1].upper().endswith(needle)
            and fields[3] == "0A"
        ):
            return True
    return False


def wait_for_container_listen(name: str, port: int, deadline: float = 120) -> None:
    """Poll until a container is listening, instead of sleeping a fixed time."""
    end = time.time() + deadline
    while time.time() < end:
        if _container_listens(name, port):
            return
        time.sleep(1)
    raise AssertionError(f"{name} never listened on {port}")


_FORWARD_SCRIPT = """
cfg=/config/sshd/sshd_config
if grep -q '^AllowTcpForwarding' "$cfg"; then
  sed -i 's/^AllowTcpForwarding.*/AllowTcpForwarding yes/' "$cfg"
else
  echo 'AllowTcpForwarding yes' >> "$cfg"
fi
grep -q '^AllowTcpForwarding yes' "$cfg"
pid=$(pgrep -f 'sshd.pam.*listener' | head -1)
test -n "$pid"
kill -HUP "$pid"
"""


def enable_tcp_forwarding() -> None:
    """Turn on AllowTcpForwarding and reload sshd, retrying early boot.

    The lab image writes sshd_config and forks the listener after the
    container is already "up". A single sed/HUP there races that startup
    and fails the whole module before any test runs.
    """
    end = time.time() + 60
    last = ""
    while time.time() < end:
        proc = docker(
            "exec",
            "-u",
            "root",
            SSH_NAME,
            "sh",
            "-c",
            _FORWARD_SCRIPT,
            check=False,
        )
        if proc.returncode == 0:
            return
        last = (proc.stderr or proc.stdout)[-300:]
        time.sleep(1)
    raise AssertionError(f"could not enable TCP forwarding: {last}")


def wait_for_hook(deadline: float = 90) -> None:
    """Wait until the webhook container accepts TCP from the app network.

    ``docker run -d`` returns when the process starts, not when it listens.
    A scan that finishes in that window posts into a refused connection
    and the delivery is gone.
    """
    script = (
        "import socket,sys\n"
        "try:\n"
        f"    s=socket.create_connection(({HOOK_NAME!r},8080),2)\n"
        "    s.close()\n"
        "except Exception as exc:\n"
        "    sys.stderr.write(str(exc))\n"
        "    sys.exit(1)\n"
    )
    end = time.time() + deadline
    last = ""
    while time.time() < end:
        proc = docker("exec", APP_NAME, "python", "-c", script, check=False, timeout=15)
        if proc.returncode == 0:
            return
        last = (proc.stderr or proc.stdout)[-300:]
        time.sleep(1)
    raise AssertionError(f"hook server never accepted connections: {last}")


DESTRUCTIVE_E2E_TEST = "test_detection_accuracy_weakened_target"


def _is_e2e_item(item: object) -> bool:
    path = getattr(item, "path", None)
    if getattr(path, "name", "") == "test_e2e.py":
        return True
    module = getattr(item, "module", None)
    return getattr(module, "__name__", "") in {"test_e2e", "tests.test_e2e"}


def order_e2e_items(items: list) -> None:
    """Run the shared-target mutation test after the other e2e tests.

    Pytest's default is definition order, which is not a contract: a
    random-order plugin or an explicit node list can put the test that
    plants root, SUID, and miner artifacts ahead of scans that expect a
    clean host. The move stays inside the contiguous e2e block so the
    module fixture is not held open across unrelated tests.
    """
    positions = [index for index, item in enumerate(items) if _is_e2e_item(item)]
    if len(positions) < 2:
        return
    start, end = positions[0], positions[-1]
    block = items[start : end + 1]
    if any(not _is_e2e_item(item) for item in block):
        return
    destructive = [item for item in block if item.name == DESTRUCTIVE_E2E_TEST]
    rest = [item for item in block if item.name != DESTRUCTIVE_E2E_TEST]
    items[start : end + 1] = rest + destructive


def scored_trend(rows: list[dict]) -> list[dict]:
    """Completed trend points that carry a hardening index.

    A failed scheduled scan is stored with status ``error`` and a null
    index. That row is a real history point, not a missing score, so
    callers asserting on scores have to select the done rows.
    """
    return [
        row
        for row in rows
        if row.get("status") == "done" and row.get("hardening_index") is not None
    ]


def wait_for_ssh(
    host: str, port: int, username: str, password: str, deadline: float = 120
) -> None:
    """Poll paramiko until the throwaway SSH server accepts logins."""
    import paramiko

    end = time.time() + deadline
    last: Exception | None = None
    while time.time() < end:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=5,
                allow_agent=False,
                look_for_keys=False,
            )
            client.close()
            return
        except Exception as exc:  # still booting
            last = exc
            time.sleep(2)
        finally:
            client.close()
    raise AssertionError(f"SSH target never came up: {last}")


def keyscan_app_host() -> None:
    """Trust the lab sshd inside the app container (strict is default-on).

    Idempotent: clears then re-adds the entry, so it is safe to call
    again after a container restart wipes ~/.ssh/known_hosts. ssh-keyscan
    often returns before sshd will answer on the docker bridge, so this
    retries until ``known_hosts`` actually contains the lab host.
    """
    # Port 2222 is stored as ``[host]:2222``. Overwrite the file each try so a
    # partial keyscan cannot satisfy the grep, and so a restart's empty
    # known_hosts is replaced rather than appended to.
    script = (
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh"
        f" && ssh-keyscan -p 2222 {SSH_NAME} > ~/.ssh/known_hosts"
        " && chmod 600 ~/.ssh/known_hosts"
        f" && grep -q {SSH_NAME} ~/.ssh/known_hosts"
    )
    end = time.time() + 60
    last = ""
    while time.time() < end:
        proc = docker("exec", APP_NAME, "sh", "-c", script, check=False)
        if proc.returncode == 0:
            return
        last = (proc.stderr or proc.stdout)[-300:]
        time.sleep(1)
    raise AssertionError(f"app container never trusted {SSH_NAME}: {last}")


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    """Build images, boot SSH + app containers on one network, yield handles."""
    if not docker_available():
        pytest.skip("docker daemon not reachable")
    if shutil.which("ssh-keygen") is None:
        pytest.skip("ssh-keygen required for key-auth tests")

    workdir = tmp_path_factory.mktemp("e2e")
    key_path = workdir / "e2e_ed25519"
    subprocess.run(
        [
            "ssh-keygen",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            E2E_KEY_COMMENT,
            "-f",
            str(key_path),
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    private_key = key_path.read_text()
    public_key = (workdir / "e2e_ed25519.pub").read_text().strip()

    _assign_run_names()
    docker("network", "create", NETWORK, check=False)
    try:
        docker_pull(SSH_IMAGE)
        ssh_port = run_published(
            2222,
            "-d",
            "--name",
            SSH_NAME,
            "--network",
            NETWORK,
            "-e",
            "USER_NAME=tester",
            "-e",
            f"USER_PASSWORD={E2E_PASSWORD}",
            "-e",
            "PASSWORD_ACCESS=true",
            "-e",
            "SUDO_ACCESS=true",
            "-e",
            f"PUBLIC_KEY={public_key}",
            SSH_IMAGE,
        )
        wait_for_ssh("127.0.0.1", ssh_port, "tester", E2E_PASSWORD)

        docker("build", "-t", "auditless:e2e", str(REPO_ROOT))
        docker("volume", "create", VOLUME, check=False)
        app_port = run_published(
            8080,
            "-d",
            "--name",
            APP_NAME,
            "--network",
            NETWORK,
            "-e",
            "PYTHONUNBUFFERED=1",
            "-e",
            "AUDITLESS_DATA_DIR=/app/data",
            "-v",
            f"{VOLUME}:/app/data",
            "auditless:e2e",
            "--serve",
            "--serve-host",
            "0.0.0.0",
            "--serve-port",
            "8080",
        )
        api = ApiClient(f"http://127.0.0.1:{app_port}", timeout=30.0)
        end = time.time() + 120
        while time.time() < end:
            try:
                api.health()
                break
            except Exception:
                time.sleep(1)
        else:
            raise AssertionError("app container never became healthy")

        # Strict host-key checking is default-on: trust the lab sshd
        # inside the app container before any scan runs.
        keyscan_app_host()

        docker_pull("python:3.14-slim")
        docker(
            "run",
            "-d",
            "--name",
            HOOK_NAME,
            "--network",
            NETWORK,
            "python:3.14-slim",
            "python",
            "-c",
            HOOK_SERVER,
        )
        wait_for_hook()
        # Isolated target: no published ports, reachable only via the
        # gateway container (attached to both networks below).
        docker("network", "create", ISO_NETWORK, check=False)
        docker(
            "run",
            "-d",
            "--name",
            ISO_TARGET,
            "--network",
            ISO_NETWORK,
            "-e",
            "USER_NAME=tester",
            "-e",
            f"USER_PASSWORD={E2E_PASSWORD}",
            "-e",
            "PASSWORD_ACCESS=true",
            "-e",
            f"PUBLIC_KEY={public_key}",
            SSH_IMAGE,
        )
        wait_for_container_listen(ISO_TARGET, 2222)
        docker("network", "connect", ISO_NETWORK, SSH_NAME)
        # Real bastions need AllowTcpForwarding; the lab image ships it off.
        enable_tcp_forwarding()

        yield {
            "api": api,
            "ssh_host": "127.0.0.1",  # from the test runner
            "ssh_port": ssh_port,
            "ssh_name": SSH_NAME,  # from inside the app container
            "username": "tester",
            "password": E2E_PASSWORD,
            "private_key": private_key,
            "key_path": key_path,
        }
    finally:
        docker("rm", "-f", APP_NAME, check=False)
        docker("rm", "-f", SSH_NAME, check=False)
        docker("rm", "-f", HOOK_NAME, check=False)
        docker("rm", "-f", ISO_TARGET, check=False)
        docker("network", "rm", NETWORK, check=False)
        docker("network", "rm", ISO_NETWORK, check=False)
        docker("volume", "rm", VOLUME, check=False)


#: One-shot CLI scans open a fresh SSH connection in a fresh process. A
#: loaded runner occasionally loses that just-established session; the CLI
#: reports it as an SSH failure and exits 2. Retry only these known
#: transient transport errors, never assertion/report failures.
_CLI_TRANSIENT_SSH_ERRORS = (
    "SSH session not active",
    "Unable to open channel",
    "Timeout opening channel",
)


def run_cli(
    *argv: str, timeout: int = 420, attempts: int = 3
) -> subprocess.CompletedProcess:
    """One-shot CLI scan from the checkout's venv, retrying infra flakes."""
    import sys

    venv_python = str(Path(sys.executable))
    last: subprocess.CompletedProcess | None = None
    for attempt in range(attempts):
        proc = subprocess.run(
            [venv_python, "-m", "auditless", *argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=str(REPO_ROOT),
        )
        if proc.returncode == 0:
            return proc
        last = proc
        transient = any(hint in proc.stderr for hint in _CLI_TRANSIENT_SSH_ERRORS)
        if not transient or attempt + 1 >= attempts:
            return proc
        time.sleep(2.0 * (attempt + 1))
    assert last is not None
    return last


def start_scan_and_wait(
    api: ApiClient,
    *,
    deadline: float = 420,
    interval: float = 5.0,
    attempts: int = 3,
    **scan_options: object,
) -> dict:
    """Start a scan, retrying transient errors from a reused SSH session.

    Saved-host and repeat scans reuse a pooled session. If that session
    dies mid-scan the job becomes terminal ``error``; retrying starts a
    fresh connection because the failed session is closed, not parked.
    """
    scan_options.setdefault("timeout", 10.0)
    last: dict | None = None
    for attempt in range(attempts):
        last = api.wait_for(
            api.start_scan(**scan_options)["id"],
            deadline=deadline,
            interval=interval,
        )
        if last["status"] == "done":
            return last
        if attempt + 1 < attempts:
            time.sleep(5.0 * (attempt + 1))
    assert last is not None
    assert last["status"] == "done", last.get("error")
    return last


def wait_for_scored_scheduled(
    api: ApiClient,
    host_id: str,
    baseline_id: str,
    deadline: float = 300,
) -> str:
    """Poll until a scheduled run is stored done and scored.

    Status ``done`` alone is not enough: a transient SSH failure on an
    earlier cron tick is stored as ``error`` with a null hardening index,
    and a later tick can still succeed. Returning the first scored id
    lets the caller stop the schedule before another tick lands.
    """
    end = time.time() + deadline
    while time.time() < end:
        rows = api.list_reports(host_id=host_id)
        extra = [
            row
            for row in rows
            if row["id"] != baseline_id
            and row.get("status") == "done"
            and row.get("hardening_index") is not None
        ]
        if extra:
            return str(extra[0]["id"])
        time.sleep(2)
    raise AssertionError("no scored scheduled run accumulated")


def wait_for_webhook(host_id: str, deadline: float = 60) -> dict:
    """Poll hook logs until this host's scan.completed delivery arrives.

    The report row is persisted before the webhook POST, so reading the
    logs once at the moment the row appears races the delivery.
    """
    end = time.time() + deadline
    while time.time() < end:
        logs = docker("logs", HOOK_NAME, check=False).stdout
        for line in logs.splitlines():
            if "HOOKPOST:" not in line:
                continue
            try:
                payload = json.loads(line.split("HOOKPOST:", 1)[1])
            except json.JSONDecodeError:
                continue
            if (
                payload.get("event") == "scan.completed"
                and payload.get("host_id") == host_id
            ):
                return payload
        time.sleep(1)
    raise AssertionError("no webhook deliveries captured")


def _delete_schedule(api: ApiClient, schedule_id: str) -> None:
    """Best-effort schedule removal so a cron cannot outlive its test."""
    try:
        api.delete_schedule(schedule_id)
    except Exception:
        pass


def test_cli_text_scan(stack):
    """Full password scan over SSH prints a hardening index."""
    proc = run_cli(
        stack["ssh_host"],
        stack["username"],
        stack["password"],
        "--port",
        str(stack["ssh_port"]),
        "--timeout",
        "10",
        "--no-strict-host-key-checking",
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "HARDENING INDEX" in proc.stdout
    assert E2E_PASSWORD not in proc.stdout


def test_cli_json_scan_to_file(stack, tmp_path):
    """JSON report to disk carries version + checks + no secrets."""
    out = tmp_path / "scan.json"
    proc = run_cli(
        stack["ssh_host"],
        stack["username"],
        stack["password"],
        "--port",
        str(stack["ssh_port"]),
        "--timeout",
        "10",
        "--no-strict-host-key-checking",
        "--format",
        "json",
        "--output",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = json.loads(out.read_text())
    assert report["summary"]["hardening_index"] is not None
    assert len(report["checks"]) > 50
    assert E2E_PASSWORD not in out.read_text()


def test_cli_markdown_scan(stack, tmp_path):
    """Markdown report renders."""
    out = tmp_path / "scan.md"
    proc = run_cli(
        stack["ssh_host"],
        stack["username"],
        stack["password"],
        "--port",
        str(stack["ssh_port"]),
        "--timeout",
        "10",
        "--no-strict-host-key-checking",
        "--format",
        "md",
        "--output",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "Hardening" in out.read_text() or "hardening" in out.read_text().lower()


def test_cli_key_auth_scan(stack, tmp_path):
    """Key auth (no password) completes a real scan."""
    out = tmp_path / "keyscan.json"
    proc = run_cli(
        stack["ssh_host"],
        stack["username"],
        "",
        "--port",
        str(stack["ssh_port"]),
        "--timeout",
        "10",
        "--no-strict-host-key-checking",
        "--key-file",
        str(stack["key_path"]),
        "--format",
        "json",
        "--output",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    report = json.loads(out.read_text())
    assert len(report["checks"]) > 50


def test_cli_strict_host_key_rejects_unknown(stack):
    """--strict-host-key-checking fails closed on unknown keys (MITM-safe)."""
    strict_argv = [
        stack["ssh_host"],
        stack["username"],
        stack["password"],
        "--port",
        str(stack["ssh_port"]),
        "--timeout",
        "10",
        "--strict-host-key-checking",
    ]
    proc = run_cli(*strict_argv)
    assert proc.returncode != 0
    assert E2E_PASSWORD not in proc.stdout
    # Strict is the default: omitting the flag rejects unknown keys too,
    # with key-management guidance instead of silent trust.
    defaulted = run_cli(*strict_argv[:-1])
    assert defaulted.returncode != 0
    assert "known_hosts" in defaulted.stderr
    assert E2E_PASSWORD not in defaulted.stdout


def test_api_version_and_profiles(stack):
    """Version + profile discovery through the public client."""
    info = stack["api"].version()
    from auditless import __version__

    assert info["version"] == __version__
    assert "ssh-scan" in info["features"]
    assert isinstance(stack["api"].list_profiles(), list)
    spec = stack["api"].openapi_spec()
    for path in ("/api/hosts", "/api/reports", "/api/diff"):
        assert path in spec["paths"]


def test_api_ui_and_docs(stack):
    """UI index and Swagger load from the container."""
    import urllib.request

    base = stack["api"].base_url
    with urllib.request.urlopen(base + "/", timeout=30) as resp:
        assert "Auditless" in resp.read().decode()
    with urllib.request.urlopen(base + "/docs", timeout=30) as resp:
        assert "swagger" in resp.read().decode().lower()


def test_api_host_crud_and_key(stack):
    """Saved hosts + write-only key, no bytes ever readable."""
    api = stack["api"]
    host = api.create_host("e2e-box", SSH_NAME, "tester", auth="key")
    assert host["has_key"] == 0
    assert api.put_host_key(host["id"], stack["private_key"])["has_key"] is True
    assert api.get_host_key(host["id"])["has_key"] is True
    dump = json.dumps(api.get_host(host["id"])) + json.dumps(api.list_hosts())
    assert E2E_KEY_COMMENT not in dump
    assert api.update_host(host["id"], port=22)["port"] == 22
    assert api.delete_host_key(host["id"])["has_key"] is False
    assert api.delete_host(host["id"])["deleted"] == host["id"]


def test_api_password_scan_persisted(stack):
    """API scan by raw creds finishes, persists, and hides secrets."""
    api = stack["api"]
    job = api.start_scan(
        hostname=SSH_NAME,
        username="tester",
        password=E2E_PASSWORD,
        port=2222,
        timeout=10.0,
    )
    assert job["status"] in ("queued", "running", "done")
    done = api.wait_for(job["id"], deadline=420, interval=2.0)
    # The first attempt can lose the session the same way a one-shot CLI
    # scan does. Retry only that transport failure; a real scan error stays.
    if done["status"] != "done" and any(
        hint in (done.get("error") or "") for hint in _CLI_TRANSIENT_SSH_ERRORS
    ):
        done = start_scan_and_wait(
            api,
            hostname=SSH_NAME,
            username="tester",
            password=E2E_PASSWORD,
            port=2222,
            interval=2.0,
        )
    assert done["status"] == "done", done.get("error")
    assert done["report"]["summary"]["hardening_index"] is not None
    assert E2E_PASSWORD not in json.dumps(done)
    stored = api.list_reports()
    assert any(r["id"] == done["id"] for r in stored)
    full = api.get_stored_report(done["id"])
    assert full["report"]["summary"]["total_checks"] > 50


def test_api_key_host_scan(stack):
    """Key-auth host scan with no password anywhere in the request."""
    api = stack["api"]
    host = api.create_host("e2e-keybox", SSH_NAME, "tester", port=2222, auth="key")
    api.put_host_key(host["id"], stack["private_key"])
    done = start_scan_and_wait(api, host_id=host["id"], interval=2.0)
    assert done["status"] == "done", done.get("error")
    assert done["report"]["summary"]["total_checks"] > 50


def test_remediation_flips_finding_live(stack):
    """Live approve loop: TMOUT warn -> apply fix -> rescan shows pass."""
    api = stack["api"]
    host = api.create_host("e2e-remediate", SSH_NAME, "tester", port=2222, auth="key")
    api.put_host_key(host["id"], stack["private_key"])
    try:
        first = start_scan_and_wait(api, host_id=host["id"])
        before = [c for c in first["report"]["checks"] if c["test_id"] == "SHLL-6202"]
        assert before and before[0]["status"] in ("warn", "fail")
        proposals = api.propose_remediations(first["id"])
        shell = next(p for p in proposals if p["remediation_id"] == "shell-timeout")
        applied = api.apply_remediation(
            shell["proposal_id"], host["id"], password=E2E_PASSWORD
        )
        assert all(s["exit_code"] == 0 for s in applied["results"])
        verify = api.wait_for(
            applied["verification_job_id"], deadline=420, interval=5.0
        )
        if verify["status"] != "done" and any(
            hint in (verify.get("error") or "") for hint in _CLI_TRANSIENT_SSH_ERRORS
        ):
            verify = start_scan_and_wait(api, host_id=host["id"], interval=5.0)
        assert verify["status"] == "done"
        after = [c for c in verify["report"]["checks"] if c["test_id"] == "SHLL-6202"]
        assert after and after[0]["status"] == "pass"
    finally:
        # The fix appends TMOUT to the shared image. Later scans, including
        # the accuracy baseline, must see the original profile.
        _revert_shell_timeout()


def test_api_diff_and_report_formats(stack):
    """Two scans of one host diff cleanly; md/text re-render."""
    api = stack["api"]
    scan_args = {
        "hostname": SSH_NAME,
        "username": "tester",
        "password": E2E_PASSWORD,
        "port": 2222,
    }
    first = start_scan_and_wait(api, interval=2.0, **scan_args)
    second = start_scan_and_wait(api, interval=2.0, **scan_args)
    assert first["status"] == "done" and second["status"] == "done"
    diff = api.diff_reports(first["id"], second["id"])
    assert diff["hardening_delta"] == 0
    assert diff["fixed"] == [] and diff["regressed"] == []
    md = api.get_report(second["id"], format="md")
    assert isinstance(md, str) and len(md) > 1000
    with pytest.raises(ApiError) as exc_info:
        api.get_report(second["id"], format="xml")
    assert exc_info.value.status == 400


def test_bastion_two_hop_scan(stack):
    """Scan an isolated target through a bastion (key on both hops).

    The target has no published ports and shares a network only with the
    gateway; the app container reaches it exclusively via direct-tcpip.
    """
    api = stack["api"]
    via = api.create_host(
        "e2e-isolated",
        ISO_TARGET,
        "tester",
        port=2222,
        auth="key",
        jump_hostname=SSH_NAME,
        jump_port=2222,
        jump_username="tester",
        jump_auth="key",
    )
    api.put_host_key(via["id"], stack["private_key"])
    api.put_host_key(via["id"], stack["private_key"], kind="jump")
    assert api.get_host_key(via["id"], kind="jump")["has_key"] is True

    done = None
    end = time.time() + 300
    while time.time() < end:
        # Tunneled target is unkeyscannable from the app network, so this
        # path uses the documented opt-out (both hops auto-add here).
        job = api.start_scan(host_id=via["id"], strict_host_key_checking=False)
        candidate = api.wait_for(job["id"], deadline=240, interval=5.0)
        if candidate["status"] == "done":
            done = candidate
            break
        time.sleep(10)  # target sshd still booting; retry
    assert done is not None and done["status"] == "done"
    assert done["report"]["summary"]["total_checks"] > 50
    assert E2E_PASSWORD not in json.dumps(done)


def test_api_persistence_across_restart(stack):
    """Hosts + reports survive an app container restart (named volume)."""
    api = stack["api"]
    host = api.create_host("e2e-persist", SSH_NAME, "tester", auth="password")
    before = {r["id"] for r in api.list_reports()}
    docker("restart", APP_NAME)
    end = time.time() + 120
    while time.time() < end:
        try:
            api.health()
            break
        except Exception:
            time.sleep(1)
    # Restart wipes the container's known_hosts: re-trust for later tests.
    keyscan_app_host()
    assert any(h["id"] == host["id"] for h in api.list_hosts())
    after = {r["id"] for r in api.list_reports()}
    assert before <= after


def test_livefire_scheduled_range(stack):
    """The full live-fire loop: key host, 1-minute schedule, webhook proof.

    Mirrors the manual live-fire sessions: a saved key host scanned on a
    cron schedule, webhook deliveries captured from the hook container's
    logs, trend growth, and diffing across real accumulated reports.

    The baseline scan finishes before the schedule exists, so the cron
    cannot overlap it and burn an SSH session. The schedule is deleted as
    soon as one scored run is stored, so later tests do not share the
    target with a still-firing cron.
    """
    api = stack["api"]
    host = api.create_host("e2e-livefire", SSH_NAME, "tester", port=2222, auth="key")
    api.put_host_key(host["id"], stack["private_key"])
    first = start_scan_and_wait(api, host_id=host["id"])
    assert first["status"] == "done"
    sched = api.create_schedule(
        host["id"],
        "e2e-minutely",
        "* * * * *",
        webhook_url=f"http://{HOOK_NAME}:8080/hook",
        notify_on="always",
    )
    assert sched["next_run"] is not None
    schedule_id: str | None = sched["id"]
    try:
        scheduled_id = wait_for_scored_scheduled(api, host["id"], first["id"])
        _delete_schedule(api, schedule_id)
        schedule_id = None

        trend = api.host_trend(host["id"])
        scored = scored_trend(trend)
        assert len(scored) >= 2, trend
        assert any(row["report_id"] == first["id"] for row in scored)
        assert any(row["report_id"] == scheduled_id for row in scored)

        diff = api.diff_reports(first["id"], scheduled_id)
        assert diff["hardening_delta"] == 0
        assert set(diff) >= {
            "fixed",
            "regressed",
            "hardening_before",
            "hardening_after",
        }

        payload = wait_for_webhook(host["id"])
        assert payload["event"] == "scan.completed"
        assert payload["host_id"] == host["id"]
        assert E2E_PASSWORD not in json.dumps(payload)
        assert E2E_KEY_COMMENT not in json.dumps(payload)
    finally:
        if schedule_id is not None:
            _delete_schedule(api, schedule_id)


def _weaken_target():
    """Deliberately weaken the shared SSH target (root via docker exec)."""
    cmds = [
        "sed -i -E 's/^#?\\s*PasswordAuthentication\\s+.*/PasswordAuthentication yes/' /etc/ssh/sshd_config",
        "useradd -o -u 0 -M evilroot 2>/dev/null || true",
        "touch /usr/bin/evil-writable && chmod 777 /usr/bin/evil-writable",
        "for i in $(seq 1 30); do cp /bin/true /usr/local/bin/evil-suid-$i; chmod 4755 /usr/local/bin/evil-suid-$i; done",
    ]
    for cmd in cmds:
        docker("exec", "-u", "root", SSH_NAME, "sh", "-c", cmd)
    # Fake miner as a background process named like the real thing: a
    # wrapper script (busybox `sleep` is a multicall binary that refuses
    # unknown argv[0], and shell `exec -a` does not survive here).
    docker(
        "exec",
        "-u",
        "root",
        SSH_NAME,
        "sh",
        "-c",
        "printf '#!/bin/sh\\nsleep 600\\n' > /tmp/xmrig && chmod +x /tmp/xmrig",
        check=False,
    )
    docker("exec", "-d", SSH_NAME, "/tmp/xmrig", check=False)


def _wait_for_miner(deadline: float = 20) -> None:
    """Wait until the planted miner is visible to ``ps``.

    ``docker exec -d`` returns before the process is in the table. A scan
    that starts in that gap misses MALW-3292 and fails the matrix.
    """
    end = time.time() + deadline
    while time.time() < end:
        proc = docker(
            "exec",
            SSH_NAME,
            "sh",
            "-c",
            "ps | grep -v grep | grep -F xmrig",
            check=False,
        )
        if proc.returncode == 0 and "xmrig" in proc.stdout:
            return
        time.sleep(0.25)
    raise AssertionError("planted miner never appeared in the process table")


def _read_remote_file(container: str, path: str) -> str:
    proc = docker("exec", "-u", "root", container, "cat", path, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"could not read {path}: {proc.stderr[-200:]}")
    return proc.stdout


def _write_remote_file(container: str, path: str, content: str) -> None:
    subprocess.run(
        ["docker", "exec", "-i", "-u", "root", container, "sh", "-c", f"cat > {path}"],
        input=content,
        text=True,
        check=False,
        timeout=60,
        capture_output=True,
    )


def _revert_shell_timeout() -> None:
    """Drop the TMOUT line the shell-timeout remediation appends."""
    docker(
        "exec",
        "-u",
        "root",
        SSH_NAME,
        "sh",
        "-c",
        "sed -i '/TMOUT=900/d' /etc/profile",
        check=False,
    )


def _repair_target(sshd_config: str | None = None):
    """Put the shared target back, including the original sshd_config.

    Forcing ``PasswordAuthentication no`` on the way out changes the image
    default (the lab sshd allows passwords). Restoring the snapshot keeps
    later scans, or an out-of-order rerun, on the same host the baseline saw.
    """
    if sshd_config is not None:
        _write_remote_file(SSH_NAME, "/etc/ssh/sshd_config", sshd_config)
    for cmd in [
        "userdel -r evilroot 2>/dev/null || true",
        "rm -f /usr/bin/evil-writable /usr/local/bin/evil-suid-* /tmp/xmrig",
        "pkill -f '/tmp/xmrig' 2>/dev/null || true",
    ]:
        docker("exec", "-u", "root", SSH_NAME, "sh", "-c", cmd, check=False)


def _finding(report, test_id, item_part):
    matches = [
        c
        for c in report.get("checks", [])
        if c.get("test_id") == test_id
        and item_part.lower() in c.get("item", "").lower()
    ]
    assert matches, f"no finding for {test_id}/{item_part}"
    return matches[0]


def test_detection_accuracy_weakened_target(stack):
    """Verdict matrix: planted weaknesses must be detected, clean must pass.

    Runs last in the e2e module (see order_e2e_items): it weakens the
    shared target, then restores the snapshotted sshd_config. Expected
    verdicts were established by measurement and are locked here.
    A clean baseline scan first proves the planted findings move the
    hardening index (guards the scoring pipeline, not just detection):
    locally measured delta is 3 points, gated at >= 2 for noise margin.
    """
    api = stack["api"]
    host = api.create_host("e2e-accuracy", SSH_NAME, "tester", port=2222, auth="key")
    api.put_host_key(host["id"], stack["private_key"])
    baseline = start_scan_and_wait(api, host_id=host["id"])
    assert baseline["status"] == "done"
    baseline_index = baseline["report"]["summary"]["hardening_index"]
    sshd_config = _read_remote_file(SSH_NAME, "/etc/ssh/sshd_config")
    try:
        _weaken_target()
        _wait_for_miner()
        done = start_scan_and_wait(api, host_id=host["id"])
        assert done["status"] == "done"
        report = done["report"]

        # Planted weaknesses: must all be caught. (World-writable system
        # binaries fail outright: trivial privilege-escalation vector.)
        assert (
            _finding(report, "SSH-7408", "PasswordAuthentication")["status"] == "warn"
        )
        assert _finding(report, "AUTH-9234", "Root accounts")["status"] == "fail"
        assert _finding(report, "FILE-7524", "World")["status"] == "fail"
        assert _finding(report, "FILE-6310", "SUID")["status"] == "warn"
        assert _finding(report, "MALW-3292", "min")["status"] == "fail"

        # Negative controls: clean areas must stay green.
        assert _finding(report, "MALW-3288", "Reverse")["status"] == "pass"
        assert _finding(report, "NETW-3035", "DNS")["status"] == "pass"

        # The planted findings must move the hardening index, proving
        # verdicts flow into scoring (not just into the checklist).
        weakened_index = report["summary"]["hardening_index"]
        delta = baseline_index - weakened_index
        assert (
            delta >= 2
        ), f"index delta too small: {baseline_index} -> {weakened_index}"
    finally:
        _repair_target(sshd_config)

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


def free_port() -> int:
    """Ephemeral loopback port for publishing container services."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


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
    again after a container restart wipes ~/.ssh/known_hosts.
    """
    docker(
        "exec",
        APP_NAME,
        "sh",
        "-c",
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh"
        " && ssh-keygen -R auditless-e2e-ssh 2>/dev/null || true"
        " && ssh-keyscan -p 2222 auditless-e2e-ssh >> ~/.ssh/known_hosts"
        " && chmod 600 ~/.ssh/known_hosts",
    )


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

    ssh_port = free_port()
    app_port = free_port()

    docker("network", "create", NETWORK, check=False)
    try:
        docker_pull(SSH_IMAGE)
        docker(
            "run",
            "-d",
            "--name",
            SSH_NAME,
            "--network",
            NETWORK,
            "-p",
            f"127.0.0.1:{ssh_port}:2222",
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
        docker(
            "run",
            "-d",
            "--name",
            APP_NAME,
            "--network",
            NETWORK,
            "-p",
            f"127.0.0.1:{app_port}:8080",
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
        docker("network", "connect", ISO_NETWORK, SSH_NAME)
        # Real bastions need AllowTcpForwarding; the lab image ships it off.
        docker(
            "exec",
            "-u",
            "root",
            SSH_NAME,
            "sh",
            "-c",
            "sed -i 's/^AllowTcpForwarding.*/AllowTcpForwarding yes/'"
            " /config/sshd/sshd_config"
            " && kill -HUP $(pgrep -f 'sshd.pam.*listener' | head -1)",
        )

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
    assert done["status"] == "done", done.get("error")
    assert done["report"]["summary"]["hardening_index"] is not None
    assert E2E_PASSWORD not in json.dumps(done)
    stored = api.list_reports()
    assert any(r["id"] == job["id"] for r in stored)
    full = api.get_stored_report(job["id"])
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
    first = start_scan_and_wait(api, host_id=host["id"])
    before = [c for c in first["report"]["checks"] if c["test_id"] == "SHLL-6202"]
    assert before and before[0]["status"] in ("warn", "fail")
    proposals = api.propose_remediations(first["id"])
    shell = next(p for p in proposals if p["remediation_id"] == "shell-timeout")
    applied = api.apply_remediation(
        shell["proposal_id"], host["id"], password=E2E_PASSWORD
    )
    assert all(s["exit_code"] == 0 for s in applied["results"])
    verify = api.wait_for(applied["verification_job_id"], deadline=420, interval=5.0)
    assert verify["status"] == "done"
    after = [c for c in verify["report"]["checks"] if c["test_id"] == "SHLL-6202"]
    assert after and after[0]["status"] == "pass"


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
    """
    api = stack["api"]
    host = api.create_host("e2e-livefire", SSH_NAME, "tester", port=2222, auth="key")
    api.put_host_key(host["id"], stack["private_key"])
    sched = api.create_schedule(
        host["id"],
        "e2e-minutely",
        "* * * * *",
        webhook_url=f"http://{HOOK_NAME}:8080/hook",
        notify_on="always",
    )
    assert sched["next_run"] is not None

    # Baseline manual scan, then wait for at least one scheduled run.
    first = start_scan_and_wait(api, host_id=host["id"])
    assert first["status"] == "done"
    scheduled_id = None
    end = time.time() + 300
    while time.time() < end:
        rows = api.list_reports(host_id=host["id"])
        done = [r for r in rows if r["status"] == "done" and r["id"] != first["id"]]
        if done:
            scheduled_id = done[0]["id"]
            break
        time.sleep(10)
    assert scheduled_id is not None, "no scheduled run accumulated"

    trend = api.host_trend(host["id"])
    assert len(trend) >= 2
    assert all(t["hardening_index"] is not None for t in trend)

    diff = api.diff_reports(first["id"], scheduled_id)
    assert diff["hardening_delta"] == 0
    assert set(diff) >= {"fixed", "regressed", "hardening_before", "hardening_after"}

    logs = docker("logs", HOOK_NAME, check=False).stdout
    posts = [line for line in logs.splitlines() if "HOOKPOST:" in line]
    assert posts, "no webhook deliveries captured"
    payload = json.loads(posts[-1].split("HOOKPOST:", 1)[1])
    assert payload["event"] == "scan.completed"
    assert payload["host_id"] == host["id"]
    assert E2E_PASSWORD not in json.dumps(payload)
    assert E2E_KEY_COMMENT not in json.dumps(payload)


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


def _repair_target():
    """Best-effort cleanup so later runs start from a sane target."""
    for cmd in [
        "userdel -r evilroot 2>/dev/null || true",
        "rm -f /usr/bin/evil-writable /usr/local/bin/evil-suid-* /tmp/xmrig",
        "pkill -f '/tmp/xmrig' 2>/dev/null || true",
        "sed -i -E 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config",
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

    Runs LAST (file order): it deliberately weakens the shared target.
    Expected verdicts were established by measurement and are locked here.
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
    try:
        _weaken_target()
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
        _repair_target()

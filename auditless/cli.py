"""Command-line interface for Auditless Security Scanner.

Provides argument parsing, SSH session management, and report orchestration
for security scanning of Linux systems over SSH.
"""

from __future__ import annotations

import argparse
import getpass
import math
import os
import sys
import time
from collections import Counter
from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

from .checks import (
    CheckResult,
    DetailedSecurityInfo,
    gather_available_updates,
    gather_critical_file_permissions,
    gather_disk_usage_dirs,
    gather_failed_ssh_logins,
    gather_failed_systemd_units,
    gather_firewall_rules,
    gather_rkhunter_scan,
    gather_root_logins,
    gather_sshd_config_check,
    gather_successful_ssh_logins,
    gather_sudoers_info,
    gather_suid_binaries,
    gather_system_info,
    gather_top_processes,
    gather_unused_packages,
    run_all_checks,
    run_all_checks_parallel,
    set_command_timeout,
    set_fim_max_age_days,
    set_max_output_bytes,
)
from .checks_audit import run_all_audit_checks
from .checks_container import run_all_checks as run_all_container_checks
from .checks_database import run_all_database_checks
from .checks_dns import run_all_dns_checks
from .checks_filesystem import run_all_filesystem_checks
from .checks_packages import run_all_package_management_checks
from .checks_tls import run_all_tls_checks, set_tls_cert_warn_days
from .checks_webserver import run_all_webserver_checks
from .ci_outputs import render_junit, render_sarif
from .html_report import render_html_report
from .pdf_report import render_pdf_report
from .redaction import parse_redact_kinds, redact_report
from .report import (
    build_report_json,
    render_report,
    render_report_json,
    render_report_text,
)
from .scanner import COMMON_PORTS, parse_port, scan_ports
from .ssh_client import SSHSession, pooled_session

try:
    from .config import (
        load_profile,
        merge_cli_test_filters,
        parse_test_id_list,
        should_skip_test,
    )

    HAS_CONFIG = True
except ImportError:
    HAS_CONFIG = False


def _tcp_port(raw: str) -> int:
    """argparse converter for a TCP port in 1..65535."""
    port = parse_port(raw)
    if port is None:
        raise argparse.ArgumentTypeError(
            f"Invalid port: {raw} (must be an integer from 1 to 65535)"
        )
    return port


def _serve_port_default() -> int:
    """Dashboard port from ``AUDITLESS_PORT``.

    A usable value is returned as-is. An integer outside 1..65535 is
    preserved so ``--serve`` can reject it, and a non-integer becomes
    ``0`` (also rejected) instead of crashing parser construction.
    """
    raw = os.environ.get("AUDITLESS_PORT", "8080")
    port = parse_port(raw)
    if port is not None:
        return port
    try:
        return int(str(raw).strip(), 10)
    except ValueError:
        return 0


def parse_ports(raw: str | None) -> list[int]:
    """Parse comma-separated port list or return common ports.

    Args:
        raw: Comma-separated port string or None

    Returns:
        List of port integers, or COMMON_PORTS if empty

    Raises:
        argparse.ArgumentTypeError: If any port is not an integer in 1..65535
    """
    if not raw:
        return COMMON_PORTS
    ports: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        port = parse_port(part)
        if port is None:
            raise argparse.ArgumentTypeError(
                f"Invalid port: {part} (must be an integer from 1 to 65535)"
            )
        ports.append(port)
    return ports if ports else COMMON_PORTS


def _redact_arg(raw: str) -> set[str]:
    """argparse converter for ``--redact`` (turns ValueError into 2)."""
    try:
        return parse_redact_kinds(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _is_yaml_error(exc: BaseException) -> bool:
    """Whether ``exc`` is a PyYAML ``YAMLError`` (malformed profile)."""
    try:
        import yaml as _yaml  # type: ignore[import-untyped]
    except ImportError:
        return False
    error_type = getattr(_yaml, "YAMLError", None)
    return isinstance(error_type, type) and isinstance(exc, error_type)


def _positive_seconds(raw: str) -> float:
    """argparse converter for ``--watch``: a finite interval above zero."""
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid interval: {raw}") from exc
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("interval must be a positive number")
    return value


def _redact_payload(
    payload: dict[str, Any], kinds: set[str], hostname: str
) -> dict[str, Any]:
    """Redact a structured report before rendering it as a binary format."""
    import json

    text = redact_report(
        json.dumps(payload, ensure_ascii=False, default=str),
        kinds,
        hostnames=[hostname],
    )
    redacted = json.loads(text)
    if not isinstance(redacted, dict):
        raise ValueError("redacted report must remain a JSON object")
    return redacted


def _policy_statuses(
    *, fail_on_fail: bool, fail_on_warn: bool, fail_on_unknown: bool
) -> set[str]:
    """Return the check statuses selected by the CI exit-policy flags.

    FAIL is always part of the policy once any ``--fail-on-*`` flag is
    used, so asking for stricter handling never silently ignores a
    failure. With no flag the historical exit-0 behaviour is preserved
    for existing callers.
    """
    if not (fail_on_fail or fail_on_warn or fail_on_unknown):
        return set()
    statuses = {"fail"}
    if fail_on_warn:
        statuses.add("warn")
    if fail_on_unknown:
        statuses.add("unknown")
    return statuses


def build_parser() -> argparse.ArgumentParser:
    """Build and return argument parser for CLI.

    Returns:
        Configured argparse.ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        prog="auditless",
        description="Auditless — agentless Linux security assessment over SSH",
        epilog="Entry point: auditless. "
        "Docs: https://github.com/Greg-2600/auditless",
    )
    parser.add_argument("hostname", nargs="?", default=None, help="Target host")
    parser.add_argument("username", nargs="?", default=None, help="SSH username")
    parser.add_argument(
        "password",
        nargs="?",
        default=None,
        help="SSH password (prefer key auth in production; use '-' with --ask-password to prompt)",
    )
    parser.add_argument(
        "--port",
        type=_tcp_port,
        default=22,
        help="SSH port 1-65535 (default: 22)",
    )
    parser.add_argument(
        "--scan-ports",
        dest="scan_ports",
        type=str,
        default=None,
        help="Comma-separated ports to scan; default uses common ports",
    )
    parser.add_argument(
        "--timeout", type=float, default=5.0, help="SSH connect timeout seconds"
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=0,
        help="Retry transient SSH failures with backoff (auth fails fast; 0 disables)",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable the command-output cache for this scan (slower, always fresh)",
    )
    parser.add_argument(
        "--max-output-bytes",
        type=int,
        default=1048576,
        help="Cap retained bytes per remote command output (<=0 disables)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Concurrent check workers per host (1=sequential, max 32)",
    )
    parser.add_argument(
        "--check-timeout",
        type=float,
        default=120.0,
        help="Per-check ceiling in seconds for the parallel runner "
        "(WARN placeholder on expiry; <=0 disables)",
    )
    parser.add_argument(
        "--deadline",
        type=float,
        default=0.0,
        help="Global scan deadline in seconds; renders a partial report "
        "with completed checks on expiry (0 disables)",
    )
    parser.add_argument(
        "--reuse-session",
        action="store_true",
        help="Reuse a healthy pooled SSH session across scans in this "
        "process (dashboard/scheduler); one-shot scans connect fresh",
    )
    parser.add_argument(
        "--command-timeout",
        type=float,
        default=60.0,
        help="Per-command SSH execution timeout seconds",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Path to write report; prints to stdout if omitted",
    )
    parser.add_argument(
        "--fail-on-fail",
        action="store_true",
        help="Exit 1 when the scan reports any FAIL finding "
        "(default: exit 0 after a completed scan)",
    )
    parser.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Exit 1 when the scan reports any WARN or FAIL finding",
    )
    parser.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="Exit 1 when the scan reports any UNKNOWN or FAIL finding",
    )
    parser.add_argument(
        "--format",
        choices=["md", "text", "json", "html", "pdf", "sarif", "junit"],
        default="text",
        help="Report format (md, text, json, html, pdf, sarif, or junit)",
    )
    parser.add_argument(
        "--redact",
        type=_redact_arg,
        default=set(),
        metavar="KINDS",
        help="Comma-separated report fields to redact before output "
        "(hosts, ips, users); default: none",
    )
    parser.add_argument(
        "--profile",
        type=str,
        default=None,
        help="Load scan profile from YAML file (allows test filtering)",
    )
    parser.add_argument(
        "--only-tests",
        type=str,
        default=None,
        help="Comma-separated test IDs to run exclusively "
        "(intersects --profile only_tests)",
    )
    parser.add_argument(
        "--skip-tests",
        type=str,
        default=None,
        help="Comma-separated test IDs to skip (adds to --profile skip_tests)",
    )
    parser.add_argument(
        "--ask-password",
        action="store_true",
        help="Prompt for SSH password (ignores positional password if set)",
    )
    parser.add_argument(
        "--key-file",
        type=str,
        default=None,
        help="SSH private key file for key auth (password then only used for sudo)",
    )
    parser.add_argument(
        "--jump-host",
        type=str,
        default="",
        help="Bastion host to tunnel through (empty = direct connection)",
    )
    parser.add_argument(
        "--jump-port",
        type=_tcp_port,
        default=22,
        help="Bastion SSH port 1-65535 (default: 22)",
    )
    parser.add_argument("--jump-user", type=str, default="", help="Bastion username")
    parser.add_argument(
        "--jump-password",
        type=str,
        default="",
        help="Bastion password (prefer key auth; use with --jump-key-file)",
    )
    parser.add_argument(
        "--jump-key-file", type=str, default="", help="Bastion private key file"
    )
    parser.add_argument(
        "--strict-host-key-checking",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Reject unknown SSH host keys instead of auto-adding them "
        "(MITM protection; requires pre-populated known_hosts; "
        "--no-strict-host-key-checking opts out for labs)",
    )
    parser.add_argument(
        "--enable-rootkit-scan",
        action="store_true",
        help="Enable rkhunter rootkit scan (if available on target)",
    )
    parser.add_argument(
        "--check-package-hygiene",
        action="store_true",
        help="Check for unused/orphaned packages and bloat",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Run the local web dashboard instead of a one-shot scan",
    )
    parser.add_argument(
        "--serve-host",
        type=str,
        default=os.environ.get("AUDITLESS_HOST", "127.0.0.1"),
        help="Dashboard bind address (env AUDITLESS_HOST; default: 127.0.0.1,"
        " keep loopback unless behind auth + TLS)",
    )
    parser.add_argument(
        "--serve-port",
        type=_tcp_port,
        default=_serve_port_default(),
        help="Dashboard port 1-65535 (env AUDITLESS_PORT; default: 8080)",
    )
    parser.add_argument(
        "--watch",
        type=_positive_seconds,
        default=None,
        metavar="SECONDS",
        help="Rescan every SECONDS and show a live terminal dashboard "
        "until interrupted (Ctrl-C)",
    )
    parser.add_argument(
        "--no-scheduler",
        action="store_true",
        help="Disable unattended scheduled scans while serving",
    )
    return parser


def _preflight_sudo(ssh: SSHSession, password: str) -> bool:
    """Verify sudo works before the scan (no password prompts mid-scan).

    All remote sudo invocations use ``sudo -S`` with stdin, so nothing
    can block on a TTY prompt; this probe only decides whether a given
    password actually elevates. Inconclusive probes (odd sessions in
    tests) assume success so checks degrade exactly as before.
    """
    if not password:
        return True
    try:
        from .checks import _run

        ret, _, _ = _run(ssh, "sudo -S true 2>/dev/null", password=password)
        return ret == 0
    except Exception:
        return True


def _open_session(
    args: argparse.Namespace, password: str, gateway: dict | None
) -> AbstractContextManager[SSHSession]:
    """Open the scan session, pooled when --reuse-session is passed."""
    if args.reuse_session:
        return pooled_session(
            hostname=args.hostname,
            username=args.username,
            password=password,
            port=args.port,
            timeout=args.timeout,
            strict_host_key_checking=args.strict_host_key_checking,
            key_path=args.key_file,
            gateway=gateway,
            retries=args.retries,
        )
    return SSHSession(
        hostname=args.hostname,
        username=args.username,
        password=password,
        port=args.port,
        timeout=args.timeout,
        strict_host_key_checking=args.strict_host_key_checking,
        key_path=args.key_file,
        gateway=gateway,
        retries=args.retries,
    )


def _strip_watch_args(argv: list[str]) -> list[str]:
    """Drop ``--watch``/``--format``/``--output`` for one watch child scan."""
    out: list[str] = []
    skip_next = False
    for token in argv:
        if skip_next:
            skip_next = False
            continue
        if token in ("--watch", "--format", "--output"):
            skip_next = True
            continue
        if token.startswith(("--watch=", "--format=", "--output=")):
            continue
        out.append(token)
    return out


def _render_watch_dashboard(
    report: dict[str, Any],
    previous: dict[str, Any] | None,
    cycle: int,
    interval: float,
    clear: bool = False,
) -> str:
    """Render one terminal dashboard frame from a JSON scan report."""
    from .executive import render_executive_summary

    history = [previous] if previous else []
    try:
        body = render_executive_summary(report, previous=history, fmt="text")
    except ValueError:
        body = render_executive_summary(report, fmt="text")
    lines = [
        f"AUDITLESS WATCH — cycle {cycle} — every {interval:g}s (Ctrl-C to stop)",
        body.rstrip("\n"),
        f"[next refresh in {interval:g}s]",
    ]
    frame = "\n".join(lines) + "\n"
    return "\033[2J\033[H" + frame if clear else frame


def _watch_loop(
    scan_once: Callable[[], dict[str, Any]],
    interval: float,
    *,
    clear: bool = False,
    sleep: Callable[[float], None] | None = None,
) -> int:
    """Run ``scan_once`` forever, rendering a dashboard until Ctrl-C."""
    sleeper = sleep or time.sleep
    previous: dict[str, Any] | None = None
    cycle = 0
    try:
        while True:
            cycle += 1
            try:
                report = scan_once()
            except Exception as exc:  # pylint: disable=broad-except
                prefix = "\033[2J\033[H" if clear else ""
                print(
                    f"{prefix}AUDITLESS WATCH — cycle {cycle} failed: {exc}\n"
                    f"[retrying in {interval:g}s; Ctrl-C to stop]"
                )
            else:
                print(
                    _render_watch_dashboard(
                        report, previous, cycle, interval, clear=clear
                    )
                )
                previous = report
            sleeper(interval)
    except KeyboardInterrupt:
        print("\nwatch stopped")
        return 0


def _watch_mode(raw: list[str], args: argparse.Namespace, password: str) -> int:
    """Rescan on an interval through the normal pipeline (item 118)."""
    import contextlib
    import io
    import json
    import tempfile

    scan_argv = _strip_watch_args(raw)

    def _scan_once() -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="auditless-watch-") as tmp:
            out = Path(tmp) / "report.json"
            buf = io.StringIO()
            child = scan_argv + ["--format", "json", "--output", str(out)]
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                    code = main(child, _watch_password=password)
            except SystemExit as exc:
                detail = buf.getvalue().strip()
                raise RuntimeError(detail or f"scan failed (exit {exc.code})") from exc
            if not out.exists():
                detail = buf.getvalue().strip()
                raise RuntimeError(detail or f"scan failed (exit {code})")
            text = out.read_text(encoding="utf-8")
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
            payload = json.loads(text)
            if not isinstance(payload, dict):
                raise RuntimeError("scan report was not a JSON object")
            return payload

    return _watch_loop(_scan_once, args.watch, clear=sys.stdout.isatty())


def main(argv: list[str] | None = None, *, _watch_password: str | None = None) -> int:
    """Execute the security scan orchestration from CLI arguments.

    Args:
        argv: Command-line arguments (defaults to sys.argv[1:] if None)
        _watch_password: Internal resolved password reused by watch cycles.

    Returns:
        Exit code (0 for success, 1 for errors)
    """
    raw = argv if argv is not None else sys.argv[1:]
    if len(raw) >= 2 and raw[0] == "profile" and raw[1] in ("lint", "-h", "--help"):
        return _profile_cli(list(raw[1:]))
    if raw and raw[0] == "compliance":
        return _compliance_cli(list(raw[1:]))
    if raw and raw[0] == "completions":
        return _completions_cli(list(raw[1:]))
    if raw and raw[0] == "checks":
        return _checks_cli(list(raw[1:]))
    if (
        raw
        and raw[0] == "fix"
        and (len(raw) == 1 or raw[1] in ("list", "export", "-h", "--help"))
    ):
        return _fix_cli(list(raw[1:]))
    if raw and raw[0] == "summary":
        return _summary_cli(list(raw[1:]))
    if raw and raw[0] == "sbom":
        return _sbom_cli(list(raw[1:]))
    if raw and raw[0] == "new-check":
        return _new_check_cli(list(raw[1:]))
    if raw and raw[0] == "report":
        return _report_cli(list(raw[1:]))
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.serve:
        if args.watch is not None:
            parser.error("--watch cannot be combined with --serve")
        if parse_port(args.serve_port) is None:
            parser.error(
                f"Invalid port: {args.serve_port} "
                "(must be an integer from 1 to 65535)"
            )
            return 2
        from .dashboard import serve_forever

        serve_forever(args.serve_host, args.serve_port, not args.no_scheduler)
        return 0

    if not args.hostname or not args.username:
        parser.error("hostname and username are required (or use --serve)")
    if args.password is None and not args.key_file:
        parser.error("password is required (or use --key-file / --serve)")
    try:
        ports = parse_ports(args.scan_ports)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
        return 2

    password = args.password or ""
    if _watch_password is not None:
        password = _watch_password
    elif args.ask_password or password == "-":
        password = getpass.getpass("SSH password: ")
    elif password or args.jump_password:
        print(
            "Warning: password passed on the command line is visible in "
            "process listings and shell history; prefer '--ask-password'.",
            file=sys.stderr,
        )

    if args.watch is not None:
        return _watch_mode(raw, args, password)

    # Load profile if specified
    profile = None
    if args.profile and HAS_CONFIG:
        try:
            profile = load_profile(args.profile)
            print(f"Loaded scan profile from {args.profile}")
        except (FileNotFoundError, ValueError) as exc:
            print(f"Warning: Failed to load profile {args.profile}: {exc}")
        except Exception as exc:  # pylint: disable=broad-except
            # PyYAML raises YAMLError (not ValueError) for malformed files.
            if not _is_yaml_error(exc):
                raise
            print(f"Warning: Failed to load profile {args.profile}: {exc}")

    # CLI test filters layer over the profile (or stand alone without one)
    if HAS_CONFIG and (args.only_tests or args.skip_tests):
        profile = merge_cli_test_filters(
            profile,
            parse_test_id_list(args.only_tests),
            parse_test_id_list(args.skip_tests),
        )

    # Apply the FIM database-age threshold from the profile (default 90 days)
    set_fim_max_age_days(profile.fim_max_age_days if profile else None)
    # Apply the TLS certificate expiry warning threshold (default 30 days)
    set_tls_cert_warn_days(profile.tls_cert_warn_days if profile else None)

    # Apply per-command timeout for all SSH execs
    set_command_timeout(args.command_timeout)

    # Cap retained output bytes per command (fleet memory discipline)
    set_max_output_bytes(args.max_output_bytes)

    # Reset command cache for fresh scan results
    from .checks import (
        disable_command_cache,
        enable_command_cache,
        is_command_cache_enabled,
        reset_command_cache,
    )

    reset_command_cache()
    cache_was_enabled = is_command_cache_enabled()
    if args.no_cache:
        disable_command_cache()

    try:
        gateway = None
        if args.jump_host:
            gateway = {
                "hostname": args.jump_host,
                "port": args.jump_port,
                "username": args.jump_user,
                "password": args.jump_password,
                "key_path": args.jump_key_file or "",
            }
        with _open_session(args, password, gateway) as ssh:
            if password and not _preflight_sudo(ssh, password):
                parser.error(
                    f"sudo authentication failed for user '{args.username}': "
                    "wrong password or no sudo rights. Re-run with the "
                    "correct password (--ask-password), or omit the password "
                    "for an unprivileged assessment."
                )
            system_info = gather_system_info(ssh)
            scan_start = time.monotonic()
            deadline = args.deadline if args.deadline and args.deadline > 0 else None

            def _expired() -> bool:
                return (
                    deadline is not None and (time.monotonic() - scan_start) >= deadline
                )

            def _run_core() -> list[CheckResult]:
                if args.jobs > 1:
                    return run_all_checks_parallel(
                        ssh,
                        password,
                        max_workers=args.jobs,
                        check_timeout=args.check_timeout,
                    )
                return run_all_checks(ssh, password)

            suites: list[tuple[str, Callable[[], list[CheckResult]]]] = [
                ("core", _run_core),
                ("database", lambda: run_all_database_checks(ssh, password)),
                ("audit", lambda: run_all_audit_checks(ssh, password)),
                (
                    "filesystem",
                    lambda: run_all_filesystem_checks(ssh, password),
                ),
                (
                    "packages",
                    lambda: run_all_package_management_checks(ssh, password),
                ),
                (
                    "container",
                    lambda: run_all_container_checks(ssh, args.command_timeout),
                ),
                ("webserver", lambda: run_all_webserver_checks(ssh, password)),
                ("tls", lambda: run_all_tls_checks(ssh, password)),
                ("dns", lambda: run_all_dns_checks(ssh, password)),
            ]
            check_results: list[CheckResult] = []
            truncated = False
            completed: list[str] = []
            for label, run_suite in suites:
                if _expired():
                    truncated = True
                    break
                check_results.extend(run_suite())
                completed.append(label)
            if truncated:
                done = ", ".join(completed) if completed else "none"
                check_results.append(
                    CheckResult(
                        category="Scan",
                        item="Scan deadline exceeded",
                        status="unknown",
                        details=(
                            "Partial report: the global scan deadline "
                            f"({deadline:g}s) expired; phases completed: "
                            f"{done}."
                        ),
                        recommendation=(
                            "Re-run with a higher --deadline, or narrower "
                            "scope via --profile/--scan-ports."
                        ),
                        test_id="",
                    )
                )

            if _expired():
                truncated = True
                detailed_security = None
            else:
                detailed_security = DetailedSecurityInfo(
                    suid_binaries=gather_suid_binaries(ssh),
                    root_logins=gather_root_logins(ssh),
                    successful_ssh_logins=gather_successful_ssh_logins(ssh, password),
                    failed_ssh_logins=gather_failed_ssh_logins(ssh, password),
                    top_processes=gather_top_processes(ssh),
                    disk_usage_dirs=gather_disk_usage_dirs(ssh, password),
                    available_updates=gather_available_updates(ssh, password),
                    firewall_rules=gather_firewall_rules(ssh, password),
                    sshd_config_check=gather_sshd_config_check(ssh, password),
                    failed_systemd_units=gather_failed_systemd_units(ssh),
                    sudoers_info=gather_sudoers_info(ssh, password),
                    critical_file_permissions=gather_critical_file_permissions(ssh),
                    rootkit_scan=(
                        gather_rkhunter_scan(ssh, password)
                        if args.enable_rootkit_scan
                        else None
                    ),
                    unused_packages=(
                        gather_unused_packages(ssh, password)
                        if args.check_package_hygiene
                        else None
                    ),
                )
    except Exception as exc:  # pylint: disable=broad-except
        parser.error(f"SSH failed: {exc}")
        return 2
    finally:
        if cache_was_enabled:
            enable_command_cache()

    port_results = scan_ports(args.hostname, ports)

    # Filter checks if profile provided
    if profile and HAS_CONFIG:
        check_results = [
            c
            for c in check_results
            if not should_skip_test(c.test_id, c.category, profile)
        ]

    report = ""
    pdf_bytes: bytes | None = None
    if args.format == "pdf":
        payload = build_report_json(
            system_info, check_results, port_results, detailed_security
        )
        if args.redact:
            payload = _redact_payload(payload, args.redact, system_info.hostname)
        pdf_bytes = render_pdf_report(payload)
    elif args.format == "text":
        report = render_report_text(
            system_info, check_results, port_results, detailed_security
        )
    elif args.format == "json":
        report = render_report_json(
            system_info, check_results, port_results, detailed_security
        )
    elif args.format == "html":
        payload = build_report_json(
            system_info, check_results, port_results, detailed_security
        )
        report = render_html_report(payload)
    elif args.format in ("sarif", "junit"):
        payload = build_report_json(
            system_info, check_results, port_results, detailed_security
        )
        report = (
            render_sarif(payload) if args.format == "sarif" else render_junit(payload)
        )
    else:
        report = render_report(
            system_info, check_results, port_results, detailed_security
        )

    if args.redact and pdf_bytes is None:
        report = redact_report(report, args.redact, hostnames=[system_info.hostname])

    if args.output:
        if pdf_bytes is not None:
            Path(args.output).write_bytes(pdf_bytes)
        else:
            Path(args.output).write_text(report, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        if pdf_bytes is not None:
            sys.stdout.buffer.write(pdf_bytes)
            sys.stdout.buffer.flush()
        else:
            # Print to stdout with UTF-8 encoding to handle Unicode characters
            stdout: Any = sys.stdout
            stdout.reconfigure(encoding="utf-8")
            print(report)

    fail_statuses = _policy_statuses(
        fail_on_fail=args.fail_on_fail,
        fail_on_warn=args.fail_on_warn,
        fail_on_unknown=args.fail_on_unknown,
    )
    matched = [check for check in check_results if check.status in fail_statuses]
    if matched:
        counts = Counter(check.status for check in matched)
        summary = ", ".join(
            f"{status}={counts[status]}"
            for status in ("fail", "warn", "unknown")
            if counts[status]
        )
        print(
            f"scan policy: {len(matched)} finding(s) ({summary}) "
            "matched --fail-on-*; exiting 1",
            file=sys.stderr,
        )
        return 1
    return 0


def _completions_cli(args: list[str]) -> int:
    """Handle `auditless completions SHELL` (returns the exit code)."""
    from .completions import SHELLS, render_completion

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless completions SHELL")
        print()
        print("Print shell completion code for SHELL: " + ", ".join(SHELLS) + ".")
        print()
        print("Install examples:")
        print(
            "  bash: auditless completions bash > "
            "~/.local/share/bash-completion/completions/auditless"
        )
        print("  zsh:  auditless completions zsh > ~/.zsh/completions/_auditless")
        print(
            "  fish: auditless completions fish > "
            "~/.config/fish/completions/auditless.fish"
        )
        return 0
    if len(args) != 1 or args[0] not in SHELLS:
        print(
            f"usage: auditless completions {{{','.join(SHELLS)}}}",
            file=sys.stderr,
        )
        return 2
    print(render_completion(args[0], build_parser()))
    return 0


def _checks_cli(args: list[str]) -> int:
    """Handle `auditless checks list|show` (returns the exit code)."""
    import json

    from .check_catalog import (
        SEVERITIES,
        catalog_as_dicts,
        filter_catalog,
        render_text,
    )

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless checks <list|show> [options]")
        print()
        print("Inspect the built-in checks and their metadata. Offline.")
        print()
        print(
            "  auditless checks list [--format text|json] "
            "[--category CATEGORY] [--severity SEV]"
        )
        print("      List checks with test ID, severity, category and fixes.")
        print("  auditless checks show TEST-ID")
        print("      Show one check's description, verdict and remediation links.")
        return 0
    if args[0] == "show":
        return _checks_show_cli(args[1:])
    if args[0] != "list":
        print("usage: auditless checks <list|show> [options]", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        prog="auditless checks list",
        description="List the built-in checks and their metadata.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--category",
        metavar="CATEGORY",
        help="only list checks in this category (case-insensitive)",
    )
    parser.add_argument(
        "--severity",
        type=str.lower,
        choices=SEVERITIES,
        metavar="SEV",
        help="only list checks with this strongest verdict (fail, warn, info)",
    )
    try:
        opts = parser.parse_args(args[1:])
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    entries = filter_catalog(category=opts.category, severity=opts.severity)
    if opts.format == "json":
        print(json.dumps(catalog_as_dicts(entries), indent=2))
    else:
        print(render_text(entries))
    return 0


def _checks_show_cli(args: list[str]) -> int:
    """Handle `auditless checks show TEST-ID` (returns the exit code)."""
    from .check_catalog import find_checks, render_detail

    parser = argparse.ArgumentParser(
        prog="auditless checks show",
        description="Show one built-in check's metadata and remediation links.",
    )
    parser.add_argument("test_id", metavar="TEST-ID", help="canonical check test ID")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    entries = find_checks(opts.test_id)
    if not entries:
        print(
            f"unknown test id: {opts.test_id} "
            "(run 'auditless checks list' to see known IDs)",
            file=sys.stderr,
        )
        return 2
    print(render_detail(entries))
    return 0


def _fix_list_cli(args: list[str]) -> int:
    """Handle `auditless fix list` (returns the exit code)."""
    import json

    from .remediations import fix_catalog_as_dicts, render_fix_catalog_text

    parser = argparse.ArgumentParser(
        prog="auditless fix list",
        description="List the remediation catalog and its metadata.",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if opts.format == "json":
        print(json.dumps(fix_catalog_as_dicts(), indent=2))
    else:
        print(render_fix_catalog_text())
    return 0


def _fix_cli(args: list[str]) -> int:
    """Handle `auditless fix list|export` (returns the exit code)."""
    from .remediations import EXPORT_FORMATS, REMEDIATIONS, render_fix_export

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless fix <list|export> [options]")
        print()
        print("Inspect or export reviewable remediation scripts. Offline.")
        print()
        print("  auditless fix list [--format text|json]")
        print("      List every fix with risk, services, test IDs and preconditions.")
        print(
            "  auditless fix export [--format sh|ansible|puppet|chef] "
            "[--id ID] [--output PATH]"
        )
        print("      Export scripts for air-gapped hosts or config management.")
        print()
        print("  --format FORMAT  sh (default), ansible, puppet or chef; config")
        print("                   formats run as root and refuse dangerous fixes")
        print(
            "  --id ID          Export one fix by catalog id "
            "(repeatable/comma-separated)"
        )
        print("  --output PATH    Write the script to PATH instead of stdout")
        return 0
    if args[0] == "list":
        return _fix_list_cli(args[1:])
    if args[0] != "export":
        print("usage: auditless fix <list|export> [options]", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        prog="auditless fix export",
        description="Export remediation fixes as shell or config management.",
    )
    parser.add_argument(
        "--format",
        default="sh",
        choices=list(EXPORT_FORMATS),
    )
    parser.add_argument(
        "--id",
        action="append",
        default=[],
        dest="ids",
        metavar="ID",
        help="catalog id to export (repeatable or comma-separated)",
    )
    parser.add_argument("--output", default=None, help="write to PATH")
    try:
        opts = parser.parse_args(args[1:])
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    requested = [part for value in opts.ids for part in value.split(",") if part]
    catalog = {entry.id: entry for entry in REMEDIATIONS}
    unknown = sorted({entry_id for entry_id in requested if entry_id not in catalog})
    if unknown:
        print(
            f"unknown remediation id: {', '.join(unknown)} "
            f"(known: {', '.join(sorted(catalog))})",
            file=sys.stderr,
        )
        return 2

    selected = [catalog[entry_id] for entry_id in requested] if requested else None
    try:
        text = render_fix_export(selected, opts.format)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
        count = len(selected) if selected is not None else len(REMEDIATIONS)
        print(f"Wrote {count} fix(es) to {opts.output}")
    else:
        print(text, end="")
    return 0


def _summary_cli(args: list[str]) -> int:
    """Handle `auditless summary REPORT.json` (returns the exit code)."""
    from .executive import load_report, render_executive_summary

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless summary REPORT.json [options]")
        print()
        print("Render a one-page executive summary from archived JSON reports.")
        print()
        print("  --previous PATH  Older report for delta/trend (repeatable;")
        print("                   pass oldest first, same hostname required)")
        print("  --format FORMAT  md (default), text or json")
        print("  --output PATH    Write the summary to PATH instead of stdout")
        print()
        print("REPORT.json may be '-' to read the current report from stdin.")
        return 0

    parser = argparse.ArgumentParser(
        prog="auditless summary",
        description="Render a one-page executive summary from JSON reports.",
    )
    parser.add_argument("report", help="current JSON report ('-' for stdin)")
    parser.add_argument(
        "--previous",
        action="append",
        default=[],
        metavar="PATH",
        help="older JSON report for delta/trend (repeatable, oldest first)",
    )
    parser.add_argument("--format", choices=["md", "text", "json"], default="md")
    parser.add_argument("--output", default=None, help="write to PATH")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        report = load_report(opts.report)
        previous = [load_report(path) for path in opts.previous]
        text = render_executive_summary(report, previous=previous, fmt=opts.format)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
        print(f"Executive summary written to {opts.output}")
    else:
        print(text, end="")
    return 0


def _report_cli(args: list[str]) -> int:
    """Handle `auditless report verify REPORT.json` (returns the exit code)."""
    from .executive import load_report
    from .report_verify import verify_report

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless report verify REPORT.json [options]")
        print()
        print("Validate an archived JSON report before ingest or archival.")
        print("Checks the schema version, required sections and check results.")
        print("Exit 0 when valid, 1 when problems are found, 2 on misuse.")
        print()
        print("REPORT.json may be '-' to read the report from stdin.")
        return 0
    if args[0] != "verify":
        print("usage: auditless report verify REPORT.json", file=sys.stderr)
        return 2

    parser = argparse.ArgumentParser(
        prog="auditless report verify",
        description="Validate an Auditless JSON report.",
    )
    parser.add_argument("report", help="JSON report path ('-' for stdin)")
    try:
        opts = parser.parse_args(args[1:])
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        data = load_report(opts.report)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    errors = verify_report(data)
    if errors:
        print(f"error: {opts.report}: {len(errors)} problem(s)", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    scan_info = data["scan_info"]
    checks = data["checks"]
    print(
        f"report OK: {opts.report} "
        f"(schema {scan_info['schema_version']}, {len(checks)} checks)"
    )
    return 0


def _sbom_cli(args: list[str]) -> int:
    """Handle `auditless sbom` (returns the exit code)."""
    from .sbom import (
        collect_installed_components,
        render_cyclonedx,
        render_spdx,
    )

    if args and args[0] in ("-h", "--help"):
        print("usage: auditless sbom [--format cyclonedx|spdx] [--output PATH]")
        print()
        print("Emit a dependency SBOM for the installed Auditless package.")
        print("It is generated offline from package metadata, sorted for")
        print("determinism, and never contacts a registry.")
        print()
        print("  --format FORMAT  cyclonedx (default, v1.5) or spdx (v2.3)")
        print("  --output PATH    Write the document to PATH instead of stdout")
        return 0

    parser = argparse.ArgumentParser(
        prog="auditless sbom",
        description="Emit a CycloneDX or SPDX SBOM for Auditless.",
    )
    parser.add_argument(
        "--format",
        choices=["cyclonedx", "spdx"],
        default="cyclonedx",
        help="SBOM format (cyclonedx v1.5 or spdx v2.3)",
    )
    parser.add_argument("--output", default=None, help="write to PATH")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    components = collect_installed_components()
    if opts.format == "spdx":
        text = render_spdx(components)
    else:
        text = render_cyclonedx(components)
    if opts.output:
        Path(opts.output).write_text(text, encoding="utf-8")
        print(f"Wrote {len(components)} components to {opts.output}")
    else:
        print(text, end="")
    return 0


def _new_check_cli(args: list[str]) -> int:
    """Handle `auditless new-check NAME --test-id ID` (returns exit code)."""
    from .check_authoring import build_scaffold, render_scaffold

    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless new-check NAME --test-id ID [options]")
        print()
        print("Print a copy-paste scaffold for a new security check:")
        print("function, test-ID registry entry, thunk wiring, compliance")
        print("stance, and offline unit tests. See docs/CHECK_AUTHORING.md.")
        print()
        print("  --test-id ID    New Lynis-style ID, e.g. AUTH-9328 (required)")
        print("  --title TITLE   Human-readable finding title")
        print("  --category CAT  Report category (default: Custom)")
        print("  --output PATH   Write the scaffold to PATH instead of stdout")
        print("  --force         Overwrite an existing --output file")
        return 0

    parser = argparse.ArgumentParser(
        prog="auditless new-check",
        description="Generate the scaffold for a new security check.",
    )
    parser.add_argument("name", help="function name, e.g. disk_usage or check_foo")
    parser.add_argument("--test-id", required=True, dest="test_id")
    parser.add_argument("--title", default=None)
    parser.add_argument("--category", default="Custom")
    parser.add_argument("--output", default=None, help="write to PATH")
    parser.add_argument("--force", action="store_true", help="overwrite --output")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        scaffold = build_scaffold(
            opts.name, opts.test_id, title=opts.title, category=opts.category
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    text = render_scaffold(scaffold)
    if opts.output:
        path = Path(opts.output)
        if path.exists() and not opts.force:
            print(
                f"error: {opts.output} already exists (use --force to overwrite)",
                file=sys.stderr,
            )
            return 1
        path.write_text(text, encoding="utf-8")
        print(f"Wrote check scaffold to {opts.output}")
    else:
        print(text, end="")
    return 0


def _profile_cli(args: list[str]) -> int:
    """Handle `auditless profile lint FILE` (returns the exit code)."""
    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless profile lint PROFILE.YAML")
        print()
        print("Validate a scan profile: unknown settings, value types,")
        print("and unknown test IDs (with suggestions). Exit 0 when clean,")
        print("1 when problems are found, 2 on misuse.")
        return 0
    if len(args) != 2 or args[0] != "lint":
        print("usage: auditless profile lint PROFILE.YAML", file=sys.stderr)
        return 2
    if not HAS_CONFIG:
        print("profile support requires PyYAML (pip install pyyaml)", file=sys.stderr)
        return 2
    from .config import lint_profile_file

    errors, warns = lint_profile_file(args[1])
    for warning in warns:
        print(f"warning: {warning}")
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"profile OK: {args[1]}")
    return 0


def _compliance_cli(args: list[str]) -> int:
    """Handle ``auditless compliance lint|attestation`` (exit code)."""
    if not args or args[0] in ("-h", "--help"):
        print("usage: auditless compliance lint FRAMEWORK.yaml")
        print("usage: auditless compliance attestation REPORT.json [options]")
        print()
        print("Validate a custom compliance framework YAML file offline, or")
        print("build an auditor-ready compliance PDF attestation pack from an")
        print("archived JSON report (scope, method, versions and hashes).")
        print("Exit 0 when clean, 1 when problems are found, 2 on misuse.")
        return 0
    if args[0] == "attestation":
        return _compliance_attestation_cli(args[1:])
    if args[0] != "lint":
        print("usage: auditless compliance lint FRAMEWORK.yaml", file=sys.stderr)
        print(
            "usage: auditless compliance attestation REPORT.json [options]",
            file=sys.stderr,
        )
        return 2
    return _compliance_lint_cli(args[1:])


def _compliance_lint_cli(args: list[str]) -> int:
    """Handle `auditless compliance lint FRAMEWORK.yaml` (exit code)."""
    from . import compliance_authoring

    parser = argparse.ArgumentParser(
        prog="auditless compliance lint",
        description="Validate a custom compliance framework YAML file.",
    )
    parser.add_argument("framework", help="custom framework YAML path")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if not compliance_authoring.YAML_AVAILABLE:
        print(
            "compliance lint requires PyYAML (pip install pyyaml)",
            file=sys.stderr,
        )
        return 2

    errors, warns = compliance_authoring.lint_framework_file(opts.framework)
    for warning in warns:
        print(f"warning: {warning}")
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"compliance framework OK: {opts.framework}")
    return 0


def _compliance_attestation_cli(args: list[str]) -> int:
    """Handle `auditless compliance attestation REPORT.json` (exit code)."""
    import json

    from . import compliance_attestation
    from .executive import load_report

    parser = argparse.ArgumentParser(
        prog="auditless compliance attestation",
        description=(
            "Build an offline auditor-ready compliance attestation pack "
            "from an archived JSON report."
        ),
    )
    parser.add_argument("report", help="JSON report path ('-' for stdin)")
    parser.add_argument(
        "--framework",
        default="auto",
        help="framework id, pinned id@version ref, or auto (default: auto)",
    )
    parser.add_argument(
        "--format",
        choices=["pdf", "json"],
        default="pdf",
        help="output format (default: pdf)",
    )
    parser.add_argument(
        "--redact",
        default=None,
        metavar="KINDS",
        help="comma-separated fields to redact (hosts, ips, users)",
    )
    parser.add_argument("--output", default=None, help="write to PATH")
    try:
        opts = parser.parse_args(args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    pdf_bytes: bytes | None = None
    try:
        kinds = parse_redact_kinds(opts.redact)
        report = load_report(opts.report)
        if opts.format == "json":
            payload = compliance_attestation.build_attestation(
                report, opts.framework, kinds
            )
            text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        else:
            pdf_bytes = compliance_attestation.render_attestation_pdf(
                report, opts.framework, kinds
            )
            text = ""
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if opts.output:
        if pdf_bytes is not None:
            Path(opts.output).write_bytes(pdf_bytes)
        else:
            Path(opts.output).write_text(text, encoding="utf-8")
        print(f"Compliance attestation written to {opts.output}")
    elif pdf_bytes is not None:
        sys.stdout.buffer.write(pdf_bytes)
        sys.stdout.buffer.flush()
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())

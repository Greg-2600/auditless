"""Offline bounds checks for every port input (roadmap 172)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from auditless.client import ApiError
from auditless.dashboard import (
    HostCreate,
    HostUpdate,
    RangeScanRequest,
    ScanRequest,
)
from auditless.scanner import parse_port

_BAD_PORTS = (0, -1, 65536, 70000, "nope", "1.5", 1.5, True)
_BAD_LISTS = ("0", "-1", "65536", "70000", "nope", "1.5", "80,70000", "1,nope")


def test_parse_port_accepts_only_integers_in_range() -> None:
    """The shared helper keeps 1 and 65535 and drops everything else."""
    assert parse_port(1) == 1
    assert parse_port(65535) == 65535
    assert parse_port(" 22 ") == 22
    for value in (*_BAD_PORTS, None, False, "", "  "):
        assert parse_port(value) is None


@pytest.mark.parametrize("raw", _BAD_PORTS)
@pytest.mark.parametrize(
    ("model", "field", "base"),
    [
        (HostCreate, "port", {"name": "n", "hostname": "h", "username": "u"}),
        (HostCreate, "jump_port", {"name": "n", "hostname": "h", "username": "u"}),
        (HostUpdate, "port", {}),
        (HostUpdate, "jump_port", {}),
        (ScanRequest, "port", {}),
        (RangeScanRequest, "port", {"network": "192.0.2.1"}),
    ],
)
def test_api_models_reject_out_of_range_ports(model, field, base, raw) -> None:
    """Host and scan models refuse ports outside 1..65535."""
    with pytest.raises(ValidationError):
        model(**base, **{field: raw})


@pytest.mark.parametrize("value", (1, 65535, 22))
def test_api_models_accept_boundary_ports(value: int) -> None:
    """1 and 65535 are valid on every port field."""
    host = HostCreate(name="n", hostname="h", username="u", port=value, jump_port=value)
    assert (host.port, host.jump_port) == (value, value)
    updated = HostUpdate(port=value, jump_port=value)
    assert (updated.port, updated.jump_port) == (value, value)
    assert HostUpdate().port is None
    assert ScanRequest(port=value).port == value
    scan = RangeScanRequest(network="192.0.2.1", port=value)
    assert scan.port == value


@pytest.mark.parametrize("raw", _BAD_LISTS)
def test_scan_requests_reject_bad_port_lists(raw: str) -> None:
    """Comma-separated scan targets use the same port range."""
    with pytest.raises(ValidationError):
        ScanRequest(scan_ports=raw)
    with pytest.raises(ValidationError):
        RangeScanRequest(network="192.0.2.1", scan_ports=raw)


def test_scan_requests_accept_boundary_port_lists() -> None:
    """An empty list keeps the common-port default; bounds are kept."""
    assert ScanRequest(scan_ports="").scan_ports == ""
    assert ScanRequest(scan_ports="1,65535").scan_ports == "1,65535"
    ranged = RangeScanRequest(network="192.0.2.1", scan_ports="1, 65535")
    assert ranged.scan_ports == "1, 65535"


@pytest.mark.parametrize("flag", ("--port", "--jump-port", "--serve-port"))
@pytest.mark.parametrize("raw", ("0", "-1", "65536", "70000", "nope", "1.5"))
def test_cli_port_flags_reject_out_of_range(
    capsys: pytest.CaptureFixture[str], flag: str, raw: str
) -> None:
    """SSH, jump and dashboard flags refuse ports outside 1..65535."""
    from auditless.cli import build_parser

    with pytest.raises(SystemExit) as exc_info:
        build_parser().parse_args([flag, raw])
    assert exc_info.value.code == 2
    assert "1 to 65535" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ("--port", "--jump-port", "--serve-port"))
@pytest.mark.parametrize("raw", ("1", "65535"))
def test_cli_port_flags_accept_boundaries(flag: str, raw: str) -> None:
    """Flag parsers keep the inclusive TCP bounds."""
    from auditless.cli import build_parser

    dest = flag.lstrip("-").replace("-", "_")
    args = build_parser().parse_args([flag, raw])
    assert getattr(args, dest) == int(raw)


def test_scan_ports_flag_rejects_out_of_range(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``--scan-ports`` exits 2 instead of scanning a wrapped port."""
    from auditless.cli import main

    for raw in ("0", "-1", "65536", "70000", "nope", "80,70000"):
        with pytest.raises(SystemExit) as exc_info:
            main(["h", "u", "pw", "--scan-ports", raw])
        assert exc_info.value.code == 2
        assert "1 to 65535" in capsys.readouterr().err


def test_serve_rejects_unusable_env_port(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """AUDITLESS_PORT outside 1..65535 cannot start the dashboard."""
    from auditless import cli

    called: dict[str, int] = {}
    monkeypatch.setattr(
        "auditless.dashboard.serve_forever",
        lambda host, port, scheduler=True: called.update(port=port),
    )
    for raw in ("0", "-1", "65536", "70000", "nope"):
        monkeypatch.setenv("AUDITLESS_PORT", raw)
        with pytest.raises(SystemExit) as exc_info:
            cli.main(["--serve"])
        assert exc_info.value.code == 2
        assert "1 to 65535" in capsys.readouterr().err
    monkeypatch.setenv("AUDITLESS_PORT", "70000")
    assert cli.main(["--serve", "--serve-port", "1"]) == 0
    assert called["port"] == 1
    assert cli.main(["--serve", "--serve-port", "65535"]) == 0
    assert called["port"] == 65535


def test_api_rejects_out_of_range_ports(client) -> None:
    """HTTP create, update and scan routes return 422 for a bad port."""
    for port in (0, -1, 65536, 70000):
        with pytest.raises(ApiError) as exc_info:
            client.create_host("n", "10.0.0.1", "u", port=port)
        assert exc_info.value.status == 422
        with pytest.raises(ApiError) as exc_info:
            client.create_host("n", "10.0.0.1", "u", jump_port=port)
        assert exc_info.value.status == 422
        with pytest.raises(ApiError) as exc_info:
            client.start_scan(hostname="h", username="u", password="p", port=port)
        assert exc_info.value.status == 422
        with pytest.raises(ApiError) as exc_info:
            client.range_scan("192.0.2.1", "u", "p", port=port)
        assert exc_info.value.status == 422
    with pytest.raises(ApiError) as exc_info:
        client.create_host("n", "10.0.0.1", "u", port="nope")
    assert exc_info.value.status == 422
    with pytest.raises(ApiError) as exc_info:
        client.start_scan(
            hostname="h", username="u", password="p", scan_ports="80,70000"
        )
    assert exc_info.value.status == 422
    with pytest.raises(ApiError) as exc_info:
        client.range_scan("192.0.2.1", "u", "p", scan_ports="nope")
    assert exc_info.value.status == 422

    host = client.create_host("edge", "10.0.0.8", "u", port=1, jump_port=1)
    assert (host["port"], host["jump_port"]) == (1, 1)
    updated = client.update_host(host["id"], port=65535, jump_port=65535)
    assert (updated["port"], updated["jump_port"]) == (65535, 65535)
    for field, value in (("port", 0), ("jump_port", 70000), ("port", "nope")):
        with pytest.raises(ApiError) as exc_info:
            client.update_host(host["id"], **{field: value})
        assert exc_info.value.status == 422
    kept = client.get_host(host["id"])
    assert (kept["port"], kept["jump_port"]) == (65535, 65535)

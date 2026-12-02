"""Tests for the bare-metal ops examples (systemd unit and logrotate)."""

import pathlib

OPS = pathlib.Path(__file__).resolve().parent.parent / "ops"


def _unit() -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current = ""
    for raw in (OPS / "auditless.service").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections[current] = {}
            continue
        key, _, value = line.partition("=")
        sections[current][key.strip()] = value.strip()
    return sections


def test_systemd_unit_runs_serve_loop_as_service_user() -> None:
    unit = _unit()
    assert {"Unit", "Service", "Install"} <= set(unit)
    service = unit["Service"]
    assert service["ExecStart"].endswith("-m auditless --serve")
    assert service["User"] == "auditless"
    assert service["Group"] == "auditless"
    assert service["Environment"] == "AUDITLESS_DATA_DIR=/var/lib/auditless"
    assert service["StateDirectory"] == "auditless"
    assert service["LogsDirectory"] == "auditless"
    assert service["Restart"] == "on-failure"
    assert unit["Install"]["WantedBy"] == "multi-user.target"


def test_systemd_unit_applies_hardening() -> None:
    service = _unit()["Service"]
    assert service["NoNewPrivileges"] == "true"
    assert service["PrivateTmp"] == "true"
    assert service["ProtectSystem"] == "strict"
    assert service["ProtectHome"] == "true"
    assert service["ReadWritePaths"] == "/var/lib/auditless"


def test_systemd_unit_does_not_embed_secrets() -> None:
    text = (OPS / "auditless.service").read_text(encoding="utf-8")
    assert "AUDITLESS_TOKEN=" not in text
    assert "AUDITLESS_MASTER_KEY=" not in text
    assert "AUDITLESS_WEBHOOK_SECRET=" not in text
    assert "EnvironmentFile=-/etc/auditless/auditless.env" in text


def test_logrotate_example_rotates_service_log() -> None:
    text = (OPS / "auditless.logrotate").read_text(encoding="utf-8")
    assert text.startswith("/var/log/auditless/auditless.log {")
    for directive in (
        "weekly",
        "rotate 8",
        "missingok",
        "notifempty",
        "compress",
        "delaycompress",
        "copytruncate",
        "su auditless auditless",
    ):
        assert directive in text

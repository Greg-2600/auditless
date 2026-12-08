"""Compose host bind lock (issue #220).

The published port must default to host loopback so `docker compose up`
never exposes the dashboard to the LAN unless AUDITLESS_BIND is set
explicitly.
"""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.yml"
EXPECTED_PORTS = "${AUDITLESS_BIND:-127.0.0.1}:${AUDITLESS_PORT:-8080}:8080"


def test_published_port_defaults_to_loopback() -> None:
    """The published host bind is configurable and defaults to 127.0.0.1."""
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    ports = compose["services"]["auditless"]["ports"]
    assert ports == [EXPECTED_PORTS]
    assert EXPECTED_PORTS.startswith("${AUDITLESS_BIND:-127.0.0.1}:")

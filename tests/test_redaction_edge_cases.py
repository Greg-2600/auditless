"""Edge-case tests for report redaction (issue #306)."""

from __future__ import annotations

import pytest

from auditless.redaction import IP_PLACEHOLDER, parse_redact_kinds, redact_report


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("peer ::ffff:192.0.2.128 seen", f"peer {IP_PLACEHOLDER} seen"),
        ("range 10.0.0.0/24 scanned", f"range {IP_PLACEHOLDER}/24 scanned"),
        ("https://[2001:db8::1]:443/x", f"https://[{IP_PLACEHOLDER}]:443/x"),
        ("(192.0.2.1), next", f"({IP_PLACEHOLDER}), next"),
        (
            "from 192.0.2.1 to 198.51.100.2",
            f"from {IP_PLACEHOLDER} to {IP_PLACEHOLDER}",
        ),
    ],
)
def test_redact_ips_edge_cases(text: str, expected: str) -> None:
    assert redact_report(text, {"ips"}) == expected


@pytest.mark.parametrize(
    "text",
    [
        "mac aa:bb:cc:dd:ee:ff",
        "version 1.2.3",
        "at 12:34:56",
        "invalid 999.1.1.1",
    ],
)
def test_redact_ips_leaves_non_addresses_intact(text: str) -> None:
    assert redact_report(text, {"ips"}) == text


def test_parse_redact_kinds_tolerates_spacing_and_duplicates() -> None:
    assert parse_redact_kinds(" IPS, users,,hosts,ips ") == {
        "hosts",
        "ips",
        "users",
    }

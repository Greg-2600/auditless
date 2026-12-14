"""Optional report redaction for safe sharing and pasting.

All redactions are opt-in via ``--redact`` and apply to the rendered
report only: stored reports and default output are never modified.

* ``ips`` replaces every valid IPv4/IPv6 literal (including IPv6-mapped
  IPv4 as one literal) with ``[REDACTED-IP]``. Version numbers,
  timestamps, CIDR suffixes and MAC addresses are left alone.
* ``users`` removes usernames from the logged-in field and from the
  common SSH login message forms (``for <user> from``, ``invalid user
  <user>``, ``user <user> by``).
* ``hosts`` replaces the report hostname with ``[REDACTED-HOST]`` in
  every rendered format (text, Markdown, JSON, HTML, SARIF and JUnit),
  including occurrences embedded in finding details.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

IP_PLACEHOLDER = "[REDACTED-IP]"
USER_PLACEHOLDER = "[REDACTED-USER]"
HOST_PLACEHOLDER = "[REDACTED-HOST]"

VALID_KINDS = frozenset({"hosts", "ips", "users"})

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_IPV6_PATTERN = (
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:]{0,4}(?![0-9A-Fa-f:])"
)
_IPV6 = re.compile(_IPV6_PATTERN)
# IPv6 literals whose tail is a dotted quad (e.g. ``::ffff:192.0.2.128``).
# They must be replaced as one literal before the IPv4 pass so the mapped
# prefix (``::ffff:``) does not survive as a partial, misleading token.
_IPV6_MAPPED = re.compile(
    r"(?i)(?<![0-9a-f:.])(?:[0-9a-f]{0,4}:){2,7}(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![0-9a-f:.])"
)
_USER_CONTEXT = re.compile(
    r"(?i)\b(invalid user\s+|user\s+|for\s+)"
    r"([A-Za-z_][A-Za-z0-9_.-]{0,31})"
    r"(?=\s+(?:from|by|port)\b|$)"
)
_LOGGED_IN = re.compile(r"(?im)^[ \t]*(Logged-in(?: users)?:\s*)(.+)$")
_JSON_USERS = re.compile(r'("logged_in_users"\s*:\s*")([^"]+)(")')

# Hostname fields emitted by each report renderer, paired with the value group.
_HOST_PATTERNS: tuple[tuple[re.Pattern[str], int, int], ...] = (
    (
        re.compile(r"(?im)^([ \t]*LINUX HOST HEALTH REPORT:[ \t]*)([^\r\n]+?)[ \t]*$"),
        1,
        2,
    ),
    (
        re.compile(r"(?im)^([ \t]*(?:[-*][ \t]+)?Hostname:[ \t]*)([^\r\n]+?)[ \t]*$"),
        1,
        2,
    ),
    (
        re.compile(r"(?im)^(# Linux Host Health Report:[ \t]*)([^\r\n]+?)[ \t]*$"),
        1,
        2,
    ),
    (re.compile(r'("hostname"[ \t]*:[ \t]*")([^"]*)(")'), 1, 2),
    (re.compile(r"(<title>Auditless Security Report — )([^<]*)(</title>)"), 1, 2),
    (re.compile(r"(<h1>)([^<]*)(</h1>)"), 1, 2),
    (re.compile(r'(<testsuite\b[^>]*\bname=")([^"]*)(")'), 1, 2),
)
_HOST_PLACEHOLDERS = {
    "",
    "unknown",
    "unknown host",
    IP_PLACEHOLDER.lower(),
    USER_PLACEHOLDER.lower(),
    HOST_PLACEHOLDER.lower(),
}


def parse_redact_kinds(raw: str | None) -> set[str]:
    """Parse the ``--redact`` comma-separated value into a set of kinds.

    Args:
        raw: Comma-separated kinds, or ``None`` when the flag is absent.

    Returns:
        The selected kinds (empty when ``raw`` is empty or ``None``).

    Raises:
        ValueError: If any requested kind is unknown.
    """
    if not raw:
        return set()
    kinds = {part.strip().lower() for part in raw.split(",") if part.strip()}
    unknown = sorted(kinds - VALID_KINDS)
    if unknown:
        raise ValueError(
            f"unknown redaction kind(s): {', '.join(unknown)} "
            f"(choose from {', '.join(sorted(VALID_KINDS))})"
        )
    return kinds


def _replace_ip(match: re.Match[str]) -> str:
    """Keep the match only when it is a real IP literal."""
    try:
        ipaddress.ip_address(match.group(0))
    except ValueError:
        return match.group(0)
    return IP_PLACEHOLDER


def _redact_ips(text: str) -> str:
    """Replace valid IP literals without touching look-alike tokens."""
    text = _IPV6_MAPPED.sub(_replace_ip, text)
    text = _IPV6.sub(_replace_ip, text)
    return _IPV4.sub(_replace_ip, text)


def _redact_users(text: str) -> str:
    """Replace usernames in user/login fields across all report formats."""
    text = _USER_CONTEXT.sub(lambda match: match.group(1) + USER_PLACEHOLDER, text)
    text = _LOGGED_IN.sub(lambda match: match.group(1) + USER_PLACEHOLDER, text)
    return _JSON_USERS.sub(
        lambda match: match.group(1) + USER_PLACEHOLDER + match.group(3), text
    )


def _extract_hostnames(text: str) -> list[str]:
    """Collect hostnames from the known report fields for global replacement."""
    found: list[str] = []
    for pattern, _, value_group in _HOST_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(value_group).strip()
            if value and value.lower() not in _HOST_PLACEHOLDERS and value not in found:
                found.append(value)
    return found


def _redact_hosts(text: str, hostnames: Iterable[str]) -> str:
    """Replace hostname fields and every occurrence of the known hostnames."""
    for pattern, prefix_group, _ in _HOST_PATTERNS:
        suffix_group = 3 if pattern.groups >= 3 else None

        def replace(
            match: re.Match[str],
            prefix: int = prefix_group,
            suffix: int | None = suffix_group,
        ) -> str:
            tail = match.group(suffix) if suffix is not None else ""
            return match.group(prefix) + HOST_PLACEHOLDER + tail

        text = pattern.sub(replace, text)

    candidates = {
        name.strip()
        for name in hostnames
        if name and name.strip() and name.strip().lower() not in _HOST_PLACEHOLDERS
    }
    for name in sorted(candidates, key=len, reverse=True):
        token = re.compile(rf"(?<![\w-]){re.escape(name)}(?![\w-])", re.IGNORECASE)
        text = token.sub(HOST_PLACEHOLDER, text)
    return text


def redact_report(
    text: str, kinds: Iterable[str], *, hostnames: Iterable[str] = ()
) -> str:
    """Apply the selected redactions to a rendered report string.

    Args:
        text: Already-rendered report (text, Markdown, JSON, HTML, SARIF or
            JUnit).
        kinds: Any of ``hosts``, ``ips`` and ``users``; an empty iterable is
            a no-op.
        hostnames: Optional known target hostname(s) to redact everywhere in
            the text. Hostnames emitted in standard report fields are detected
            automatically even when this is omitted.

    Returns:
        The redacted report.

    Raises:
        ValueError: If any requested kind is unknown.
    """
    selected = set(kinds)
    unknown = sorted(selected - VALID_KINDS)
    if unknown:
        raise ValueError(
            f"unknown redaction kind(s): {', '.join(unknown)} "
            f"(choose from {', '.join(sorted(VALID_KINDS))})"
        )
    if "hosts" in selected:
        known = [*hostnames, *_extract_hostnames(text)]
        text = _redact_hosts(text, known)
    if "ips" in selected:
        text = _redact_ips(text)
    if "users" in selected:
        text = _redact_users(text)
    return text

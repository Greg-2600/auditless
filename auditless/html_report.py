"""Self-contained, offline HTML report rendering.

The HTML report is a single file: all styling is inlined and there are no
scripts, web fonts, images or other external resources. It is therefore safe
to archive, attach to a ticket or print from an air-gapped host. Every value
that originates from the scanned host is HTML-escaped before rendering.
"""

from __future__ import annotations

import html
import json
from typing import Any

_STATUS_CLASS = {
    "pass": "pass",
    "warn": "warn",
    "fail": "fail",
    "unknown": "unknown",
}

_STATUS_LABEL = {
    "pass": "PASS",
    "warn": "WARN",
    "fail": "FAIL",
    "unknown": "UNKNOWN",
}

_STYLE = """
:root {
  color-scheme: light;
  --bg: #f6f8fa;
  --panel: #ffffff;
  --ink: #1f2328;
  --muted: #59636e;
  --line: #d0d7de;
  --pass: #1a7f37;
  --warn: #9a6700;
  --fail: #cf222e;
  --unknown: #8250df;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem;
  background: var(--bg);
  color: var(--ink);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    Helvetica, Arial, sans-serif;
}
main { max-width: 1100px; margin: 0 auto; }
header, section {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 8px;
  margin-bottom: 1.25rem;
  padding: 1.25rem 1.5rem;
}
header h1 { margin: 0.25rem 0 0.5rem; font-size: 1.9rem; }
.eyebrow {
  margin: 0;
  color: var(--muted);
  font-size: 0.8rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.meta { margin: 0; color: var(--muted); }
h2 { margin: 0 0 0.9rem; font-size: 1.2rem; }
.cards { display: flex; flex-wrap: wrap; gap: 0.75rem; }
.card {
  flex: 1 1 130px;
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 0.75rem 0.9rem;
}
.card .value { display: block; font-size: 1.6rem; font-weight: 700; }
.card .label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }
table { width: 100%; border-collapse: collapse; }
th, td {
  border-bottom: 1px solid var(--line);
  padding: 0.5rem 0.6rem;
  text-align: left;
  vertical-align: top;
}
th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }
td.num, th.num { text-align: right; white-space: nowrap; }
.status { font-weight: 700; white-space: nowrap; }
.status.pass { color: var(--pass); }
.status.warn { color: var(--warn); }
.status.fail { color: var(--fail); }
.status.unknown { color: var(--unknown); }
pre {
  margin: 0;
  padding: 0.9rem;
  overflow-x: auto;
  background: var(--bg);
  border: 1px solid var(--line);
  border-radius: 6px;
  white-space: pre-wrap;
  word-break: break-word;
}
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.empty { color: var(--muted); font-style: italic; }
@media print {
  body { background: #fff; padding: 0; font-size: 11pt; }
  main { max-width: none; }
  header, section { break-inside: avoid; border-color: #999; }
  a { color: inherit; text-decoration: none; }
}
@page { margin: 14mm; }
"""


def _text(value: Any) -> str:
    """Return an escaped string for any optional report value."""
    if value is None:
        return ""
    return html.escape(str(value))


def _detail_text(value: Any) -> str:
    """Render detailed findings as escaped, readable text."""
    if isinstance(value, str):
        return html.escape(value)
    return html.escape(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _status(status: Any) -> str:
    """Render a check status with a stable CSS class and uppercase label."""
    key = str(status or "unknown").lower()
    css = _STATUS_CLASS.get(key, "unknown")
    label = _STATUS_LABEL.get(key, str(status or "unknown").upper())
    return f'<span class="status {css}">{html.escape(label)}</span>'


def _summary_cards(summary: dict[str, Any]) -> str:
    """Build the top summary metric cards."""
    index = summary.get("hardening_index")
    index_text = "—" if index is None else f"{index}/100"
    level = summary.get("hardening_level") or "—"
    cards = [
        ("Hardening index", index_text),
        ("Level", str(level)),
        ("Passed", summary.get("passed", 0)),
        ("Warned", summary.get("warned", 0)),
        ("Failed", summary.get("failed", 0)),
        ("Unknown", summary.get("unknown", 0)),
    ]
    return "".join(
        '<div class="card"><span class="value">'
        f'{_text(value)}</span><span class="label">{_text(label)}</span></div>'
        for label, value in cards
    )


def _category_rows(categories: dict[str, Any]) -> str:
    """Render one table row per category in the report payload."""
    rows = []
    for name in sorted(categories):
        stats = categories[name] if isinstance(categories[name], dict) else {}
        rows.append(
            "<tr>"
            f"<td>{_text(name)}</td>"
            f'<td class="num">{_text(stats.get("index", 0))}</td>'
            f'<td class="num">{_text(stats.get("passed", 0))}</td>'
            f'<td class="num">{_text(stats.get("warned", 0))}</td>'
            f'<td class="num">{_text(stats.get("failed", 0))}</td>'
            f'<td class="num">{_text(stats.get("unknown", 0))}</td>'
            "</tr>"
        )
    if not rows:
        return '<tr><td colspan="6" class="empty">No category data.</td></tr>'
    return "".join(rows)


def _check_rows(checks: list[Any]) -> str:
    """Render one table row per check, escaping host-derived text."""
    rows = []
    for check in checks:
        if not isinstance(check, dict):
            continue
        test_id = _text(check.get("test_id"))
        category = _text(check.get("category"))
        item = _text(check.get("item"))
        status = _status(check.get("status"))
        details = _text(check.get("details"))
        recommendation = _text(check.get("recommendation"))
        extra = f'<div class="empty">{recommendation}</div>' if recommendation else ""
        rows.append(
            "<tr>"
            f"<td><code>{test_id}</code></td>"
            f"<td>{category}</td>"
            f"<td>{item}</td>"
            f"<td>{status}</td>"
            f"<td>{details}{extra}</td>"
            "</tr>"
        )
    if not rows:
        return '<tr><td colspan="5" class="empty">No checks recorded.</td></tr>'
    return "".join(rows)


def _port_rows(ports: dict[str, Any]) -> str:
    """Render the open-port list, if any."""
    open_ports = ports.get("open_ports") if isinstance(ports, dict) else None
    if not isinstance(open_ports, list) or not open_ports:
        return '<p class="empty">No open ports recorded.</p>'
    rows = []
    for port in open_ports:
        if not isinstance(port, dict):
            continue
        number = _text(port.get("port"))
        service = _text(port.get("service") or "unknown")
        version = _text(port.get("version"))
        banner = _text(port.get("banner"))
        rows.append(
            "<tr>"
            f'<td class="num">{number}</td>'
            f"<td>{service}</td>"
            f"<td>{version}</td>"
            f"<td>{banner}</td>"
            "</tr>"
        )
    return (
        '<table><thead><tr><th class="num">Port</th><th>Service</th>'
        "<th>Version</th><th>Banner</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _detailed_sections(detailed: Any) -> str:
    """Render every detailed finding block, escaped inside a ``pre``."""
    if not isinstance(detailed, dict):
        return ""
    sections = []
    for key in sorted(detailed):
        value = detailed[key]
        if value in (None, "", []):
            continue
        title = key.replace("_", " ").strip().title()
        sections.append(
            f"<section><h2>{_text(title)}</h2>"
            f"<pre>{_detail_text(value)}</pre></section>"
        )
    return "".join(sections)


def render_html_report(report: dict[str, Any]) -> str:
    """Render an archived JSON report payload as one offline HTML document.

    Args:
        report: Mapping shaped like ``auditless --format json`` output.

    Returns:
        A complete UTF-8 HTML document with inline CSS and no external
        dependencies.
    """
    raw_system = report.get("system")
    system: dict[str, Any] = raw_system if isinstance(raw_system, dict) else {}
    raw_summary = report.get("summary")
    summary: dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}
    raw_categories = report.get("hardening_by_category")
    categories: dict[str, Any] = (
        raw_categories if isinstance(raw_categories, dict) else {}
    )
    raw_checks = report.get("checks")
    checks: list[Any] = raw_checks if isinstance(raw_checks, list) else []
    raw_ports = report.get("ports")
    ports: dict[str, Any] = raw_ports if isinstance(raw_ports, dict) else {}
    raw_scan_info = report.get("scan_info")
    scan_info: dict[str, Any] = raw_scan_info if isinstance(raw_scan_info, dict) else {}

    hostname = _text(system.get("hostname") or "unknown host")
    generated = _text(scan_info.get("generated_at") or "")
    meta = " · ".join(
        part
        for part in (
            _text(system.get("os")),
            _text(system.get("kernel")),
            generated,
        )
        if part
    )
    title = f"Auditless Security Report — {hostname}"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<header>
<p class="eyebrow">Auditless Security Report</p>
<h1>{hostname}</h1>
<p class="meta">{meta or "No system metadata recorded."}</p>
</header>
<section aria-label="Summary">
<h2>Summary</h2>
<div class="cards">{_summary_cards(summary)}</div>
</section>
<section aria-label="Hardening by category">
<h2>Hardening by category</h2>
<table>
<thead><tr><th>Category</th><th class="num">Index</th><th class="num">Pass</th>
<th class="num">Warn</th><th class="num">Fail</th><th class="num">Unknown</th></tr></thead>
<tbody>{_category_rows(categories)}</tbody>
</table>
</section>
<section aria-label="Checks">
<h2>Checks</h2>
<table>
<thead><tr><th>Test ID</th><th>Category</th><th>Item</th><th>Status</th>
<th>Details</th></tr></thead>
<tbody>{_check_rows(checks)}</tbody>
</table>
</section>
<section aria-label="Open ports">
<h2>Open ports</h2>
{_port_rows(ports)}
</section>
{_detailed_sections(report.get("detailed_findings"))}
</main>
</body>
</html>
"""

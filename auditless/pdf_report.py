"""Dependency-free PDF report rendering.

The PDF mirrors the standalone HTML report: summary cards, per-category
scores, every check, open ports and the optional detailed findings. It is
written with the PDF base-14 fonts and plain text streams, so no browser,
LaTeX or third-party PDF library is required and the output is deterministic
for a given report payload.
"""

from __future__ import annotations

import json
import textwrap
from typing import Any

PAGE_WIDTH = 595
PAGE_HEIGHT = 842
MARGIN = 45
BODY_SIZE = 9.5
SMALL_SIZE = 8.5
MONO_SIZE = 8.0

FONT_REGULAR = "F1"
FONT_BOLD = "F2"
FONT_MONO = "F3"

_STATUS_CLASS = {
    "pass": "PASS",
    "warn": "WARN",
    "fail": "FAIL",
    "unknown": "UNKNOWN",
}

# Typographic punctuation used in reports, mapped to base-14-safe ASCII.
_PUNCTUATION = str.maketrans(
    {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u00b7": "|",
        "\u2026": "...",
        "\u2022": "*",
        "\u00a0": " ",
    }
)


def _mapping(value: Any) -> dict[str, Any]:
    """Return a mapping value or an empty mapping."""
    return value if isinstance(value, dict) else {}


def _sequence(value: Any) -> list[Any]:
    """Return a list value or an empty list."""
    return value if isinstance(value, list) else []


def _clean(value: Any) -> str:
    """Normalise a report value into text the base-14 fonts can encode."""
    text = "" if value is None else str(value)
    return (
        text.translate(_PUNCTUATION)
        .replace("\t", "    ")
        .encode("latin-1", "replace")
        .decode("latin-1")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )


def _escape(text: str) -> str:
    """Escape a PDF literal string."""
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _max_chars(font: str, size: float) -> int:
    """Approximate the characters that fit in the printable width."""
    average_width = 0.6 if font == FONT_MONO else 0.52
    return max(20, int((PAGE_WIDTH - 2 * MARGIN) / (size * average_width)))


def _status(value: Any) -> str:
    """Return the uppercase status label used in the report."""
    key = str(value or "unknown").lower()
    return _STATUS_CLASS.get(key, str(value or "unknown").upper())


def _detail_text(value: Any) -> str:
    """Render structured detail values consistently with the HTML report."""
    if isinstance(value, str):
        return value
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


class _PdfDocument:
    """Tiny flowing-text PDF writer using the base-14 fonts."""

    def __init__(self, footer: str = "Auditless Security Report") -> None:
        self._footer_label = footer
        self._pages: list[list[str]] = []
        self._y = 0.0
        self._new_page()

    def _new_page(self) -> None:
        self._pages.append([])
        self._y = PAGE_HEIGHT - MARGIN

    def _ensure(self, height: float) -> None:
        if self._y - height < MARGIN:
            self._new_page()

    def space(self, height: float) -> None:
        """Advance the cursor by ``height`` points (adding a page if needed)."""
        self._ensure(height)
        self._y -= height

    def line(
        self,
        value: Any = "",
        *,
        font: str = FONT_REGULAR,
        size: float = BODY_SIZE,
        indent: float = 0.0,
        leading: float | None = None,
    ) -> None:
        """Write wrapped text at the current cursor position."""
        text = _clean(value)
        gap = leading if leading is not None else size * 1.35
        if not text:
            self.space(gap)
            return
        width = _max_chars(font, size)
        for raw_line in text.split("\n"):
            chunks = textwrap.wrap(
                raw_line,
                width=width,
                break_long_words=True,
                break_on_hyphens=False,
            ) or [""]
            for chunk in chunks:
                self._ensure(gap)
                command = (
                    f"BT /{font} {size:g} Tf 1 0 0 1 "
                    f"{MARGIN + indent:g} {self._y:g} Tm "
                    f"({_escape(chunk)}) Tj ET"
                )
                self._pages[-1].append(command)
                self._y -= gap

    def heading(self, value: Any, *, size: float = 13.0) -> None:
        """Write a bold section heading with a little space above it."""
        self.space(4.0)
        self.line(value, font=FONT_BOLD, size=size, leading=size * 1.3)
        self.space(2.0)

    def _footer(self, page_number: int, total: int) -> None:
        footer = f"{self._footer_label}  |  Page {page_number} of {total}"
        self._pages[page_number - 1].append(
            f"BT /{FONT_REGULAR} 8 Tf 1 0 0 1 {MARGIN:g} 24 Tm "
            f"({_escape(footer)}) Tj ET"
        )

    def build(self) -> bytes:
        """Serialise every page into a valid PDF 1.4 document."""
        total = len(self._pages)
        for number in range(1, total + 1):
            self._footer(number, total)

        first_page = 6
        kids = " ".join(f"{first_page + index * 2} 0 R" for index in range(total))
        objects: dict[int, bytes] = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: (f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode("ascii")),
            3: (
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                b"/Encoding /WinAnsiEncoding >>"
            ),
            4: (
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                b"/Encoding /WinAnsiEncoding >>"
            ),
            5: (
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier "
                b"/Encoding /WinAnsiEncoding >>"
            ),
        }
        for index, page in enumerate(self._pages):
            page_id = first_page + index * 2
            content_id = page_id + 1
            objects[page_id] = (
                "<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                "/Resources << /Font << "
                f"/F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            stream = "\n".join(page).encode("latin-1")
            objects[content_id] = (
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )

        header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
        body = bytearray()
        offsets: dict[int, int] = {}
        for object_id in sorted(objects):
            offsets[object_id] = len(header) + len(body)
            body.extend(f"{object_id} 0 obj\n".encode("ascii"))
            body.extend(objects[object_id])
            body.extend(b"\nendobj\n")
        xref_offset = len(header) + len(body)
        largest = max(objects)
        xref = bytearray(f"xref\n0 {largest + 1}\n".encode("ascii"))
        xref.extend(b"0000000000 65535 f \n")
        for object_id in range(1, largest + 1):
            offset = offsets.get(object_id)
            if offset is None:
                xref.extend(b"0000000000 65535 f \n")
            else:
                xref.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        trailer = (
            f"trailer\n<< /Size {largest + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
        return header + bytes(body) + bytes(xref) + trailer


def _render_summary(doc: _PdfDocument, summary: dict[str, Any]) -> None:
    """Write the summary block."""
    index = summary.get("hardening_index")
    index_text = "n/a" if index is None else f"{index}/100"
    level = summary.get("hardening_level") or "unknown"
    doc.heading("Summary")
    doc.line(f"Hardening index: {index_text} ({level})", font=FONT_BOLD)
    doc.line(
        "Checks: "
        f"{summary.get('total_checks', 0)} total / "
        f"{summary.get('passed', 0)} pass / "
        f"{summary.get('warned', 0)} warn / "
        f"{summary.get('failed', 0)} fail / "
        f"{summary.get('unknown', 0)} unknown"
    )


def _render_categories(doc: _PdfDocument, categories: dict[str, Any]) -> None:
    """Write one line per category, sorted by name."""
    doc.heading("Hardening by category")
    if not categories:
        doc.line("No category data.")
        return
    for name in sorted(categories):
        stats = _mapping(categories[name])
        doc.line(
            f"{name}: index {stats.get('index', 0)}/100  "
            f"(pass {stats.get('passed', 0)}, warn {stats.get('warned', 0)}, "
            f"fail {stats.get('failed', 0)}, unknown {stats.get('unknown', 0)})"
        )


def _render_checks(doc: _PdfDocument, checks: list[Any]) -> None:
    """Write every check with its details and recommendation."""
    doc.heading("Checks")
    if not checks:
        doc.line("No checks recorded.")
        return
    for raw in checks:
        if not isinstance(raw, dict):
            continue
        test_id = raw.get("test_id") or ""
        category = raw.get("category") or ""
        item = raw.get("item") or ""
        doc.line(
            f"[{_status(raw.get('status'))}] {test_id} — {item} ({category})",
            font=FONT_BOLD,
            size=BODY_SIZE,
        )
        details = raw.get("details") or ""
        recommendation = raw.get("recommendation") or ""
        if details:
            doc.line(f"Details: {details}", size=SMALL_SIZE, indent=10)
        if recommendation:
            doc.line(f"Action: {recommendation}", size=SMALL_SIZE, indent=10)
        doc.space(3.0)


def _render_ports(doc: _PdfDocument, ports: dict[str, Any]) -> None:
    """Write the open-port list."""
    doc.heading("Open ports")
    open_ports = _sequence(ports.get("open_ports"))
    if not open_ports:
        doc.line("No open ports recorded.")
        return
    for raw in open_ports:
        if not isinstance(raw, dict):
            continue
        service = raw.get("service") or "unknown"
        version = raw.get("version") or ""
        banner = raw.get("banner") or ""
        suffix = f" {version}" if version else ""
        banner_text = f" — {banner}" if banner else ""
        doc.line(f"Port {raw.get('port')}: {service}{suffix}{banner_text}")


def _render_details(doc: _PdfDocument, detailed: dict[str, Any]) -> None:
    """Write optional detailed findings as monospaced blocks."""
    for key in sorted(detailed):
        value = detailed[key]
        if value in (None, "", []):
            continue
        title = key.replace("_", " ").strip().title()
        doc.heading(title)
        doc.line(_detail_text(value), font=FONT_MONO, size=MONO_SIZE)


def render_pdf_report(report: dict[str, Any]) -> bytes:
    """Render an archived JSON report payload as a printable PDF document.

    Args:
        report: Mapping shaped like ``auditless --format json`` output.

    Returns:
        PDF bytes using only the base-14 fonts, with no external resources.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a JSON object")

    system = _mapping(report.get("system"))
    summary = _mapping(report.get("summary"))
    categories = _mapping(report.get("hardening_by_category"))
    checks = _sequence(report.get("checks"))
    ports = _mapping(report.get("ports"))
    scan_info = _mapping(report.get("scan_info"))
    detailed = _mapping(report.get("detailed_findings"))

    doc = _PdfDocument()
    doc.line("Auditless Security Report", font=FONT_BOLD, size=20)
    doc.line(system.get("hostname") or "unknown host", font=FONT_BOLD, size=14)
    meta = " · ".join(
        str(part)
        for part in (
            system.get("os"),
            system.get("kernel"),
            scan_info.get("generated_at"),
        )
        if part
    )
    doc.line(meta or "No system metadata recorded.", size=SMALL_SIZE)
    doc.space(6.0)

    _render_summary(doc, summary)
    _render_categories(doc, categories)
    _render_checks(doc, checks)
    _render_ports(doc, ports)
    _render_details(doc, detailed)
    return doc.build()

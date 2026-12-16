"""Offline accessibility and mobile-layout locks for the dashboard (item 38)."""

from __future__ import annotations

from html.parser import HTMLParser

from auditless import dashboard


class _ControlCollector(HTMLParser):
    """Collect labels and form controls from the static dashboard markup."""

    def __init__(self) -> None:
        super().__init__()
        self.label_for: set[str] = set()
        self.controls: list[dict[str, str | bool]] = []
        self._label_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: value or "" for key, value in attrs}
        if tag == "label":
            self._label_depth += 1
            if values.get("for"):
                self.label_for.add(values["for"])
        elif tag in ("input", "select", "textarea"):
            if values.get("type") != "hidden":
                self.controls.append(
                    {
                        "tag": tag,
                        "id": values.get("id", ""),
                        "aria-label": values.get("aria-label", ""),
                        "aria-labelledby": values.get("aria-labelledby", ""),
                        "wrapped": self._label_depth > 0,
                    }
                )

    def handle_endtag(self, tag: str) -> None:
        if tag == "label" and self._label_depth:
            self._label_depth -= 1


def _parse_static_html() -> tuple[_ControlCollector, str]:
    html = dashboard.INDEX_HTML
    parser = _ControlCollector()
    parser.feed(html)
    return parser, html


def test_every_static_form_control_has_an_accessible_name() -> None:
    """Inputs, selects and textareas are labelled by <label> or aria-label."""
    parser, _ = _parse_static_html()
    assert parser.controls, "dashboard markup has no form controls"
    unlabeled = [
        control
        for control in parser.controls
        if not (
            control["wrapped"]
            or control["id"] in parser.label_for
            or control["aria-label"]
            or control["aria-labelledby"]
        )
    ]
    assert unlabeled == [], f"unlabeled dashboard controls: {unlabeled}"


def test_dashboard_has_semantic_landmarks_and_skip_link() -> None:
    """The shell exposes skip navigation, a header and a main landmark."""
    _, html = _parse_static_html()
    assert '<a class="skip" href="#main">Skip to main content</a>' in html
    assert "<header>" in html
    assert '<main id="main" class="wrap" tabindex="-1">' in html
    assert html.count("<main") == 1
    assert html.count("</main>") == 1
    assert (
        'id="status" style="margin-top:10px" role="status" aria-live="polite"' in html
    )
    assert 'id="searchres" class="hist" aria-live="polite"' in html


def test_dashboard_has_focus_styles_and_mobile_layout() -> None:
    """Focus-visible outlines and a small-screen layout are part of the CSS."""
    _, html = _parse_static_html()
    assert "a:focus-visible,button:focus-visible,input:focus-visible" in html
    assert "outline:2px solid var(--acc)" in html
    assert "@media (max-width:720px)" in html
    assert ".row{grid-template-columns:1fr!important}" in html
    assert "overflow-x:auto" in html
    assert "min-height:44px" in html
    assert ".skip{display:none!important}" in html


def test_heatmap_tiles_are_keyboard_accessible() -> None:
    """Clickable heatmap tiles expose a role, tab stop and key handler."""
    _, html = _parse_static_html()
    assert 'd.setAttribute("role","button")' in html
    assert 'd.setAttribute("tabindex","0")' in html
    assert "d.onkeydown=" in html
    assert 'e.key==="Enter"||e.key===" "' in html


def test_click_only_links_get_keyboard_semantics() -> None:
    """Generated <a onclick> actions become focusable and activate by keyboard."""
    _, html = _parse_static_html()
    assert "function enhanceLinks(root)" in html
    assert 'querySelectorAll("a[onclick]:not([href])")' in html
    assert "new MutationObserver" in html
    assert 'closest("a[onclick]:not([href])")' in html
    assert "enhanceLinks(document);" in html


def test_generated_report_filters_have_accessible_names() -> None:
    """The report filter controls rendered by JS carry aria-label names."""
    _, html = _parse_static_html()
    assert 'id="f" onchange="flt()" aria-label="Filter checks by status"' in html
    assert 'id="q" placeholder="filter text or test id&hellip;" oninput="flt()"' in html

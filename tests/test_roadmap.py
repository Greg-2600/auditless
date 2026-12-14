"""Tests for scripts/roadmap.py (loaded by path; scripts/ is not a package)."""

import importlib.util
import pathlib
import re
import types

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "roadmap.py"
ROADMAP = pathlib.Path(__file__).resolve().parent.parent / "ROADMAP.md"
STATUS = re.compile(r"Status: \*\*(\d+) shipped / (\d+) pending\*\*")
IN_FLIGHT = re.compile(r"\(in flight: PR #(\d+)\)")


def _mod() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("roadmap_helper", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_and_next() -> None:
    mod = _mod()
    items = mod.parse_items("- [ ] 2 — [P0] Second\n- [x] 1 — [P0] First\n")
    assert len(items) == 2
    assert mod.next_item(items)["n"] == 2


def test_next_none_when_complete() -> None:
    mod = _mod()
    items = mod.parse_items("- [x] 1 — [P0] Only\n")
    assert mod.next_item(items) is None


def test_render_marked() -> None:
    mod = _mod()
    out = mod.render_marked("- [ ] 7 — [P1] Thing\n", 7)
    assert "- [x] 7 — [P1] Thing" in out


def test_render_marked_missing_raises() -> None:
    mod = _mod()
    try:
        mod.render_marked("- [ ] 7 — [P1] Thing\n", 9)
    except KeyError:
        return
    raise AssertionError("expected KeyError")


def test_roadmap_has_sequential_numbered_items() -> None:
    """Guard: ROADMAP.md stays exactly items 1..N, unique, sequential."""
    mod = _mod()
    items = mod.parse_items(ROADMAP.read_text(encoding="utf-8"))
    nums = sorted(i["n"] for i in items)
    assert nums == list(range(1, len(nums) + 1))


def test_milestone_report_not_hit() -> None:
    mod = _mod()
    assert mod.milestone_report(44, 200) == "44/200 done; next review at 50"
    assert mod.milestone_report(0, 200) == "0/200 done; next review at 10"


def test_milestone_report_hit() -> None:
    mod = _mod()
    out = mod.milestone_report(50, 200)
    assert "milestone hit: 50/200" in out
    assert "ROADMAP-REVIEW-050.md" in out


def test_status_line_matches_checked_and_pending_items() -> None:
    """Guard: the summary header never drifts from the checkboxes."""
    mod = _mod()
    text = ROADMAP.read_text(encoding="utf-8")
    items = mod.parse_items(text)
    match = STATUS.search(text)
    assert match is not None, "ROADMAP.md is missing the status summary"
    shipped, pending = (int(group) for group in match.groups())
    assert shipped == sum(1 for item in items if item["done"])
    assert pending == sum(1 for item in items if not item["done"])
    assert shipped + pending == len(items)


def test_in_flight_annotations_are_pending_and_reference_a_pr() -> None:
    """Guard: in-flight work stays unchecked and cites a PR number."""
    text = ROADMAP.read_text(encoding="utf-8")
    for line in text.splitlines():
        if "in flight" not in line:
            continue
        assert line.startswith("- [ ] "), line
        match = IN_FLIGHT.search(line)
        assert match is not None, f"malformed in-flight annotation: {line}"
        assert int(match.group(1)) > 0


def test_every_item_declares_an_area_and_effort() -> None:
    """Guard: new backlog entries keep the documented item shape."""
    mod = _mod()
    for item in mod.parse_items(ROADMAP.read_text(encoding="utf-8")):
        assert re.search(r"`[^`]+` \(effort: [SML]\)", item["title"]), item["n"]


def test_next_up_items_stay_small() -> None:
    """Guard: the next-up wave only holds loop-sized (S) follow-ups."""
    mod = _mod()
    text = ROADMAP.read_text(encoding="utf-8")
    assert "## v2.6.x — Next up" in text
    section = text.split("## v2.6.x — Next up", 1)[1].split("\n---", 1)[0]
    items = mod.parse_items(section)
    assert items, "next-up section has no items"
    for item in items:
        assert "(effort: S)" in item["title"], item["n"]

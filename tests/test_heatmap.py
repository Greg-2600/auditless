"""Tests for the fleet heatmap aggregation (dashboard treemap data)."""

from __future__ import annotations

import pytest

from auditless.heatmap import (
    _groups,
    _score_color,
    build_heatmap,
    build_host_tiles,
    build_issue_tiles,
)


def _report(index: int, checks: list[dict], failed: int = 0, warned: int = 0) -> dict:
    return {
        "summary": {
            "hardening_index": index,
            "failed": failed,
            "warned": warned,
            "unknown": 0,
        },
        "checks": checks,
    }


def _check(
    test_id: str, category: str, status: str, item: str = "", recommendation: str = ""
) -> dict:
    return {
        "test_id": test_id,
        "category": category,
        "item": item or test_id,
        "status": status,
        "details": "SENSITIVE-RAW-DETAIL",
        "recommendation": recommendation,
    }


HOSTS = [
    {"id": "a1", "name": "web-01", "hostname": "192.168.1.10"},
    {"id": "a2", "name": "db-01", "hostname": "192.168.1.20"},
    {"id": "b1", "name": "edge", "hostname": "10.0.0.5"},
]


def test_host_tiles_group_by_subnet_and_color_by_score():
    latest = {
        "a1": _report(90, [], failed=1),
        "a2": _report(40, [], failed=2, warned=1),
        "b1": _report(70, []),
    }
    groups = build_host_tiles(HOSTS, latest)
    names = [group["name"] for group in groups]
    assert names == ["192.168.1.0/24", "10.0.0.0/24"]
    subnet = groups[0]
    tiles = {tile["id"]: tile for tile in subnet["tiles"]}
    # Higher finding weight gets the larger tile inside the group.
    assert [t["id"] for t in subnet["tiles"]] == ["a2", "a1"]
    assert tiles["a2"]["value"] == 1 + 2 * 3 + 1 * 2
    assert tiles["a1"]["sublabel"] == "90/100"
    assert tiles["a1"]["color"] == "#28a028"
    assert tiles["a2"]["color"] == "#c88828"
    assert groups[1]["tiles"][0]["color"] == "#78a028"


def test_host_tiles_include_unscanned_hosts_as_unaudited():
    groups = build_host_tiles(HOSTS, {"a1": _report(100, [])})
    tiles = {tile["id"]: tile for group in groups for tile in group["tiles"]}
    assert tiles["a2"]["sublabel"] == "not scanned"
    assert tiles["a2"]["color"] == "#6e7681"
    assert tiles["a2"]["value"] == 1
    assert len(tiles) == 3


def test_host_group_falls_back_to_hostname_prefix():
    hosts = [
        {"id": "x", "name": "x", "hostname": "prod-web-01"},
        {"id": "y", "name": "y", "hostname": "lab.example.com"},
        {"id": "z", "name": "z", "hostname": ""},
    ]
    groups = {group["name"] for group in build_host_tiles(hosts, {})}
    assert groups == {"prod", "example.com", "other"}


def test_issue_tiles_aggregate_across_hosts_and_drop_passes():
    latest = {
        "a1": _report(
            50,
            [
                _check("FIRE-4512", "Network", "fail", "Firewall", "enable it"),
                _check("STOR-6310", "Storage", "pass", "Disk"),
            ],
        ),
        "a2": _report(
            60,
            [
                _check("FIRE-4512", "Network", "warn", "Firewall", "fix it"),
                _check("AUTH-9234", "Accounts", "unknown", "Extra UID 0"),
            ],
        ),
        "b1": _report(80, [_check("FIRE-4512", "Network", "fail", "Firewall")]),
    }
    groups = build_issue_tiles(HOSTS, latest)
    by_name = {group["name"]: group for group in groups}
    assert set(by_name) == {"Network", "Accounts"}
    network = by_name["Network"]["tiles"][0]
    assert network["id"] == "FIRE-4512"
    assert network["value"] == 3 + 2 + 3  # fail, warn, fail
    assert network["sublabel"] == "3 hosts"
    assert network["meta"]["worst"] == "fail"
    assert network["color"] == "#c9372c"
    assert {host["status"] for host in network["hosts"]} == {"fail", "warn"}
    assert network["meta"]["recommendation"] == "enable it"
    assert by_name["Accounts"]["tiles"][0]["color"] == "#6e7681"
    assert "STOR-6310" not in {t["id"] for g in groups for t in g["tiles"]}


def test_issue_tiles_escalate_worst_status_and_recommendation():
    latest = {
        "a1": _report(50, [_check("FIRE-4512", "Network", "warn", "Firewall", "warn")]),
        "a2": _report(50, [_check("FIRE-4512", "Network", "fail", "Firewall", "fail")]),
    }
    tile = build_issue_tiles(HOSTS, latest)[0]["tiles"][0]
    # Fail outranks warn, so its guidance replaces the earlier warning text.
    assert tile["meta"]["worst"] == "fail"
    assert tile["meta"]["recommendation"] == "fail"
    assert tile["color"] == "#c9372c"

    latest["a2"] = _report(50, [_check("FIRE-4512", "Network", "fail", "Firewall")])
    tile = build_issue_tiles(HOSTS, latest)[0]["tiles"][0]
    # A worse status without guidance keeps the recommendation already set.
    assert tile["meta"]["worst"] == "fail"
    assert tile["meta"]["recommendation"] == "warn"


def test_groups_skip_empty_groups_and_tiles_without_integer_values():
    groups = _groups(
        {
            "empty": [],
            "invalid": [{"value": "3", "label": "bad"}],
            "valid": [
                {"value": 1, "label": "small"},
                {"value": 5, "label": "large"},
            ],
        }
    )
    assert [group["name"] for group in groups] == ["valid"]
    assert groups[0]["value"] == 6
    assert [tile["label"] for tile in groups[0]["tiles"]] == ["large", "small"]


def test_issue_tiles_never_expose_raw_check_details():
    groups = build_issue_tiles(
        HOSTS, {"a1": _report(50, [_check("T-1", "Network", "fail")])}
    )
    payload = str(groups)
    assert "SENSITIVE-RAW-DETAIL" not in payload


def test_issue_tiles_handle_malformed_reports():
    latest = {"a1": {"checks": ["not-a-dict", None]}, "a2": {"checks": None}}
    assert build_issue_tiles(HOSTS, latest) == []


def test_build_heatmap_response_shape_and_mode_validation():
    latest = {"a1": _report(50, [_check("T-1", "Network", "fail")], failed=1)}
    payload = build_heatmap(HOSTS, latest, "issue")
    assert payload["mode"] == "issue"
    assert payload["total_hosts"] == 3
    assert payload["total_tiles"] == 1
    assert payload["generated_at"] > 0
    with pytest.raises(ValueError, match="mode must be"):
        build_heatmap(HOSTS, latest, "bogus")


def test_build_heatmap_host_mode_uses_host_tiles():
    payload = build_heatmap(HOSTS, {}, "host")
    assert payload["mode"] == "host"
    assert payload["total_hosts"] == 3
    assert payload["total_tiles"] == 3
    assert {group["name"] for group in payload["groups"]} == {
        "192.168.1.0/24",
        "10.0.0.0/24",
    }


def test_labels_are_bounded():
    host = {"id": "x", "name": "n" * 300, "hostname": "h" * 300}
    tile = build_host_tiles([host], {})[0]["tiles"][0]
    assert len(tile["label"]) == 80
    assert len(build_host_tiles([host], {})[0]["name"]) == 40


def test_empty_fleet_returns_empty_groups_in_both_modes():
    for mode in ("host", "issue"):
        payload = build_heatmap([], {}, mode)
        assert payload["mode"] == mode
        assert payload["groups"] == []
        assert payload["total_hosts"] == 0
        assert payload["total_tiles"] == 0
        assert payload["generated_at"] > 0


def test_single_host_produces_one_group_and_tile_per_mode():
    host = {"id": "solo", "name": "solo-01", "hostname": "solo.example.com"}
    latest = {"solo": _report(70, [_check("T-1", "Network", "fail")], failed=1)}

    host_payload = build_heatmap([host], latest, "host")
    assert host_payload["total_hosts"] == 1
    assert host_payload["total_tiles"] == 1
    assert host_payload["groups"] == [
        {
            "name": "example.com",
            "value": 4,
            "tiles": [
                {
                    "id": "solo",
                    "label": "solo-01",
                    "sublabel": "70/100",
                    "value": 4,
                    "color": _score_color(70),
                    "hosts": [{"name": "solo-01", "status": "scanned"}],
                    "meta": {
                        "host_id": "solo",
                        "hostname": "solo.example.com",
                        "index": 70,
                        "failed": 1,
                        "warned": 0,
                        "unknown": 0,
                    },
                }
            ],
        }
    ]

    issue_payload = build_heatmap([host], latest, "issue")
    assert issue_payload["total_hosts"] == 1
    assert issue_payload["total_tiles"] == 1
    assert issue_payload["groups"][0]["tiles"][0]["id"] == "T-1"
    assert issue_payload["groups"][0]["tiles"][0]["sublabel"] == "1 host"


def test_hosts_with_no_findings_stay_visible_but_issue_mode_is_empty():
    hosts = [
        {"id": "clean-a", "name": "clean-a", "hostname": "clean.example.com"},
        {"id": "clean-b", "name": "clean-b", "hostname": "clean2.example.com"},
    ]
    latest = {
        "clean-a": _report(
            100, [_check("T-PASS", "Network", "pass")], failed=0, warned=0
        ),
        "clean-b": _report(
            85, [_check("T-PASS", "Network", "pass")], failed=0, warned=0
        ),
    }

    host_groups = build_host_tiles(hosts, latest)
    assert len(host_groups) == 1
    tiles = {tile["id"]: tile for tile in host_groups[0]["tiles"]}
    assert set(tiles) == {"clean-a", "clean-b"}
    assert all(tile["value"] == 1 for tile in tiles.values())
    assert all(tile["meta"]["failed"] == 0 for tile in tiles.values())
    assert all(tile["meta"]["warned"] == 0 for tile in tiles.values())
    assert all(tile["meta"]["unknown"] == 0 for tile in tiles.values())
    assert build_issue_tiles(hosts, latest) == []


def test_score_color_buckets_and_clamps_index_boundaries():
    assert _score_color(0) == "#c82828"
    assert _score_color(49) == "#c89d28"
    assert _score_color(50) == "#c8a028"
    assert _score_color(100) == "#00a028"
    assert _score_color(-25) == _score_color(0)
    assert _score_color(150) == _score_color(100)
    assert _score_color(49.9) == _score_color(49)
    for invalid in (None, True, False, "50"):
        assert _score_color(invalid) == "#6e7681"


def test_issue_tiles_bucket_only_exact_severity_statuses():
    host = {"id": "h1", "name": "h1", "hostname": "h1.example.com"}
    latest = {
        "h1": _report(
            40,
            [
                _check("T-FAIL", "Network", "fail"),
                _check("T-WARN", "Network", "warn"),
                _check("T-UNK", "Network", "unknown"),
                _check("T-PASS", "Network", "pass"),
                _check("T-UPPER", "Network", "FAIL"),
                _check("T-EMPTY", "Network", ""),
            ],
        )
    }
    groups = build_issue_tiles([host], latest)
    tiles = {tile["id"]: tile for group in groups for tile in group["tiles"]}
    assert set(tiles) == {"T-FAIL", "T-WARN", "T-UNK"}
    assert tiles["T-FAIL"]["value"] == 3
    assert tiles["T-WARN"]["value"] == 2
    assert tiles["T-UNK"]["value"] == 1
    assert tiles["T-FAIL"]["color"] == "#c9372c"
    assert tiles["T-WARN"]["color"] == "#b8860b"
    assert tiles["T-UNK"]["color"] == "#6e7681"


def test_row_and_column_ordering_is_stable_with_lexicographic_ties():
    hosts = [
        {"id": "1", "name": "zeta", "hostname": "10.0.2.2"},
        {"id": "2", "name": "alpha", "hostname": "10.0.2.3"},
        {"id": "3", "name": "gamma", "hostname": "10.0.1.2"},
        {"id": "4", "name": "beta", "hostname": "10.0.1.3"},
    ]
    expected = [
        ("10.0.1.0/24", ["beta", "gamma"]),
        ("10.0.2.0/24", ["alpha", "zeta"]),
    ]

    for ordering in (hosts, list(reversed(hosts))):
        groups = build_host_tiles(ordering, {})
        assert [
            (group["name"], [tile["label"] for tile in group["tiles"]])
            for group in groups
        ] == expected


def test_unicode_host_names_are_preserved_and_grouped():
    hosts = [
        {"id": "u1", "name": "münchen-web-01", "hostname": "Büro.Example.COM"},
        {"id": "u2", "name": " 東京 サーバー ", "hostname": "東京-prod-01"},
    ]
    latest = {
        "u1": _report(80, [_check("T-1", "Network", "fail", "Unicode ✓")]),
        "u2": _report(60, []),
    }

    groups = build_host_tiles(hosts, latest)
    assert [group["name"] for group in groups] == ["example.com", "東京"]
    labels = {tile["id"]: tile["label"] for group in groups for tile in group["tiles"]}
    assert labels == {"u1": "münchen-web-01", "u2": "東京 サーバー"}

    issue_groups = build_issue_tiles(hosts, latest)
    tile = issue_groups[0]["tiles"][0]
    assert tile["label"] == "Unicode ✓"
    assert tile["hosts"] == [{"name": "münchen-web-01", "status": "fail"}]

"""Deterministic tests for cron expression parsing and next-run calculation."""

import datetime

import pytest

from auditless.cron import CronExpr


def test_parse_cron_fields_and_match_weekday_aliases() -> None:
    """Lists, ranges, steps, and Sunday aliases expand into matching fields."""
    expression = CronExpr("5,10-14/2 0-6/3 1,15 * 0,7")

    assert expression.allowed["minute"] == {5, 10, 12, 14}
    assert expression.allowed["hour"] == {0, 3, 6}
    assert expression.allowed["day"] == {1, 15}
    assert expression.allowed["weekday"] == {0}
    assert expression.matches(datetime.datetime(2026, 2, 1, 3, 12))
    assert not expression.matches(datetime.datetime(2026, 2, 2, 3, 12))


@pytest.mark.parametrize(
    "expression",
    [
        "",
        " ",
        "* * * *",
        "* * * * * *",
        "*/0 * * * *",
        "60 * * * *",
        "10-5 * * * *",
        "1,,2 * * * *",
        "x * * * *",
    ],
)
def test_reject_invalid_or_empty_cron_expressions(expression: str) -> None:
    with pytest.raises(ValueError):
        CronExpr(expression)


def test_next_after_returns_next_matching_minute_strictly() -> None:
    expression = CronExpr("30 4 * * *")

    assert expression.next_after(datetime.datetime(2026, 6, 1, 4, 30)) == (
        datetime.datetime(2026, 6, 2, 4, 30)
    )
    assert expression.next_after(datetime.datetime(2026, 6, 1, 4, 30, 45)) == (
        datetime.datetime(2026, 6, 2, 4, 30)
    )


def test_next_after_handles_month_and_year_rollover() -> None:
    expression = CronExpr("0 0 1 1 *")

    assert expression.next_after(datetime.datetime(2026, 12, 31, 23, 59)) == (
        datetime.datetime(2027, 1, 1, 0, 0)
    )


def test_field_ranges_and_steps_expand_per_field() -> None:
    """Each field expands ranges and steps within its own bounds."""
    expression = CronExpr("*/15 6-10 1-31/10 1-12/3 1-5")

    assert expression.allowed["minute"] == {0, 15, 30, 45}
    assert expression.allowed["hour"] == {6, 7, 8, 9, 10}
    assert expression.allowed["day"] == {1, 11, 21, 31}
    assert expression.allowed["month"] == {1, 4, 7, 10}
    assert expression.allowed["weekday"] == {1, 2, 3, 4, 5}


def test_full_field_ranges_cover_every_allowed_value() -> None:
    """Explicit full ranges match the wildcard expansion of each field."""
    expression = CronExpr("0-59 0-23 1-31 1-12 0-7")

    assert expression.allowed["minute"] == set(range(0, 60))
    assert expression.allowed["hour"] == set(range(0, 24))
    assert expression.allowed["day"] == set(range(1, 32))
    assert expression.allowed["month"] == set(range(1, 13))
    # 0-7 spans both Sunday aliases, which normalize to a single value.
    assert expression.allowed["weekday"] == set(range(0, 7))


def test_range_with_step_stops_at_field_maximum() -> None:
    """A stepped range includes the maximum only when it lands on it."""
    expression = CronExpr("50-59/3 * * * *")

    assert expression.allowed["minute"] == {50, 53, 56, 59}


def test_wildcard_expands_to_full_field_range() -> None:
    """Every wildcard field expands to the complete set of values."""
    expression = CronExpr("* * * * *")

    assert expression.allowed == {
        "minute": set(range(0, 60)),
        "hour": set(range(0, 24)),
        "day": set(range(1, 32)),
        "month": set(range(1, 13)),
        "weekday": set(range(0, 7)),
    }


def test_comma_list_combines_values_ranges_and_steps() -> None:
    """Comma-separated parts merge single values, ranges and steps."""
    expression = CronExpr("1,10-12,50-59/10 * * * *")

    assert expression.allowed["minute"] == {1, 10, 11, 12, 50}


@pytest.mark.parametrize(
    "expression",
    [
        "-1 * * * *",  # negative minute
        "* 24 * * *",  # hour above maximum
        "* 32 * * *",  # day above maximum
        "* * 0 * *",  # day below minimum
        "* * * 0 *",  # month below minimum
        "* * * 13 *",  # month above maximum
        "* * * * 8",  # weekday above maximum (7 is the only alias)
        "*/x * * * *",  # non-numeric step
        "*/-2 * * * *",  # negative step
        "1- * * * *",  # unterminated range
        "1--2 * * * *",  # negative range end
        "1, * * * *",  # trailing empty list item
        "1 2 3 4 5 6",  # too many fields
    ],
)
def test_reject_out_of_range_and_malformed_fields(expression: str) -> None:
    with pytest.raises(ValueError):
        CronExpr(expression)


def test_month_boundary_matches_only_listed_months() -> None:
    """A month-limited expression fires in December only."""
    expression = CronExpr("30 9 25 12 *")

    assert expression.matches(datetime.datetime(2026, 12, 25, 9, 30))
    assert not expression.matches(datetime.datetime(2026, 11, 25, 9, 30))
    assert not expression.matches(datetime.datetime(2027, 1, 25, 9, 30))


def test_weekday_range_excludes_weekend() -> None:
    """Weekday 1-5 matches Monday-Friday but not Saturday or Sunday.

    2026-06-01 is a Monday and 2026-06-07 a Sunday, so the fixed week
    2026-06-01..2026-06-07 exercises both weekend boundaries.
    """
    expression = CronExpr("0 0 * * 1-5")

    for day in range(1, 6):  # Monday through Friday
        assert expression.matches(datetime.datetime(2026, 6, day, 0, 0))
    assert not expression.matches(datetime.datetime(2026, 6, 6, 0, 0))  # Sat
    assert not expression.matches(datetime.datetime(2026, 6, 7, 0, 0))  # Sun

    saturday = CronExpr("0 0 * * 6")
    assert saturday.matches(datetime.datetime(2026, 6, 6, 0, 0))
    assert not saturday.matches(datetime.datetime(2026, 6, 7, 0, 0))


def test_sunday_alias_seven_normalizes_to_zero() -> None:
    """The cron Sunday alias 7 is accepted and normalized to 0."""
    sunday = CronExpr("0 0 * * 0")
    alias = CronExpr("0 0 * * 7")

    assert alias.allowed["weekday"] == {0}
    assert sunday.matches(datetime.datetime(2026, 6, 7, 0, 0))
    assert alias.matches(datetime.datetime(2026, 6, 7, 0, 0))
    assert not alias.matches(datetime.datetime(2026, 6, 6, 0, 0))


def test_matches_respects_minute_and_hour_bounds() -> None:
    """Extreme field values match only the exact boundary minute."""
    expression = CronExpr("59 23 * * *")

    assert expression.matches(datetime.datetime(2026, 6, 1, 23, 59))
    assert not expression.matches(datetime.datetime(2026, 6, 1, 23, 58))
    assert not expression.matches(datetime.datetime(2026, 6, 2, 0, 0))


def test_next_after_rolls_over_to_next_month() -> None:
    """A day-of-month schedule advances to the next month when passed."""
    expression = CronExpr("0 0 15 * *")

    assert expression.next_after(datetime.datetime(2026, 1, 20, 8, 0)) == (
        datetime.datetime(2026, 2, 15, 0, 0)
    )


def test_next_after_skips_months_without_the_scheduled_day() -> None:
    """Day 31 skips February (2026 is not a leap year anyway)."""
    expression = CronExpr("0 0 31 * *")

    assert expression.next_after(datetime.datetime(2026, 1, 31, 12, 0)) == (
        datetime.datetime(2026, 3, 31, 0, 0)
    )


def test_next_after_finds_february_29_in_leap_year() -> None:
    """A February-29 schedule waits for the next leap year."""
    expression = CronExpr("0 0 29 2 *")

    assert expression.next_after(datetime.datetime(2027, 3, 1, 0, 0)) == (
        datetime.datetime(2028, 2, 29, 0, 0)
    )


def test_next_after_rolls_year_with_nonzero_time() -> None:
    """Year rollover keeps the scheduled hour and minute."""
    expression = CronExpr("30 6 1 1 *")

    assert expression.next_after(datetime.datetime(2026, 6, 1, 7, 0)) == (
        datetime.datetime(2027, 1, 1, 6, 30)
    )

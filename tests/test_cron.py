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

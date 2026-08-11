"""Report windows must be gap-free.

If Tuesday's run fails unnoticed, a rolling 24-hour window silently drops
Tuesday's events from every later report. Anchoring on the last successful run
means the next run re-covers the gap.
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.services.report_window import report_window

NOW = datetime(2026, 8, 8, 6, 0, tzinfo=UTC)
WINDOW_DAYS_ERROR = "window_days must be an integer between 0 and 365"


def test_first_run_falls_back_to_window_days():
    start, end = report_window(None, 7, NOW)

    assert start == datetime(2026, 8, 1, 6, 0, tzinfo=UTC)
    assert end == NOW


def test_subsequent_run_starts_at_last_success():
    last_success = datetime(2026, 8, 7, 6, 0, tzinfo=UTC)

    start, end = report_window(last_success, 7, NOW)

    assert start == last_success
    assert end == NOW


def test_missed_runs_are_covered_by_the_next_window():
    last_success = datetime(2026, 8, 5, 6, 0, tzinfo=UTC)

    start, end = report_window(last_success, 1, NOW)

    assert start == last_success
    assert end == NOW
    assert end - start == timedelta(days=3)


def test_window_days_is_ignored_once_a_success_anchor_exists():
    last_success = datetime(2026, 7, 29, 6, 0, tzinfo=UTC)

    start, _ = report_window(last_success, 1, NOW)

    assert start == last_success


@pytest.mark.parametrize("irrelevant_window_days", [-1, 366, 10**10, True, 7.0, "7"])
def test_invalid_window_days_is_ignored_once_a_success_anchor_exists(
    irrelevant_window_days,
):
    last_success = datetime(2026, 7, 29, 6, 0, tzinfo=UTC)

    start, end = report_window(last_success, irrelevant_window_days, NOW)

    assert start == last_success
    assert end == NOW


def test_future_anchor_is_clamped_to_now():
    future_success = datetime(2026, 8, 13, 6, 0, tzinfo=UTC)

    start, end = report_window(future_success, 7, NOW)

    assert start == NOW
    assert end == NOW


def test_zero_window_days_produces_a_zero_length_range():
    start, end = report_window(None, 0, NOW)

    assert start == NOW
    assert end == NOW


def test_exact_maximum_window_days_is_accepted():
    start, end = report_window(None, 365, NOW)

    assert start == datetime(2025, 8, 8, 6, 0, tzinfo=UTC)
    assert end == NOW


def test_negative_first_run_window_days_is_rejected():
    with pytest.raises(ValueError, match=f"^{WINDOW_DAYS_ERROR}$"):
        report_window(None, -1, NOW)


@pytest.mark.parametrize("window_days", [366, 10**10])
def test_above_maximum_first_run_window_days_is_rejected(window_days):
    with pytest.raises(ValueError, match=f"^{WINDOW_DAYS_ERROR}$"):
        report_window(None, window_days, NOW)


@pytest.mark.parametrize("window_days", [True, False, 7.0, "7", None])
def test_non_integer_first_run_window_days_is_rejected(window_days):
    with pytest.raises(ValueError, match=f"^{WINDOW_DAYS_ERROR}$"):
        report_window(None, window_days, NOW)


def test_aware_non_utc_inputs_are_normalized_to_utc():
    gmt_plus_eight = timezone(timedelta(hours=8))
    local_now = datetime(2026, 8, 8, 14, 0, tzinfo=gmt_plus_eight)
    local_success = datetime(2026, 8, 7, 14, 0, tzinfo=gmt_plus_eight)

    start, end = report_window(local_success, 7, local_now)

    assert start == datetime(2026, 8, 7, 6, 0, tzinfo=UTC)
    assert end == NOW
    assert start.tzinfo is UTC
    assert end.tzinfo is UTC


def test_naive_now_is_rejected():
    with pytest.raises(ValueError, match="now must be timezone-aware"):
        report_window(None, 7, datetime(2026, 8, 8, 6, 0))


def test_naive_last_success_is_rejected():
    with pytest.raises(ValueError, match="last_success_at must be timezone-aware"):
        report_window(datetime(2026, 8, 7, 6, 0), 7, NOW)

"""Gap-free report window computation. Pure: no database or clock access."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

_MAX_WINDOW_DAYS = 365
_WINDOW_DAYS_ERROR = "window_days must be an integer between 0 and 365"


def _as_utc(value: datetime, *, name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value.astimezone(UTC)


def report_window(
    last_success_at: datetime | None,
    window_days: int,
    now: datetime,
) -> tuple[datetime, datetime]:
    """Return a UTC `(start, end)` window anchored on the last successful run."""
    end = _as_utc(now, name="now")
    if last_success_at is None:
        if type(window_days) is not int or not 0 <= window_days <= _MAX_WINDOW_DAYS:
            raise ValueError(_WINDOW_DAYS_ERROR)
        start = end - timedelta(days=window_days)
    else:
        start = _as_utc(last_success_at, name="last_success_at")

    return min(start, end), end

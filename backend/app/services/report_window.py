"""Gap-free report window computation. Pure: no database or clock access."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta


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
        start = end - timedelta(days=max(window_days, 0))
    else:
        start = _as_utc(last_success_at, name="last_success_at")

    return min(start, end), end

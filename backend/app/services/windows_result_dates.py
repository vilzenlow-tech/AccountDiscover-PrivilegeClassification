"""Normalize Windows account dates after validating the uploaded wire checksums."""
import re
from datetime import UTC, datetime, timedelta


DATE_FIELDS = (
    "last_login", "password_last_changed", "password_expires_at",
    "account_expires_at", "platform_created_at",
)
WINDOWS_DATE = re.compile(r"/Date\((-?\d+)(?:([+-])(\d{2})(\d{2}))?\)/")
INVALID_DATE_WARNING = "Invalid Windows account datetime treated as unknown"


def normalize_account_dates(account: dict) -> bool:
    """Return whether a string date was invalid; leave non-string validation strict."""
    invalid = False
    for field in DATE_FIELDS:
        value = account.get(field)
        if not isinstance(value, str):
            continue
        try:
            match = WINDOWS_DATE.fullmatch(value)
            if match:
                if match[2] and (int(match[3]) > 23 or int(match[4]) > 59):
                    raise ValueError("Invalid offset")
                # The suffix describes the original timezone. The epoch value is
                # already UTC, so applying that offset again would shift the date.
                parsed = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=int(match[1]))
            else:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            account[field] = parsed.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            account[field] = None
            invalid = True
    return invalid

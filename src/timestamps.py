import re
from datetime import datetime, timedelta, timezone


DEFAULT_YEAR = 2026
DEFAULT_UTC_OFFSET = "+00:00"


def parse_utc_offset(offset):
    """Convert a UTC offset string into a timezone object."""

    if not isinstance(offset, str):
        raise ValueError("UTC offset must be a string.")

    match = re.fullmatch(
        r"([+-])(\d{2}):(\d{2})",
        offset.strip()
    )

    if not match:
        raise ValueError(
            "UTC offset must use the format +HH:MM or -HH:MM."
        )

    sign, hours, minutes = match.groups()

    hours = int(hours)
    minutes = int(minutes)

    if hours > 14 or minutes > 59:
        raise ValueError("Invalid UTC offset.")

    if hours == 14 and minutes != 0:
        raise ValueError("UTC offset cannot exceed 14 hours.")

    total_minutes = hours * 60 + minutes

    if sign == "-":
        total_minutes = -total_minutes

    return timezone(
        timedelta(minutes=total_minutes)
    )


def normalize_timestamp(
    timestamp,
    year=DEFAULT_YEAR,
    utc_offset=DEFAULT_UTC_OFFSET
):
    """Convert a legacy syslog timestamp to UTC."""

    if (
        not isinstance(year, int)
        or isinstance(year, bool)
        or not 1 <= year <= 9999
    ):
        raise ValueError("Invalid log year.")

    source_timezone = parse_utc_offset(utc_offset)

    local_time = datetime.strptime(
        f"{year} {timestamp}",
        "%Y %b %d %H:%M:%S"
    )

    local_time = local_time.replace(
        tzinfo=source_timezone
    )

    return local_time.astimezone(timezone.utc)


def normalize_timestamp_iso(
    timestamp,
    year=DEFAULT_YEAR,
    utc_offset=DEFAULT_UTC_OFFSET
):
    """Return a normalized ISO 8601 UTC timestamp."""

    return normalize_timestamp(
        timestamp,
        year,
        utc_offset
    ).isoformat()


def parse_stored_timestamp(timestamp):
    """Read a timezone-aware ISO 8601 timestamp."""

    event_time = datetime.fromisoformat(timestamp)

    if event_time.tzinfo is None:
        raise ValueError(
            "Stored timestamp must include timezone information."
        )

    return event_time.astimezone(timezone.utc)
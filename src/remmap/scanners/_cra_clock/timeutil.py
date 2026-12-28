"""Deterministic ISO 8601 parsing and deadline arithmetic (stdlib only)."""

from __future__ import annotations

import calendar
import re
from datetime import datetime, timedelta, timezone

_ISO_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:?\d{2})?$"
)


class TimeParseError(ValueError):
    pass


def parse_iso(value: str, label: str = "timestamp") -> tuple[datetime, bool]:
    """Parse an ISO 8601 timestamp and return (UTC datetime, assumed_utc).

    A timestamp without an offset is treated as UTC and flagged as assumed.
    """
    if not isinstance(value, str) or not _ISO_RE.match(value.strip()):
        raise TimeParseError(
            f"Invalid {label}: {value!r}. Use ISO 8601, e.g. 2026-09-11T08:00:00Z"
        )
    text = value.strip().replace(" ", "T")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TimeParseError(f"Invalid {label}: {value!r} ({exc})") from exc
    assumed = dt.tzinfo is None
    if assumed:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc), assumed


def fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def add_months(dt: datetime, months: int) -> datetime:
    """Add calendar months, clamping to the last day of the target month."""
    month_index = dt.month - 1 + months
    year = dt.year + month_index // 12
    month = month_index % 12 + 1
    day = min(dt.day, calendar.monthrange(year, month)[1])
    return dt.replace(year=year, month=month, day=day)


def hours_between(a: datetime, b: datetime) -> float:
    return (b - a).total_seconds() / 3600.0


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


__all__ = [
    "TimeParseError",
    "parse_iso",
    "fmt_utc",
    "add_months",
    "hours_between",
    "utc_now",
    "timedelta",
]

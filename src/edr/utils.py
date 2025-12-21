"""Utilities for time parsing and safe file access."""

from __future__ import annotations

import datetime as dt
import time
from collections import deque
from typing import Deque, Iterable, Optional


AUTH_LOG_PATH = "/var/log/auth.log"


def now_local() -> dt.datetime:
    return dt.datetime.now().astimezone()


def parse_auth_timestamp(line: str, reference: Optional[dt.datetime] = None) -> Optional[dt.datetime]:
    """Parse auth.log syslog timestamp into a timezone-aware datetime."""
    if reference is None:
        reference = now_local()

    parts = line.split()
    if len(parts) < 3:
        return None

    # Auth log format: "Jan  1 12:34:56 ..."
    stamp = " ".join(parts[0:3])
    try:
        parsed = dt.datetime.strptime(stamp, "%b %d %H:%M:%S")
    except ValueError:
        return None

    # Assume current year and local timezone.
    candidate = parsed.replace(year=reference.year, tzinfo=reference.tzinfo)
    # Handle year rollover if log line appears slightly in the future.
    if candidate - reference > dt.timedelta(days=1):
        candidate = candidate.replace(year=reference.year - 1)
    return candidate


def parse_ausearch_time(line: str) -> Optional[dt.datetime]:
    """Parse an ausearch time-> line into a timezone-aware datetime."""
    # Example: time->Mon Jan  1 12:34:56 2024
    if not line.startswith("time->"):
        return None
    stamp = line.split("time->", 1)[1].strip()
    try:
        parsed = dt.datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return parsed.replace(tzinfo=dt.timezone.utc).astimezone()


def tail_lines(path: str, lines: int) -> Deque[str]:
    """Return the last N lines from a file."""
    buf: Deque[str] = deque(maxlen=lines)
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            buf.append(line)
    return buf


def follow_file(path: str) -> Iterable[str]:
    """Yield new lines as they are appended to a file."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        handle.seek(0, 2)
        while True:
            line = handle.readline()
            if line:
                yield line
            else:
                time.sleep(0.5)


def friendly_authlog_error(exc: Exception) -> str:
    if isinstance(exc, PermissionError):
        return (
            "Permission denied reading /var/log/auth.log. "
            "Try running with sudo."
        )
    if isinstance(exc, FileNotFoundError):
        return "/var/log/auth.log not found on this system."
    return f"Unable to read /var/log/auth.log: {exc}"

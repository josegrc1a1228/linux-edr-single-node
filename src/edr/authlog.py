"""Auth log parsing and tailing."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Dict, Iterable, List, Tuple

from .utils import AUTH_LOG_PATH, friendly_authlog_error, now_local, parse_auth_timestamp, tail_lines, follow_file


def _extract_ssh_user(line: str) -> str | None:
    if "Failed password for" in line or "Accepted" in line:
        parts = line.split(" for ", 1)
        if len(parts) < 2:
            return None
        rest = parts[1]
        if rest.startswith("invalid user "):
            rest = rest[len("invalid user ") :]
        return rest.split()[0]
    return None


def _extract_sudo_user(line: str) -> str | None:
    if "sudo:" not in line:
        return None
    if "user=" in line:
        after = line.split("user=", 1)[1]
        return after.split()[0].strip(";")
    return None


def tail_auth_log() -> int:
    """Tail auth.log and print lines with ISO timestamps."""
    try:
        for line in follow_file(AUTH_LOG_PATH):
            stamp = parse_auth_timestamp(line) or now_local()
            iso = stamp.isoformat(timespec="seconds")
            print(f"{iso} {line.rstrip()}")
    except KeyboardInterrupt:
        print("\nStopped tailing auth.log")
    except Exception as exc:
        print(friendly_authlog_error(exc))
        return 1
    return 0


def scan_auth_log(lines: int) -> int:
    """Scan last N lines of auth.log and print summary counts."""
    try:
        tail = list(tail_lines(AUTH_LOG_PATH, lines))
    except Exception as exc:
        print(friendly_authlog_error(exc))
        return 1

    failed_sudo = 0
    failed_ssh = 0
    success_ssh = 0
    user_counter: Counter[str] = Counter()

    for line in tail:
        if "sudo: pam_unix(sudo:auth): authentication failure" in line:
            failed_sudo += 1
            user = _extract_sudo_user(line)
            if user:
                user_counter[user] += 1
        if "sshd" in line and "Failed" in line:
            if "Failed password" in line or "Failed publickey" in line:
                failed_ssh += 1
                user = _extract_ssh_user(line)
                if user:
                    user_counter[user] += 1
        if "sshd" in line and "Accepted" in line:
            if "Accepted password" in line or "Accepted publickey" in line:
                success_ssh += 1

    print(f"Auth log scan (last {lines} lines)")
    print(f"Failed sudo attempts: {failed_sudo}")
    print(f"Failed SSH logins: {failed_ssh}")
    print(f"Successful SSH logins: {success_ssh}")

    if user_counter:
        print("Top users by failed auth attempts:")
        for user, count in user_counter.most_common(5):
            print(f"  {user}: {count}")
    else:
        print("Top users by failed auth attempts: none")

    return 0


def failed_auth_within(lines: Iterable[str], window_minutes: int) -> Tuple[int, int, Counter[str]]:
    """Return failed sudo/ssh counts within a time window from log lines."""
    cutoff = now_local() - dt.timedelta(minutes=window_minutes)
    failed_sudo = 0
    failed_ssh = 0
    user_counter: Counter[str] = Counter()

    for line in lines:
        stamp = parse_auth_timestamp(line)
        if not stamp or stamp < cutoff:
            continue

        # Failed sudo attempts (Ubuntu formats)
        if "sudo:" in line and (
            "pam_unix(sudo:auth): authentication failure" in line
            or "incorrect password attempts" in line
        ):
            failed_sudo += 1
            user = _extract_sudo_user(line)
            if user:
                user_counter[user] += 1

        # Failed SSH attempts
        if "sshd" in line and ("Failed password" in line or "Failed publickey" in line):
            failed_ssh += 1
            user = _extract_ssh_user(line)
            if user:
                user_counter[user] += 1

    return failed_sudo, failed_ssh, user_counter


def tail_auth_lines(max_lines: int) -> List[str]:
    """Return last max_lines from auth log, or empty list if unreadable."""
    try:
        return list(tail_lines(AUTH_LOG_PATH, max_lines))
    except Exception:
        return []


def tail_auth_follow() -> None:
    """Follow auth log like `tail -f` and print new lines."""
    for line in follow_file(AUTH_LOG_PATH):
        print(line.rstrip())


def scan_auth(max_lines: int) -> Tuple[int, int, int, Counter[str]]:
    """
    Scan last max_lines lines of auth.log.
    Returns: failed_sudo, failed_ssh, success_ssh, user_counter
    """
    lines = tail_auth_lines(max_lines)

    failed_sudo = 0
    failed_ssh = 0
    success_ssh = 0
    user_counter: Counter[str] = Counter()

    for line in lines:
        # sudo failures
        if "sudo:" in line and (
            "pam_unix(sudo:auth): authentication failure" in line
            or "incorrect password attempts" in line
        ):
            failed_sudo += 1
            user = _extract_sudo_user(line)
            if user:
                user_counter[user] += 1

        # ssh failures/success
        if "sshd" in line and ("Failed password" in line or "Failed publickey" in line):
            failed_ssh += 1
            user = _extract_ssh_user(line)
            if user:
                user_counter[user] += 1

        if "sshd" in line and "Accepted" in line:
            success_ssh += 1

    return failed_sudo, failed_ssh, success_ssh, user_counter


def parse_auth_timestamp(line: str) -> dt.datetime | None:
    """
    Parse Ubuntu auth.log timestamps.

    Supports:
    - ISO 8601 (Ubuntu default):
      2025-12-20T19:57:30.836549-05:00
    """
    if not line:
        return None

    # Timestamp is the first token
    first = line.split(" ", 1)[0]

    try:
        ts = dt.datetime.fromisoformat(first)
        # Ensure timezone-aware
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        return ts
    except Exception:
        return None

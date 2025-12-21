"""Simple detection logic for demo alerts."""

from __future__ import annotations

from collections import Counter
from typing import List

from . import audit
from .authlog import failed_auth_within, tail_auth_lines
from .utils import AUTH_LOG_PATH, friendly_authlog_error


def detect(window_minutes: int, sudo_fail_threshold: int, ssh_fail_threshold: int) -> int:
    """Run basic detections and print alerts."""
    print("Detection window:", window_minutes, "minutes")

    try:
        auth_lines = tail_auth_lines(5000)
        if not auth_lines:
            print(f"No auth log data available from {AUTH_LOG_PATH}")
        failed_sudo, failed_ssh, users = failed_auth_within(auth_lines, window_minutes)
    except Exception as exc:
        print(friendly_authlog_error(exc))
        failed_sudo = failed_ssh = 0
        users = Counter()

    if failed_sudo >= sudo_fail_threshold:
        print(f"ALERT: Failed sudo attempts {failed_sudo} (threshold {sudo_fail_threshold})")
    else:
        print(f"OK: Failed sudo attempts {failed_sudo} (threshold {sudo_fail_threshold})")

    if failed_ssh >= ssh_fail_threshold:
        print(f"ALERT: Failed SSH logins {failed_ssh} (threshold {ssh_fail_threshold})")
    else:
        print(f"OK: Failed SSH logins {failed_ssh} (threshold {ssh_fail_threshold})")

    if users:
        print("Top failed auth users:")
        for user, count in users.most_common(5):
            print(f"  {user}: {count}")

    try:
        recent = audit.recent_events(window_minutes)
    except audit.AusearchError as exc:
        print(str(exc))
        return 0

    top = audit.top_commands(recent, limit=5)
    if top:
        print("Top executed commands:")
        for entry in top:
            print(f"  {entry}")
    else:
        print("Top executed commands: none")

    return 0

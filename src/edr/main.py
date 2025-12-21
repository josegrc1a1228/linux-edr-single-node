"""CLI entrypoint for Linux EDR."""

from __future__ import annotations

import argparse

from . import audit
from .authlog import scan_auth_log, tail_auth_log
from .detections import detect


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="edr", description="Linux EDR single-node demo")
    subparsers = parser.add_subparsers(dest="command", required=True)

    auth_tail = subparsers.add_parser("auth-tail", help="Tail /var/log/auth.log")
    auth_tail.set_defaults(func=lambda args: tail_auth_log())

    auth_scan = subparsers.add_parser("auth-scan", help="Scan recent auth log lines")
    auth_scan.add_argument("--lines", type=int, default=200, help="Number of lines to scan")
    auth_scan.set_defaults(func=lambda args: scan_auth_log(args.lines))

    audit_recent = subparsers.add_parser("audit-recent", help="Show recent auditd exec events")
    audit_recent.add_argument("--minutes", type=int, default=60, help="Time window in minutes")
    audit_recent.set_defaults(func=_run_audit_recent)

    detect_cmd = subparsers.add_parser("detect", help="Run simple detections")
    detect_cmd.add_argument("--window-minutes", type=int, default=60)
    detect_cmd.add_argument("--sudo-fail-threshold", type=int, default=3)
    detect_cmd.add_argument("--ssh-fail-threshold", type=int, default=5)
    detect_cmd.set_defaults(func=_run_detect)

    return parser


def _run_audit_recent(args: argparse.Namespace) -> int:
    try:
        events = audit.recent_events(args.minutes)
    except audit.AusearchError as exc:
        print(str(exc))
        return 1
    events.sort(key=lambda e: e.get("time", ""), reverse=True)
    print(audit.format_events_table(events, limit=25))
    return 0


def _run_detect(args: argparse.Namespace) -> int:
    return detect(args.window_minutes, args.sudo_fail_threshold, args.ssh_fail_threshold)


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    rc = args.func(args)
    raise SystemExit(rc)


if __name__ == "__main__":
    main()

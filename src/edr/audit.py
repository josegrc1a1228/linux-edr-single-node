from __future__ import annotations

import datetime as dt
import re
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple
from collections import Counter


class AusearchError(RuntimeError):
    """Raised when ausearch is missing or fails."""
    pass


@dataclass(frozen=True)
class AuditEvent:
    time: dt.datetime
    uid: Optional[str]
    auid: Optional[str]
    comm: Optional[str]
    exe: Optional[str]
    proctitle: Optional[str]


def _now_local() -> dt.datetime:
    return dt.datetime.now().astimezone()


# Example:
# type=SYSCALL msg=audit(12/20/2025 19:36:33.662:719) : ... auid=adminn uid=root ... comm=sudo exe=/usr/bin/sudo ...
_AUDIT_TS_RE = re.compile(r"msg=audit\((\d{2}/\d{2}/\d{4}) (\d{2}:\d{2}:\d{2})(?:\.\d+)?:\d+\)")
_UID_RE = re.compile(r"\buid=([^\s]+)\b")
_AUID_RE = re.compile(r"\bauid=([^\s]+)\b")
_COMM_RE = re.compile(r"\bcomm=([^\s]+)\b")
_EXE_RE = re.compile(r"\bexe=([^\s]+)\b")
_PROCTITLE_RE = re.compile(r"\bproctitle=(.+)$")


def _parse_audit_ts_from_line(line: str) -> Optional[dt.datetime]:
    """
    Parse timestamp from msg=audit(12/20/2025 19:36:33.662:719)
    Returns tz-aware local time.
    """
    m = _AUDIT_TS_RE.search(line)
    if not m:
        return None
    date_s, time_s = m.group(1), m.group(2)
    try:
        t = dt.datetime.strptime(f"{date_s} {time_s}", "%m/%d/%Y %H:%M:%S")
        return t.replace(tzinfo=_now_local().tzinfo)
    except Exception:
        return None


def _run_ausearch_exec_monitor() -> str:
    if shutil.which("ausearch") is None:
        raise AusearchError("ausearch not found. Install auditd: sudo apt install auditd")

    # -i gives the human-friendly output you pasted (with msg=audit(MM/DD/YYYY ...))
    cmd = ["ausearch", "-k", "exec_monitor", "-i"]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    if proc.returncode != 0 and not (proc.stdout or "").strip():
        err = (proc.stderr or "").strip()
        raise AusearchError(f"ausearch failed (code {proc.returncode}). {err}".strip())

    return proc.stdout or ""


def _parse_ausearch_output(text: str) -> List[AuditEvent]:
    """
    Parse ausearch -i output.
    Records are separated by '----' lines.
    We pull time from msg=audit(...), and comm/exe/uid/auid from the SYSCALL line.
    """
    events: List[AuditEvent] = []
    if not text.strip():
        return events

    # Records start with "----"
    records = re.split(r"^\s*----\s*$", text, flags=re.MULTILINE)

    for rec in records:
        rec = rec.strip()
        if not rec:
            continue

        lines = rec.splitlines()

        event_time: Optional[dt.datetime] = None
        uid: Optional[str] = None
        auid: Optional[str] = None
        comm: Optional[str] = None
        exe: Optional[str] = None
        proctitle: Optional[str] = None

        # 1) Find a timestamp from any line that contains msg=audit(...)
        for line in lines:
            t = _parse_audit_ts_from_line(line)
            if t:
                event_time = t
                break

        # 2) Find SYSCALL line (best source for comm/exe/uid/auid)
        for line in lines:
            if "type=SYSCALL" not in line:
                continue

            m_uid = _UID_RE.search(line)
            m_auid = _AUID_RE.search(line)
            m_comm = _COMM_RE.search(line)
            m_exe = _EXE_RE.search(line)

            uid = m_uid.group(1) if m_uid else None
            auid = m_auid.group(1) if m_auid else None
            comm = m_comm.group(1) if m_comm else None
            exe = m_exe.group(1) if m_exe else None
            break

        # 3) PROCTITLE (optional)
        for line in lines:
            if "type=PROCTITLE" not in line:
                continue
            m = _PROCTITLE_RE.search(line)
            if m:
                proctitle = m.group(1).strip()
            break

        # Skip unusable records
        if event_time is None:
            continue
        if comm is None and exe is None:
            continue

        events.append(
            AuditEvent(
                time=event_time,
                uid=uid,
                auid=auid,
                comm=comm,
                exe=exe,
                proctitle=proctitle,
            )
        )

    # newest first
    events.sort(key=lambda e: e.time, reverse=True)
    return events


def all_events() -> List[AuditEvent]:
    return _parse_ausearch_output(_run_ausearch_exec_monitor())


def recent_events(minutes: int):
    cutoff = _now_local() - dt.timedelta(minutes=minutes)
    events = [e for e in all_events() if e.time >= cutoff]

    # Convert to dicts for main.py compatibility
    out = []
    for e in events:
        out.append(
            {
                "time": e.time.strftime("%Y-%m-%d %H:%M:%S"),
                "uid": e.uid or "",
                "auid": e.auid or "",
                "comm": e.comm or "",
                "exe": e.exe or "",
                "proctitle": e.proctitle or "",
            }
        )
    return out


def format_events_table(events, limit: int = 25) -> str:
    rows: List[str] = []
    rows.append("Time                   UID   AUID  Comm              Exe                             Proctitle")
    rows.append("-" * 94)

    for e in list(events)[:limit]:
        t = str(e.get("time", ""))[:19]
        uid = str(e.get("uid", ""))
        auid = str(e.get("auid", ""))

        comm = str(e.get("comm", ""))[:16].ljust(16)
        exe = str(e.get("exe", ""))[:31].ljust(31)
        proctitle = str(e.get("proctitle", ""))[:40]

        rows.append(f"{t:<20} {uid:>4}  {auid:>4}  {comm}  {exe}  {proctitle}")

    return "\n".join(rows)

def top_commands(events, limit: int = 5):
    """
    Return the most frequently executed commands from audit events.
    Filters noisy tooling and summarizes by command basename.
    """
    NOISE = {"tr", "cut", "dash", "getopt"}

    c = Counter()

    for e in events:
        # Prefer full executable path, fallback to comm
        cmd = e.get("exe") or e.get("comm")
        if not cmd:
            continue

        cmd = str(cmd)

        # Ignore Codex + other noisy tooling
        if "codex" in cmd:
            continue

        name = os.path.basename(cmd)

        # Ignore common shell helper noise
        if name in NOISE:
            continue

        c[name] += 1

    return c.most_common(limit)

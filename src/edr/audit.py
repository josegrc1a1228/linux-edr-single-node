from __future__ import annotations

import datetime as dt
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional

class AusearchError(RuntimeError):
    """Raised when ausearch is missing or fails."""
    pass

@dataclass(frozen=True)
class AuditEvent:
    time: dt.datetime
    uid: Optional[int]
    auid: Optional[int]
    comm: Optional[str]
    exe: Optional[str]
    proctitle: Optional[str]


def _now_local() -> dt.datetime:
    """Timezone-aware local now."""
    return dt.datetime.now().astimezone()


def _parse_ausearch_time(line: str) -> Optional[dt.datetime]:
    """
    Parse ausearch human time line:
      time->Sat Dec 20 20:17:34 2025
    """
    if not line.startswith("time->"):
        return None
    raw = line[len("time->") :].strip()
    try:
        t = dt.datetime.strptime(raw, "%a %b %d %H:%M:%S %Y")
        # ausearch time is effectively local
        return t.replace(tzinfo=_now_local().tzinfo)
    except Exception:
        return None


_UID_RE = re.compile(r"\buid=(\d+)\b")
_AUID_RE = re.compile(r"\bauid=(\d+)\b")
_COMM_RE = re.compile(r'comm="([^"]+)"')
_EXE_RE = re.compile(r'exe="([^"]+)"')
# With -i, proctitle may be decoded; without it, it's hex. We'll accept either.
_PROCTITLE_RE = re.compile(r"\bproctitle=(.+)$")


def _parse_int(regex: re.Pattern[str], s: str) -> Optional[int]:
    m = regex.search(s)
    if not m:
        return None
    try:
        return int(m.group(1))
    except Exception:
        return None


def _parse_str(regex: re.Pattern[str], s: str) -> Optional[str]:
    m = regex.search(s)
    if not m:
        return None
    val = m.group(1).strip()
    return val if val else None


def _run_ausearch_exec_monitor() -> str:
    """
    Run ausearch for exec_monitor key. Uses -i for interpreted output where possible.
    Returns stdout text.
    """
    if shutil.which("ausearch") is None:
        raise AusearchError("ausearch not found. Install auditd: sudo apt install auditd")

    cmd = ["ausearch", "-k", "exec_monitor", "-i"]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    # ausearch sometimes returns non-zero even with output, but usually 0 is success.
    if proc.returncode != 0 and not proc.stdout:
        err = (proc.stderr or "").strip()
        raise AusearchError(f"ausearch failed (code {proc.returncode}). {err}".strip())

    return proc.stdout or ""


def _parse_ausearch_output(text: str) -> List[AuditEvent]:
    """
    Parse ausearch output into AuditEvent records.
    Records are separated by lines containing "----".
    Within each record we expect:
      - a 'time->...' line
      - a SYSCALL line containing comm/exe/uid/auid
      - optionally a PROCTITLE line
    """
    events: List[AuditEvent] = []
    if not text.strip():
        return events

    # Split records on lines that are exactly "----" (possibly with whitespace)
    records = re.split(r"^\s*----\s*$", text, flags=re.MULTILINE)

    for rec in records:
        rec = rec.strip()
        if not rec:
            continue

        lines = rec.splitlines()

        event_time: Optional[dt.datetime] = None
        uid: Optional[int] = None
        auid: Optional[int] = None
        comm: Optional[str] = None
        exe: Optional[str] = None
        proctitle: Optional[str] = None

        # 1) time-> line
        for line in lines:
            t = _parse_ausearch_time(line.strip())
            if t:
                event_time = t
                break

        # 2) SYSCALL line (contains the useful fields)
        for line in lines:
            if "type=SYSCALL" not in line:
                continue
            # Extract fields
            uid = _parse_int(_UID_RE, line)
            auid = _parse_int(_AUID_RE, line)
            comm = _parse_str(_COMM_RE, line)
            exe = _parse_str(_EXE_RE, line)
            break

        # 3) PROCTITLE line (optional)
        for line in lines:
            if "type=PROCTITLE" not in line:
                continue
            # Prefer interpreted proctitle if present, otherwise whatever follows proctitle=
            m = _PROCTITLE_RE.search(line)
            if m:
                proctitle = m.group(1).strip()
            break

        # If no time or no syscall, skip (can't use)
        if event_time is None:
            continue
        if comm is None and exe is None and uid is None and auid is None:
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

    # Sort newest first
    events.sort(key=lambda e: e.time, reverse=True)
    return events


def get_recent_events(minutes: int) -> List[AuditEvent]:
    """Return exec_monitor audit events within last `minutes` minutes."""
    cutoff = _now_local() - dt.timedelta(minutes=minutes)
    text = _run_ausearch_exec_monitor()
    events = _parse_ausearch_output(text)
    return [e for e in events if e.time >= cutoff]


def print_recent(minutes: int, limit: int = 25) -> None:
    """Print a table of recent exec_monitor audit events."""
    events = get_recent_events(minutes)[:limit]

    # Header
    print("Time                   UID   AUID  Comm              Exe                             Proctitle")
    print("-" * 94)

    for e in events:
        t = e.time.strftime("%Y-%m-%d %H:%M:%S")
        uid = "" if e.uid is None else str(e.uid)
        auid = "" if e.auid is None else str(e.auid)
        comm = (e.comm or "")[:16].ljust(16)
        exe = (e.exe or "")[:31].ljust(31)
        proctitle = (e.proctitle or "")[:40]
        print(f"{t:<20} {uid:>4}  {auid:>4}  {comm}  {exe}  {proctitle}")

def format_events_table(events, limit: int = 25) -> str:
    """
    Return a formatted table string for a list of AuditEvent-like objects.
    Expected attributes: time, uid, auid, comm, exe, proctitle
    """
    rows = []
    header = "Time                   UID   AUID  Comm              Exe                             Proctitle"
    sep = "-" * 94
    rows.append(header)
    rows.append(sep)

    for e in list(events)[:limit]:
        # time may be datetime; fall back to string
        if hasattr(e, "time") and isinstance(e.time, dt.datetime):
            t = e.time.strftime("%Y-%m-%d %H:%M:%S")
        else:
            t = str(getattr(e, "time", ""))

        uid = "" if getattr(e, "uid", None) is None else str(e.uid)
        auid = "" if getattr(e, "auid", None) is None else str(e.auid)

        comm = (getattr(e, "comm", "") or "")
        exe = (getattr(e, "exe", "") or "")
        proctitle = (getattr(e, "proctitle", "") or "")

        comm = comm[:16].ljust(16)
        exe = exe[:31].ljust(31)
        proctitle = proctitle[:40]

        rows.append(f"{t:<20} {uid:>4}  {auid:>4}  {comm}  {exe}  {proctitle}")

    return "\n".join(rows)


# Backwards-compatible alias (in case main.py calls a different name)
audit_recent = print_recent

# Compatibility with main.py expectations
def recent_events(minutes: int):
    return get_recent_events(minutes)

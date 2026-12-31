"""Parsing helpers for syslog-style SSH authentication logs.

Only structural parsing is performed here: timestamps, event kind, user,
source IP, and invalid-user flag. No network access is ever made and no
line is executed or shelled out.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EventKind(str, Enum):
    FAILED_PASSWORD = "failed_password"
    ACCEPTED_PASSWORD = "accepted_password"
    ACCEPTED_PUBLICKEY = "accepted_publickey"
    INVALID_USER = "invalid_user"
    CONNECTION_CLOSED = "connection_closed"
    OTHER = "other"


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime | None
    kind: EventKind
    user: str | None = None
    source_ip: str | None = None
    port: int | None = None
    invalid_user: bool = False
    raw: str = ""


# "Dec 10 06:55:04 host sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2"
_LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<msg>.*)$"
)

_FROM_RE = re.compile(r"\bfrom\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
_FOR_INVALID_RE = re.compile(r"for invalid user (?P<user>\S+)")
_FOR_RE = re.compile(r"\bfor (?P<user>\S+) from")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_line(line: str, *, default_year: int | None = None) -> LogEvent:
    """Parse one log line. Malformed lines yield ``EventKind.OTHER`` (never raises)."""
    raw = line.rstrip("\n")
    match = _LINE_RE.match(raw)
    if not match:
        return LogEvent(timestamp=None, kind=EventKind.OTHER, raw=raw)

    msg = match.group("msg")
    kind = EventKind.OTHER
    if "Failed password" in msg:
        kind = EventKind.FAILED_PASSWORD
    elif "Accepted password" in msg:
        kind = EventKind.ACCEPTED_PASSWORD
    elif "Accepted publickey" in msg:
        kind = EventKind.ACCEPTED_PUBLICKEY
    elif "Connection closed" in msg or "Connection reset" in msg:
        kind = EventKind.CONNECTION_CLOSED

    invalid = "invalid user" in msg
    if invalid and kind is EventKind.FAILED_PASSWORD:
        # keep FAILED_PASSWORD as primary kind; flag is on the event
        pass
    user_match = _FOR_INVALID_RE.search(msg) or _FOR_RE.search(msg)
    from_match = _FROM_RE.search(msg)

    source_ip = None
    port = None
    if from_match and _is_valid_ip(from_match.group("ip")):
        source_ip = from_match.group("ip")
        port = int(from_match.group("port"))

    timestamp = None
    year = default_year or datetime.now().year
    mon = _MONTHS.get(match.group("mon"))
    if mon:
        try:
            hour, minute, second = (int(p) for p in match.group("hms").split(":"))
            timestamp = datetime(year, mon, int(match.group("day")),
                                 hour, minute, second)
        except ValueError:
            timestamp = None

    return LogEvent(
        timestamp=timestamp,
        kind=kind,
        user=user_match.group("user") if user_match else None,
        source_ip=source_ip,
        port=port,
        invalid_user=invalid,
        raw=raw,
    )


def parse_lines(lines, *, default_year: int | None = None) -> list[LogEvent]:
    """Parse an iterable of lines, skipping blank ones."""
    return [parse_line(l, default_year=default_year) for l in lines if l.strip()]

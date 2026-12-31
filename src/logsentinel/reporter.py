"""Report rendering: human-readable text and machine-readable JSON."""

from __future__ import annotations

import json
from dataclasses import asdict

from .detector import Alert


def to_text(alerts: list[Alert]) -> str:
    if not alerts:
        return "No brute-force or spraying patterns detected.\n"
    lines = [f"Detected {len(alerts)} alert(s):", ""]
    for a in alerts:
        lines.append(f"[{a.kind}] {a.source_ip}")
        lines.append(f"  events={a.event_count} distinct_users={a.distinct_users}")
        lines.append(f"  first={a.first_seen} last={a.last_seen}")
        if a.users:
            lines.append(f"  users={', '.join(a.users)}")
        lines.append("")
    return "\n".join(lines)


def to_json(alerts: list[Alert]) -> str:
    return json.dumps({"alerts": [asdict(a) for a in alerts]}, indent=2) + "\n"

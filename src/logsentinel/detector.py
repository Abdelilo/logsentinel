"""Sliding-window brute-force detection over parsed events.

Pure, deterministic logic with no I/O. An alert fires when one source IP
accumulates at least ``threshold`` failed-password events within
``window_seconds``, or attempts at least ``user_spray_threshold`` distinct
usernames within the window (password spraying).
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from .parser import EventKind, LogEvent


@dataclass(frozen=True)
class Alert:
    source_ip: str
    kind: str  # "brute_force" | "password_spraying" | "success_after_failures"
    event_count: int
    distinct_users: int
    first_seen: str | None
    last_seen: str | None
    users: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DetectionConfig:
    threshold: int = 10
    window_seconds: int = 600
    user_spray_threshold: int = 5

    def __post_init__(self) -> None:
        if self.threshold < 1:
            raise ValueError("threshold must be >= 1")
        if self.window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        if self.user_spray_threshold < 1:
            raise ValueError("user_spray_threshold must be >= 1")


def detect(events: list[LogEvent],
           config: DetectionConfig | None = None) -> list[Alert]:
    cfg = config or DetectionConfig()
    failures: dict[str, deque[LogEvent]] = defaultdict(deque)
    alerts: list[Alert] = []
    alerted: set[tuple[str, str]] = set()
    failed_counts: dict[str, int] = defaultdict(int)

    def _window(window: deque[LogEvent], now) -> None:
        cutoff = now.timestamp() - cfg.window_seconds if now else None
        while window and cutoff is not None and window[0].timestamp \
                and window[0].timestamp.timestamp() < cutoff:
            window.popleft()

    for ev in events:
        if ev.source_ip is None or ev.timestamp is None:
            continue
        if ev.kind is EventKind.FAILED_PASSWORD:
            failed_counts[ev.source_ip] += 1
            window = failures[ev.source_ip]
            window.append(ev)
            _window(window, ev.timestamp)
            users = {e.user for e in window if e.user}
            if len(window) >= cfg.threshold and \
                    (ev.source_ip, "brute_force") not in alerted:
                alerted.add((ev.source_ip, "brute_force"))
                alerts.append(Alert(
                    ev.source_ip, "brute_force", len(window), len(users),
                    window[0].timestamp.isoformat(), ev.timestamp.isoformat(),
                    tuple(sorted(users))))
            if len(users) >= cfg.user_spray_threshold and \
                    (ev.source_ip, "password_spraying") not in alerted:
                alerted.add((ev.source_ip, "password_spraying"))
                alerts.append(Alert(
                    ev.source_ip, "password_spraying", len(window), len(users),
                    window[0].timestamp.isoformat(), ev.timestamp.isoformat(),
                    tuple(sorted(users))))
        elif ev.kind in (EventKind.ACCEPTED_PASSWORD, EventKind.ACCEPTED_PUBLICKEY):
            if failed_counts[ev.source_ip] >= cfg.threshold and \
                    (ev.source_ip, "success_after_failures") not in alerted:
                alerted.add((ev.source_ip, "success_after_failures"))
                users = {e.user for e in failures[ev.source_ip] if e.user}
                alerts.append(Alert(
                    ev.source_ip, "success_after_failures",
                    failed_counts[ev.source_ip], len(users),
                    failures[ev.source_ip][0].timestamp.isoformat()
                    if failures[ev.source_ip] else None,
                    ev.timestamp.isoformat(), tuple(sorted(users))))
    return sorted(alerts, key=lambda a: (a.source_ip, a.kind))

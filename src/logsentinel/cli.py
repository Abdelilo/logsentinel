"""Command-line entry point. Offline only: reads a file you name, never a network."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .detector import DetectionConfig, detect
from .parser import parse_lines
from .reporter import to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logsentinel",
        description="Detect SSH brute-force / password-spraying patterns in auth logs (offline, defensive).",
    )
    p.add_argument("logfile", help="Path to an auth log (e.g. /var/log/auth.log). Use '-' for stdin.")
    p.add_argument("--threshold", type=int, default=10,
                   help="Failed logins within the window that trigger a brute-force alert (default: 10).")
    p.add_argument("--window-seconds", type=int, default=600,
                   help="Sliding window in seconds (default: 600).")
    p.add_argument("--user-spray-threshold", type=int, default=5,
                   help="Distinct usernames within the window that trigger a spraying alert (default: 5).")
    p.add_argument("--format", choices=["text", "json"], default="text",
                   help="Output format (default: text).")
    p.add_argument("--verbose", action="store_true", help="Enable debug logging to stderr.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    log = logging.getLogger("logsentinel")

    try:
        config = DetectionConfig(threshold=args.threshold,
                                 window_seconds=args.window_seconds,
                                 user_spray_threshold=args.user_spray_threshold)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.logfile == "-":
        lines = sys.stdin.read().splitlines()
    else:
        path = Path(args.logfile)
        if not path.is_file():
            print(f"error: log file not found: {path}", file=sys.stderr)
            return 2
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

    events = parse_lines(lines)
    alerts = detect(events, config)
    log.debug("parsed %d events, %d alerts", len(events), len(alerts))
    sys.stdout.write(to_json(alerts) if args.format == "json" else to_text(alerts))
    return 1 if alerts else 0


if __name__ == "__main__":
    raise SystemExit(main())

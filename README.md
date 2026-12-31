# logsentinel

A small, offline **defensive** tool that scans SSH authentication logs for
password brute-force, password-spraying, and success-after-failures patterns.
It performs no network access, makes no outbound connections, and only reads
a log file you explicitly point it at.

## Authorized use

Use this only on systems and logs you own or are authorized to analyze
(incident response, hardening, education). It is a detection aid, not a
replacement for fail2ban, auditd, or a SIEM.

## Architecture

```
src/logsentinel/
  parser.py    syslog line -> LogEvent (timestamp, kind, user, IP, port)
  detector.py  sliding-window rules over parsed events -> Alerts (pure, no I/O)
  reporter.py  text / JSON rendering of alerts
  cli.py       argparse entry point, input validation, structured logging
tests/         parser, detector, and CLI unit tests
```

Detection rules (per source IP):

- **brute_force** — ≥ `--threshold` failed passwords within `--window-seconds`
- **password_spraying** — ≥ `--user-spray-threshold` distinct usernames in-window
- **success_after_failures** — an accepted login after at least `--threshold`
  failures from the same IP (possible compromise indicator)

## Install

```bash
pip install -e .
# development (tests + lint):
pip install -e ".[dev]"
```

Python ≥ 3.9. No runtime dependencies.

## Usage

```bash
logsentinel /var/log/auth.log                  # text report
logsentinel auth.log --format json             # machine-readable
logsentinel auth.log --threshold 5 --window-seconds 300
cat auth.log | logsentinel -                   # stdin
logsentinel --help
```

Exit codes: `0` no alerts · `1` alerts present (CI-friendly) · `2` bad input.

Example output:

```
Detected 1 alert(s):

[brute_force] 203.0.113.7
  events=12 distinct_users=1
  first=2026-12-10T06:00:00 last=2026-12-10T06:00:11
  users=admin
```

## Tests

```bash
pip install -e ".[dev]" && pytest && ruff check src tests
```

CI (`.github/workflows/ci.yml`) runs lint + tests on Python 3.9 / 3.11 / 3.13.

## Limitations

- Syslog `sshd` format only; timestamps carry no year (current year assumed)
  and no timezone — normalize logs before analysis for long-range correlation.
- Single-host, single-file analysis; aggregate multi-host logs upstream.
- Heuristic thresholds only — tune to your baseline to avoid false positives
  from legitimate automation.
- Never commit real production logs: they contain usernames and IPs. Use
  synthetic fixtures (documentation IPs such as `203.0.113.0/24` are ideal).

## Security considerations

- Read-only, offline by design; malformed lines never raise and are classified
  `OTHER`; IPs are validated with `ipaddress` before use.
- No secrets, credentials, or network endpoints are involved. `.gitignore`
  excludes `*.log` and `.env` files.

## License

MIT — see [LICENSE](LICENSE).

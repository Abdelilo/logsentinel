import pytest

from logsentinel.detector import DetectionConfig, detect
from logsentinel.parser import parse_lines


def line(sec, user="admin", ip="203.0.113.7", kind="Failed"):
    return (f"Dec 10 06:00:{sec:02d} host sshd[1]: {kind} password for "
            f"invalid user {user} from {ip} port 1000 ssh2"
            if kind == "Failed" else
            f"Dec 10 06:00:{sec:02d} host sshd[1]: Accepted password for "
            f"{user} from {ip} port 1000 ssh2")


def test_brute_force_alert():
    events = parse_lines([line(i) for i in range(10)], default_year=2026)
    alerts = detect(events, DetectionConfig(threshold=10, window_seconds=600))
    assert [a.kind for a in alerts] == ["brute_force"]
    assert alerts[0].source_ip == "203.0.113.7"


def test_below_threshold_no_alert():
    events = parse_lines([line(i) for i in range(9)], default_year=2026)
    assert detect(events, DetectionConfig(threshold=10)) == []


def test_window_expiry():
    # failures spaced 700s apart never share a 600s window
    lines = [f"Dec 10 06:{m:02d}:00 host sshd[1]: Failed password for invalid user "
             f"admin from 10.0.0.1 port 1 ssh2" for m in range(0, 60, 12)]
    events = parse_lines(lines, default_year=2026)
    assert detect(events, DetectionConfig(threshold=3, window_seconds=600)) == []


def test_password_spraying():
    events = parse_lines([line(i, user=f"user{i}") for i in range(5)], default_year=2026)
    alerts = detect(events, DetectionConfig(threshold=100, user_spray_threshold=5))
    assert [a.kind for a in alerts] == ["password_spraying"]
    assert alerts[0].distinct_users == 5


def test_success_after_failures():
    lines = [line(i) for i in range(10)] + [line(30, kind="Accepted")]
    events = parse_lines(lines, default_year=2026)
    kinds = [a.kind for a in detect(events, DetectionConfig(threshold=10))]
    assert "success_after_failures" in kinds


def test_invalid_config():
    with pytest.raises(ValueError):
        DetectionConfig(threshold=0)
    with pytest.raises(ValueError):
        DetectionConfig(window_seconds=0)


def test_empty():
    assert detect([], DetectionConfig()) == []

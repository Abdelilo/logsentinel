from logsentinel.parser import EventKind, parse_line

FAILED = ("Dec 10 06:55:04 myhost sshd[1234]: Failed password for invalid user "
          "admin from 203.0.113.7 port 51234 ssh2")
FAILED_VALID = ("Dec 10 06:56:04 myhost sshd[1234]: Failed password for bob "
                "from 198.51.100.9 port 51235 ssh2")
ACCEPTED = ("Dec 10 06:57:04 myhost sshd[1234]: Accepted password for bob "
            "from 198.51.100.9 port 51236 ssh2")


def test_failed_invalid_user():
    ev = parse_line(FAILED, default_year=2026)
    assert ev.kind is EventKind.FAILED_PASSWORD
    assert ev.user == "admin" and ev.invalid_user is True
    assert ev.source_ip == "203.0.113.7" and ev.port == 51234
    assert ev.timestamp.hour == 6 and ev.timestamp.month == 12


def test_failed_valid_user():
    ev = parse_line(FAILED_VALID, default_year=2026)
    assert ev.kind is EventKind.FAILED_PASSWORD
    assert ev.user == "bob" and ev.invalid_user is False


def test_accepted():
    ev = parse_line(ACCEPTED, default_year=2026)
    assert ev.kind is EventKind.ACCEPTED_PASSWORD


def test_malformed_never_raises():
    for junk in ["", "not a log line", "Dec 99 99:99:99 x sshd: hi",
                 "Dec 10 06:55:04 h sshd[1]: Failed password for x from not-an-ip port 1"]:
        ev = parse_line(junk, default_year=2026)
        assert isinstance(ev.kind, EventKind)


def test_bad_ip_rejected():
    ev = parse_line("Dec 10 06:55:04 h sshd[1]: Failed password for x from 999.1.1.1 port 1",
                    default_year=2026)
    assert ev.source_ip is None

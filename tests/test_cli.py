import json

from logsentinel.cli import main


def _write(tmp_path, n=12):
    p = tmp_path / "auth.log"
    p.write_text("".join(
        f"Dec 10 06:00:{i:02d} host sshd[1]: Failed password for invalid user "
        f"admin from 203.0.113.7 port 1000 ssh2\n" for i in range(n)))
    return p


def test_cli_text_alerts_exit_1(tmp_path, capsys):
    assert main([str(_write(tmp_path))]) == 1
    assert "brute_force" in capsys.readouterr().out


def test_cli_json(tmp_path, capsys):
    assert main([str(_write(tmp_path)), "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["alerts"][0]["kind"] == "brute_force"


def test_cli_clean_file_exit_0(tmp_path, capsys):
    p = tmp_path / "ok.log"
    p.write_text("Dec 10 06:00:00 host sshd[1]: Accepted publickey for bob from 10.0.0.2 port 22 ssh2\n")
    assert main([str(p)]) == 0
    assert "No brute-force" in capsys.readouterr().out


def test_cli_missing_file(tmp_path):
    assert main([str(tmp_path / "nope.log")]) == 2


def test_cli_bad_threshold(tmp_path):
    assert main([str(_write(tmp_path)), "--threshold", "0"]) == 2

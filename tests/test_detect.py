from datetime import datetime

from detect import parse_line, find_brute_force


def test_parse_failed_line():
    rec = parse_line("Jan 10 14:22:01 host sshd[1201]: Failed password for root from 203.0.113.5 port 52122 ssh2")
    assert rec["user"] == "root"
    assert rec["ip"] == "203.0.113.5"
    assert rec["ts"] == datetime(1900, 1, 10, 14, 22, 1)


def test_ignores_accepted_line():
    assert parse_line("Jan 10 15:03:12 host sshd[1311]: Accepted password for alice from 198.51.100.7 port 40013 ssh2") is None


def test_flags_brute_force_ip():
    recs = [parse_line(l) for l in open("sample_logs/auth.log") if "Failed" in l]
    flagged = find_brute_force(recs, threshold=5, window_seconds=60)
    assert "203.0.113.5" in flagged
    assert "198.51.100.7" not in flagged

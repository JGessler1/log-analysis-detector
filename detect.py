"""Log-analysis and detection script (completed reference version).

Flags source IPs with repeated failed SSH logins inside a time window and
maps each flag to a MITRE ATT&CK technique.
"""
import argparse
import csv
import re
from collections import defaultdict
from datetime import datetime

# Example: "Jan 10 14:22:01 host sshd[1234]: Failed password for root from 203.0.113.5 port 52122 ssh2"
FAILED_RE = re.compile(
    r"^(?P<ts>\w{3} +\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: Failed password for (?P<user>\S+) from (?P<ip>\S+)"
)

MITRE = {
    "brute_force": "T1110 - Brute Force",
}


def parse_line(line):
    """Return a dict with ts, user, ip for a failed-login line, or None."""
    m = FAILED_RE.match(line)
    if not m:
        return None
    return {
        "ts": datetime.strptime(m.group("ts"), "%b %d %H:%M:%S"),
        "user": m.group("user"),
        "ip": m.group("ip"),
    }


def find_brute_force(records, threshold, window_seconds):
    """Return {ip: count} for IPs with >= threshold failed logins inside any window."""
    by_ip = defaultdict(list)
    for rec in records:
        by_ip[rec["ip"]].append(rec)

    flagged = {}
    for ip, recs in by_ip.items():
        times = sorted(r["ts"] for r in recs)
        start = 0
        for end in range(len(times)):
            while (times[end] - times[start]).total_seconds() > window_seconds:
                start += 1
            in_window = end - start + 1
            if in_window >= threshold:
                flagged[ip] = len(recs)
                break
    return flagged


def write_report(flagged, path):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "failed_logins", "attack_technique"])
        for ip, count in sorted(flagged.items(), key=lambda kv: -kv[1]):
            writer.writerow([ip, count, MITRE["brute_force"]])


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force SSH logins.")
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=60, help="window in seconds")
    parser.add_argument("--out", default="report.csv")
    args = parser.parse_args()

    records = []
    with open(args.logfile) as f:
        for line in f:
            rec = parse_line(line)
            if rec:
                records.append(rec)

    flagged = find_brute_force(records, args.threshold, args.window)
    write_report(flagged, args.out)
    print(f"Parsed {len(records)} failed logins; flagged {len(flagged)} IP(s).")
    for ip, count in flagged.items():
        print(f"  {ip}: {count} failed logins -> {MITRE['brute_force']}")
    print(f"Report written to {args.out}")


if __name__ == "__main__":
    main()

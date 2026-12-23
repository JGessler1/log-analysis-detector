"""Log-analysis and detection script (starter skeleton).

Fill in each TODO. The structure is here so you can focus on the logic.
"""
import argparse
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
    # TODO: match FAILED_RE against line and return the named groups
    # Hint: convert ts to datetime with datetime.strptime(ts, "%b %d %H:%M:%S")
    raise NotImplementedError


def find_brute_force(records, threshold, window_seconds):
    """Return IPs with >= threshold failed logins inside any window_seconds span."""
    # TODO: group records by ip, sort by time, slide a window
    raise NotImplementedError


def write_report(flagged, path):
    # TODO: write one row per flagged IP with its ATT&CK mapping
    raise NotImplementedError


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


if __name__ == "__main__":
    main()

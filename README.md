> **Reference implementation:** The code in `detect.py` and `tests/` was written by Claude (the AI assistant) as a reference version. James's own implementation is in progress and will replace it.

# Log-Analysis and Detection Script

Parses Linux authentication logs, flags brute-force login patterns, and maps each finding to a MITRE ATT&CK technique.

## Setup
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt

## Run
    python3 detect.py sample_logs/auth.log --threshold 5 --window 60

## Project checklist
- [ ] Parse failed and successful SSH login lines into structured records
- [ ] Count failed logins per source IP within a time window
- [ ] Flag IPs that cross the threshold
- [ ] Map each flag to a MITRE ATT&CK technique (T1110 Brute Force)
- [ ] Write results to a report file (CSV or Markdown)
- [ ] Add unit tests with the sample log
- [ ] Write a short writeup: what you detected, false positives, limits

## Notes
- Add your own real or simulated logs to sample_logs/. Don't commit logs containing real IPs or usernames.

#!/usr/bin/env python3
"""
Automated SSH Security Log Analyzer
Parses Linux auth logs, extracts source IPs and targeted usernames
from failed SSH logins, and flags brute-force candidates.

Usage:
    python ssh_log_analyzer.py sample_auth.log --threshold 5 --csv report.csv
"""
import re
import csv
import argparse
from collections import Counter, defaultdict

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+"
    r"Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port \d+"
)
ACCEPTED_RE = re.compile(
    r"sshd\[\d+\]:\s+Accepted \w+ for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log(path):
    fail_by_ip = Counter()
    users_by_ip = defaultdict(Counter)
    first_seen, last_seen = {}, {}
    accepted_ips = set()

    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = FAILED_RE.search(line)
            if m:
                ip, user, ts = m["ip"], m["user"], m["ts"]
                fail_by_ip[ip] += 1
                users_by_ip[ip][user] += 1
                first_seen.setdefault(ip, ts)
                last_seen[ip] = ts
                continue
            a = ACCEPTED_RE.search(line)
            if a:
                accepted_ips.add(a["ip"])
    return fail_by_ip, users_by_ip, first_seen, last_seen, accepted_ips


def main():
    ap = argparse.ArgumentParser(description="SSH brute-force log analyzer")
    ap.add_argument("logfile")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failed attempts at/above which an IP is flagged")
    ap.add_argument("--csv", help="optional CSV report path")
    args = ap.parse_args()

    fails, users, first, last, accepted = parse_log(args.logfile)
    total = sum(fails.values())
    print(f"Total failed logins: {total} from {len(fails)} unique IPs\n")

    print(f"{'IP':<16}{'FAILS':>6}  {'RISK':<6} TOP TARGETED USERS")
    rows = []
    for ip, n in fails.most_common():
        risk = "HIGH" if n >= args.threshold else "LOW"
        top = ", ".join(u for u, _ in users[ip].most_common(3))
        note = "  [!] later logged in successfully" if (risk == "HIGH" and ip in accepted) else ""
        print(f"{ip:<16}{n:>6}  {risk:<6} {top}{note}")
        rows.append([ip, n, risk, top, first[ip], last[ip], ip in accepted])

    flagged = [r for r in rows if r[2] == "HIGH"]
    print(f"\n{len(flagged)} IP(s) flagged at threshold >= {args.threshold}")

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["ip", "failed_attempts", "risk", "top_users",
                        "first_seen", "last_seen", "later_success"])
            w.writerows(rows)
        print(f"CSV written to {args.csv}")


if __name__ == "__main__":
    main()
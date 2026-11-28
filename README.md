# SSH Security Log Analyzer

A Python tool that parses Linux SSH authentication logs, extracts
source IPs and targeted usernames from failed logins, and flags
possible brute-force sources using a configurable threshold.

## Usage
```
python generate_sample_log.py
python ssh_log_analyzer.py sample_auth.log --threshold 5 --csv report.csv
```


## How it works
- Regular expressions extract IP, username and timestamp from failed-login lines
- Counter tracks failed attempts per IP
- IPs at or above the threshold are marked HIGH risk
- Flags IPs that later logged in successfully

## Limitations
- Only matches "Failed password" lines
- IPv4 only
- Cannot detect slow or distributed brute-force attacks
- sample_auth.log is synthetic test data

## Sample Output
<img width="1366" height="768" alt="Screenshot (4)" src="https://github.com/user-attachments/assets/c1e9f1f1-a225-48cd-8b4a-d8988abf8dee" />

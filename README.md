# Wazuh Alert Triage

[![Tests](https://github.com/RuckusXL/wazuh-alert-triage/actions/workflows/tests.yml/badge.svg)](https://github.com/RuckusXL/wazuh-alert-triage/actions/workflows/tests.yml)

A command-line tool that turns a pile of [Wazuh](https://wazuh.com/) alerts into a short, ranked list. It also spots logins that worked right after a burst of failed attempts and IPs that try many accounts, and can write a report ready to attach to a ticket.

I built it to go with my home lab, which runs Wazuh with Suricata.

## What it does

- **Prioritizes:** turns Wazuh rule levels into Low, Medium, High or Critical.
- **Groups repeats:** 12 failed logins from one IP become one line with a count.
- **Raises serious Suricata alerts:** Wazuh's general Suricata rule is only level 3, so the tool also checks Suricata's own severity.
- **Finds possible compromises:** flags a successful SSH or Windows login that follows at least 5 failures from the same IP on the same host within 10 minutes.
- **Finds password spraying:** flags an IP that fails to log in to at least 5 different accounts within 10 minutes, even across several hosts.
- **Reports:** saves a Markdown report with a summary, first steps to take, and MITRE ATT&CK techniques.

## Try it

You need Python 3.11 or newer. There is nothing else to install.

```bash
git clone https://github.com/RuckusXL/wazuh-alert-triage.git
cd wazuh-alert-triage
python triage.py sample_data/alerts.json
```

On Windows, use `py` instead of `python` if `python` isn't found.

```
47 alerts in 13 groups

[!] POSSIBLE COMPROMISE on web-01: 203.0.113.50 logged in as 'admin' after 12 failed attempts

[!] POSSIBLE COMPROMISE on win-01: 192.0.2.44 logged in as 'administrator' after 8 failed attempts

[!] PASSWORD SPRAYING from 198.51.100.77: tried 6 accounts on db-01

PRIORITY  COUNT  HOST          SOURCE IP        DESCRIPTION
High      4      web-01        203.0.113.50     EXAMPLE SCAN Nmap web scan detected
Medium    3      web-01        -                Integrity checksum changed.
Medium    1      web-01        203.0.113.50     sshd: brute force trying to get access to the system. Authentication failed.
...
```

The sample alerts are made up. They show a scan, a brute force attack that works, and then a new account being created. A second attacker tries a few common account names on another server, and a third guesses the password on a Windows computer.

## Options

| Option | What it does |
| --- | --- |
| `--min-priority medium` | Hides alert groups below this priority |
| `--report report.md` | Also saves a Markdown report |

## Using your own alerts

On a Wazuh server, alerts are normally saved in `/var/ossec/logs/alerts/alerts.json`. Reading that file needs root access, so copy it and run the tool on the copy. Wazuh compresses older alerts, and the tool can read those `.json.gz` files directly.

Real alerts contain IP addresses, usernames and hostnames. This repo ignores `.json` and `.gz` files other than the sample, and `report.md`, so they aren't committed by accident.

## Priority levels

| Wazuh level | Priority |
| --- | --- |
| 0-6 | Low |
| 7-11 | Medium |
| 12-14 | High |
| 15 and up | Critical |

Suricata severity 1 raises an alert to at least High, and severity 2 to at least Medium.

## Limits

- So far it has only been tested on the sample data.
- An attacker who guesses slowly, or uses many IP addresses, won't trigger the login or spraying checks.
- It reads a saved file. It doesn't watch alerts live.

## Tests

```bash
python -m unittest
```

GitHub also runs them on Linux and Windows after every push to `main`.

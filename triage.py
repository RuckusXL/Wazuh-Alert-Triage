"""Triage Wazuh alerts: read, prioritize and group them so the worst come first."""

import argparse
import gzip
import json
import sys

from detections import find_logins_after_failures, find_password_spraying
from fields import get_agent, get_source_ip
from report import write_report

PRIORITIES = ["Low", "Medium", "High", "Critical"]


def load_alerts(path):
    """Read a Wazuh alerts.json file, which holds one JSON alert per line.

    Wazuh compresses older alerts, so files ending in .gz work too.
    Returns the alerts and how many lines couldn't be read.
    """
    alerts = []
    skipped = 0
    open_file = gzip.open if path.lower().endswith(".gz") else open
    with open_file(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if isinstance(alert, dict) and isinstance(alert.get("rule"), dict):
                alerts.append(alert)
            else:
                skipped += 1
    return alerts, skipped


def to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def suricata_alert(alert):
    """Return the Suricata part of an alert, or an empty dict if there isn't one."""
    details = (alert.get("data") or {}).get("alert")
    return details if isinstance(details, dict) else {}


def get_priority(alert):
    """Turn a Wazuh rule level (0-16) into Low, Medium, High or Critical."""
    level = to_int(alert["rule"].get("level"))
    if level >= 15:
        priority = "Critical"
    elif level >= 12:
        priority = "High"
    elif level >= 7:
        priority = "Medium"
    else:
        priority = "Low"

    # Wazuh's general Suricata rule is level 3, which can hide serious alerts.
    # Suricata has its own severity, where 1 is the worst, so use that too.
    severity = to_int(suricata_alert(alert).get("severity"))
    from_suricata = {1: "High", 2: "Medium"}.get(severity, "Low")
    return max(priority, from_suricata, key=PRIORITIES.index)


def get_description(alert):
    signature = suricata_alert(alert).get("signature")
    return signature or alert["rule"].get("description") or "No description"


def clean(text):
    """Replace line breaks and control characters with spaces.

    Attackers can choose some of the text in a log (like a username), so it
    shouldn't be able to change how the output looks.
    """
    return "".join(c if c.isprintable() else " " for c in str(text))


def group_alerts(alerts):
    """Combine repeats of the same alert from the same source on the same host."""
    groups = {}
    for alert in alerts:
        key = (alert["rule"].get("id"), get_description(alert), get_agent(alert), get_source_ip(alert) or "-")
        time = str(alert.get("timestamp") or "")
        if key not in groups:
            groups[key] = {
                "description": key[1],
                "agent": key[2],
                "source_ip": key[3],
                "priority": get_priority(alert),
                "count": 0,
                "first_seen": time,
                "last_seen": time,
            }
        group = groups[key]
        group["count"] += 1
        group["priority"] = max(group["priority"], get_priority(alert), key=PRIORITIES.index)
        group["first_seen"] = min(group["first_seen"], time)
        group["last_seen"] = max(group["last_seen"], time)

    # Worst first, then the noisiest
    return sorted(groups.values(), key=lambda g: (-PRIORITIES.index(g["priority"]), -g["count"]))


def print_groups(groups):
    print(f"{'PRIORITY':<10}{'COUNT':<7}{'HOST':<14}{'SOURCE IP':<17}DESCRIPTION")
    for g in groups:
        print(f"{g['priority']:<10}{g['count']:<7}{clean(g['agent']):<14}{clean(g['source_ip']):<17}{clean(g['description'])}")


def main():
    parser = argparse.ArgumentParser(description="Triage a Wazuh alerts.json file.")
    parser.add_argument("file", help="path to a Wazuh alerts.json or .json.gz file")
    parser.add_argument("--min-priority", choices=[p.lower() for p in PRIORITIES], default="low",
                        help="hide alert groups below this priority")
    parser.add_argument("--report", metavar="FILE", help="also save a Markdown report")
    args = parser.parse_args()

    # Log text can hold characters that some Windows terminals can't print
    sys.stdout.reconfigure(errors="replace")

    try:
        alerts, skipped = load_alerts(args.file)
    except (OSError, EOFError) as error:
        parser.error(f"can't read {args.file}: {getattr(error, 'strerror', None) or error}")

    groups = group_alerts(alerts)
    lowest = PRIORITIES.index(args.min_priority.capitalize())
    shown = [g for g in groups if PRIORITIES.index(g["priority"]) >= lowest]
    logins = find_logins_after_failures(alerts)
    sprays = find_password_spraying(alerts)

    print(f"\n{len(alerts)} alerts in {len(groups)} groups")
    if skipped:
        print(f"Skipped {skipped} lines that weren't valid alerts")

    for login in logins:
        print(f"\n[!] POSSIBLE COMPROMISE on {clean(login['agent'])}: {clean(login['source_ip'])} "
              f"logged in as '{clean(login['user'])}' after {login['failures']} failed attempts")

    for spray in sprays:
        print(f"\n[!] PASSWORD SPRAYING from {clean(spray['source_ip'])}: tried {len(spray['users'])} accounts "
              f"on {clean(', '.join(spray['hosts']))}")

    print()
    print_groups(shown)

    if args.report:
        try:
            write_report(args.report, alerts, shown, logins, sprays)
        except OSError as error:
            parser.error(f"can't write {args.report}: {error.strerror}")
        print(f"\nReport saved to {args.report}")


if __name__ == "__main__":
    main()

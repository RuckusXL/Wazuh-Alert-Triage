"""Look for patterns across several alerts that no single alert shows."""

from datetime import datetime, timedelta


def get_time(alert):
    try:
        return datetime.fromisoformat(alert["timestamp"])
    except (KeyError, TypeError, ValueError):
        return None


def sort_by_time(alerts):
    """Return (time, alert) pairs, oldest first, leaving out alerts with no valid time."""
    timed = [(get_time(a), a) for a in alerts]
    return sorted((pair for pair in timed if pair[0]), key=lambda pair: pair[0])


def find_logins_after_failures(alerts, threshold=5, window_minutes=10):
    """Find logins that worked soon after many failures from the same IP.

    Wazuh rates a successful login as level 3, so on its own it looks harmless.
    Right after a burst of failures, it can mean someone guessed the password.
    """
    window = timedelta(minutes=window_minutes)

    failures = {}
    found = []
    for time, alert in sort_by_time(alerts):
        data = alert.get("data") or {}
        source_ip = data.get("srcip")
        if not source_ip:
            continue

        agent = (alert.get("agent") or {}).get("name") or "unknown"
        key = (agent, source_ip)
        rule_groups = alert["rule"].get("groups") or []

        if "authentication_failed" in rule_groups:
            failures.setdefault(key, []).append(time)
        elif "authentication_success" in rule_groups:
            recent = [t for t in failures.pop(key, []) if time - t <= window]
            if len(recent) >= threshold:
                found.append({
                    "agent": agent,
                    "source_ip": source_ip,
                    "user": data.get("dstuser") or "unknown",
                    "failures": len(recent),
                    "time": alert["timestamp"],
                })
    return found


def find_password_spraying(alerts, threshold=5, window_minutes=10):
    """Find IPs that failed to log in to many different accounts in a short time.

    Trying a few passwords on lots of accounts avoids locking any of them out,
    so each account's failures look like an ordinary typo.
    """
    window = timedelta(minutes=window_minutes)

    attempts = {}
    for time, alert in sort_by_time(alerts):
        data = alert.get("data") or {}
        # Wazuh uses srcuser instead of dstuser when the account doesn't exist
        user = data.get("dstuser") or data.get("srcuser")
        rule_groups = alert["rule"].get("groups") or []
        if data.get("srcip") and user and "authentication_failed" in rule_groups:
            host = (alert.get("agent") or {}).get("name") or "unknown"
            attempts.setdefault(data["srcip"], []).append((time, user, host))

    found = []
    for source_ip, tries in attempts.items():
        # Check the window ending at each attempt and keep the one with the most accounts
        best = []
        start = 0
        for end in range(len(tries)):
            while tries[end][0] - tries[start][0] > window:
                start += 1
            current = tries[start:end + 1]
            if len({user for _, user, _ in current}) > len({user for _, user, _ in best}):
                best = current

        users = sorted({user for _, user, _ in best})
        if len(users) >= threshold:
            found.append({
                "source_ip": source_ip,
                "users": users,
                "hosts": sorted({host for _, _, host in best}),
                "first_seen": best[0][0].isoformat(),
            })
    return found

"""Look for patterns across several alerts that no single alert shows."""

from datetime import datetime, timedelta


def get_time(alert):
    try:
        return datetime.fromisoformat(alert["timestamp"])
    except (KeyError, TypeError, ValueError):
        return None


def find_logins_after_failures(alerts, threshold=5, window_minutes=10):
    """Find logins that worked soon after many failures from the same IP.

    Wazuh rates a successful login as level 3, so on its own it looks harmless.
    Right after a burst of failures, it can mean someone guessed the password.
    """
    timed = [(get_time(a), a) for a in alerts]
    timed = sorted((pair for pair in timed if pair[0]), key=lambda pair: pair[0])
    window = timedelta(minutes=window_minutes)

    failures = {}
    found = []
    for time, alert in timed:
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

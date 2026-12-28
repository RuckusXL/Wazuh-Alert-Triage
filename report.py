"""Write a Markdown report that could be attached to a ticket."""

from collections import Counter


def safe(text):
    """Make log text safe to put in a Markdown table.

    Attackers can choose some of this text, so remove line breaks and escape
    anything Markdown or HTML would treat as formatting, links or tags.
    """
    text = "".join(c if c.isprintable() else " " for c in str(text))
    for char in "\\`*_[]|~":
        text = text.replace(char, "\\" + char)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def count_techniques(alerts):
    """Count how many alerts map to each MITRE ATT&CK technique."""
    counts = Counter()
    for alert in alerts:
        mitre = alert["rule"].get("mitre") or {}
        # Wazuh lists technique IDs and names in the same order
        for technique in zip(mitre.get("id") or [], mitre.get("technique") or []):
            counts[technique] += 1
    return counts.most_common()


def write_report(path, alerts, groups, logins, sprays):
    lines = ["# Alert Triage Report", ""]

    times = sorted(str(a["timestamp"]) for a in alerts if a.get("timestamp"))
    lines.append(f"- **Alerts reviewed:** {len(alerts)}")
    if times:
        lines.append(f"- **Time range:** {safe(times[0])} to {safe(times[-1])}")
    lines.append(f"- **Possible compromises:** {len(logins)}")
    lines.append(f"- **Password spraying sources:** {len(sprays)}")

    if logins:
        lines += ["", "## Possible compromises", ""]
        for login in logins:
            lines += [
                f"### {safe(login['agent'])}: login after {login['failures']} failed attempts",
                "",
                f"- **Source IP:** {safe(login['source_ip'])}",
                f"- **Account:** {safe(login['user'])}",
                f"- **Login time:** {safe(login['time'])}",
                "",
                "Suggested first checks:",
                "",
                "1. Ask the account owner whether this login was them.",
                "2. Review what the account did after the login time.",
                "3. If it wasn't them, isolate the host, block the source IP and reset the password.",
                "",
            ]

    if sprays:
        lines += ["", "## Password spraying (MITRE ATT&CK T1110.003)", ""]
        for spray in sprays:
            lines += [
                f"### {safe(spray['source_ip'])}: {len(spray['users'])} accounts tried",
                "",
                f"- **Hosts:** {safe(', '.join(spray['hosts']))}",
                f"- **Accounts:** {safe(', '.join(spray['users']))}",
                f"- **First attempt:** {safe(spray['first_seen'])}",
                "",
                "Suggested first checks:",
                "",
                "1. Look for any successful login from this IP.",
                "2. Check whether the accounts exist, and reset any with weak passwords.",
                "3. Block the source IP if it has no business reason to connect.",
                "",
            ]

    lines += ["", "## Alert groups", "",
              "| Priority | Count | Host | Source IP | Description | First seen | Last seen |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for g in groups:
        lines.append(f"| {g['priority']} | {g['count']} | {safe(g['agent'])} | {safe(g['source_ip'])} "
                     f"| {safe(g['description'])} | {safe(g['first_seen'])} | {safe(g['last_seen'])} |")

    techniques = count_techniques(alerts)
    if techniques:
        lines += ["", "## MITRE ATT&CK techniques", "",
                  "| ID | Technique | Alerts |", "| --- | --- | --- |"]
        for (technique_id, name), count in techniques:
            lines.append(f"| {safe(technique_id)} | {safe(name)} | {count} |")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

"""Find details like the source IP in an alert. Linux, Suricata and Windows each store them differently."""


def windows_event(alert):
    """Return the Windows event details in an alert, or an empty dict if there aren't any."""
    win = (alert.get("data") or {}).get("win")
    details = win.get("eventdata") if isinstance(win, dict) else None
    return details if isinstance(details, dict) else {}


def get_source_ip(alert):
    """Return the source IP, or None if the alert doesn't have one."""
    data = alert.get("data") or {}
    source_ip = data.get("srcip") or data.get("src_ip") or windows_event(alert).get("ipAddress")
    # Windows writes "-" when a login didn't come over the network
    if not source_ip or source_ip == "-":
        return None
    # Windows can write an IPv4 address in IPv6 style, like ::ffff:10.0.0.5
    return str(source_ip).removeprefix("::ffff:")


def get_user(alert):
    """Return the account someone tried to use, or None if the alert doesn't have one."""
    data = alert.get("data") or {}
    # Linux alerts use srcuser instead of dstuser when the account doesn't exist
    user = data.get("dstuser") or data.get("srcuser")
    if user:
        return str(user)
    # Windows usernames aren't case sensitive, so Admin and admin are the same account
    windows_user = windows_event(alert).get("targetUserName")
    return str(windows_user).lower() if windows_user and windows_user != "-" else None


def get_agent(alert):
    return (alert.get("agent") or {}).get("name") or "unknown"

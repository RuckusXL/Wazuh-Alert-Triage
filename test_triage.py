import gzip
import os
import tempfile
import unittest

from detections import find_logins_after_failures, find_password_spraying
from fields import get_source_ip, get_user
from report import safe
from triage import get_priority, group_alerts, load_alerts

SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_data", "alerts.json")


def make_login(minute, worked, ip="203.0.113.9", user="admin"):
    group = "authentication_success" if worked else "authentication_failed"
    return {
        "timestamp": f"2026-01-01T10:{minute:02}:00.000+0000",
        "rule": {"id": "1", "level": 3, "description": "login", "groups": [group]},
        "agent": {"name": "web-01"},
        "data": {"srcip": ip, "dstuser": user},
    }


def make_windows_login(minute, worked, ip="203.0.113.9", user="Admin"):
    alert = make_login(minute, worked)
    alert["data"] = {"win": {"eventdata": {"ipAddress": ip, "targetUserName": user}}}
    return alert


class LoadTests(unittest.TestCase):
    def test_bad_lines_are_skipped_and_counted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "alerts.json")
            with open(path, "w") as f:
                f.write('{"rule": {"level": 3}}\nnot json\n\n[1, 2]\n')
            alerts, skipped = load_alerts(path)
        self.assertEqual((len(alerts), skipped), (1, 2))

    def test_compressed_files_can_be_read(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "alerts.json.gz")
            with gzip.open(path, "wt") as f:
                f.write('{"rule": {"level": 3}}\n')
            alerts, _ = load_alerts(path)
        self.assertEqual(len(alerts), 1)


class PriorityTests(unittest.TestCase):
    def test_level_boundaries(self):
        expected = {0: "Low", 6: "Low", 7: "Medium", 11: "Medium", 12: "High", 14: "High", 15: "Critical"}
        for level, priority in expected.items():
            self.assertEqual(get_priority({"rule": {"level": level}}), priority, level)

    def test_severe_suricata_alert_is_raised(self):
        alert = {"rule": {"level": 3}, "data": {"alert": {"severity": "1"}}}
        self.assertEqual(get_priority(alert), "High")


class GroupTests(unittest.TestCase):
    def test_repeats_are_combined_per_source(self):
        alerts = [make_login(1, False), make_login(2, False), make_login(3, False, ip="203.0.113.10")]
        self.assertEqual([g["count"] for g in group_alerts(alerts)], [2, 1])


class WindowsTests(unittest.TestCase):
    def test_ip_and_user_are_found(self):
        alert = make_windows_login(1, False, ip="::ffff:10.0.0.5")
        self.assertEqual((get_source_ip(alert), get_user(alert)), ("10.0.0.5", "admin"))

    def test_local_login_has_no_source_ip(self):
        self.assertIsNone(get_source_ip(make_windows_login(1, False, ip="-")))

    def test_login_after_many_failures_is_found(self):
        alerts = [make_windows_login(m, False) for m in range(5)] + [make_windows_login(6, True)]
        self.assertEqual(len(find_logins_after_failures(alerts)), 1)

    def test_local_typos_are_not_flagged(self):
        alerts = [make_windows_login(m, False, ip="-") for m in range(5)] + [make_windows_login(6, True, ip="-")]
        self.assertEqual(find_logins_after_failures(alerts), [])

    def test_spraying_ignores_username_case(self):
        users = ["admin", "Admin", "ADMIN", "guest", "Guest"]
        alerts = [make_windows_login(m, False, user=u) for m, u in enumerate(users)]
        self.assertEqual(find_password_spraying(alerts), [])


class DetectionTests(unittest.TestCase):
    def test_login_after_many_failures_is_found(self):
        alerts = [make_login(m, False) for m in range(5)] + [make_login(6, True)]
        found = find_logins_after_failures(alerts)
        self.assertEqual([f["failures"] for f in found], [5])

    def test_a_few_typos_are_not_flagged(self):
        alerts = [make_login(m, False) for m in range(3)] + [make_login(4, True)]
        self.assertEqual(find_logins_after_failures(alerts), [])

    def test_old_failures_are_not_counted(self):
        alerts = [make_login(m, False) for m in range(5)] + [make_login(40, True)]
        self.assertEqual(find_logins_after_failures(alerts), [])

    def test_login_from_a_different_ip_is_not_flagged(self):
        alerts = [make_login(m, False) for m in range(5)] + [make_login(6, True, ip="203.0.113.10")]
        self.assertEqual(find_logins_after_failures(alerts), [])

    def test_sample_data_has_two_possible_compromises(self):
        alerts, _ = load_alerts(SAMPLE)
        found = find_logins_after_failures(alerts)
        self.assertEqual([(f["agent"], f["source_ip"]) for f in found], [("web-01", "203.0.113.50"), ("win-01", "192.0.2.44")])


class SprayingTests(unittest.TestCase):
    def test_many_accounts_from_one_ip_is_found(self):
        alerts = [make_login(m, False, user=f"user{m}") for m in range(5)]
        found = find_password_spraying(alerts)
        self.assertEqual([len(f["users"]) for f in found], [5])

    def test_many_failures_on_one_account_is_not_spraying(self):
        alerts = [make_login(m, False) for m in range(9)]
        self.assertEqual(find_password_spraying(alerts), [])

    def test_attempts_spread_over_a_long_time_are_not_counted(self):
        alerts = [make_login(m * 10, False, user=f"user{m}") for m in range(6)]
        self.assertEqual(find_password_spraying(alerts), [])

    def test_accounts_that_do_not_exist_are_counted(self):
        alerts = [make_login(m, False, user=f"user{m}") for m in range(5)]
        for alert in alerts:
            alert["data"]["srcuser"] = alert["data"].pop("dstuser")
        self.assertEqual(len(find_password_spraying(alerts)), 1)

    def test_sample_data_has_one_spraying_source(self):
        alerts, _ = load_alerts(SAMPLE)
        self.assertEqual([f["source_ip"] for f in find_password_spraying(alerts)], ["198.51.100.77"])


class ReportTests(unittest.TestCase):
    def test_log_text_cannot_add_formatting(self):
        self.assertEqual(safe("a|b\n<img>"), "a\\|b &lt;img&gt;")


if __name__ == "__main__":
    unittest.main()

import unittest

from src.rules import (
    detect_privilege_changes,
    detect_repeated_access_denied,
    detect_repeated_failed_logins,
    detect_success_after_failures,
    run_all_rules,
)


def make_event(time, event_type, username="ahmed", source_ip="192.168.1.20"):
    return {
        "timestamp": f"2026-11-01T{time}",
        "source": "Windows",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": "Test event",
    }


class RuleTests(unittest.TestCase):
    def test_repeated_failed_logins_fires_at_limit(self):
        events = [
            make_event(f"09:02:{seconds:02d}", "login_failed")
            for seconds in (0, 10, 20, 30, 40)
        ]
        results = detect_repeated_failed_logins(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["rule_id"], "R1")
        self.assertEqual(results[0]["event_count"], 5)

    def test_repeated_failed_logins_ignores_normal_mistakes(self):
        events = [
            make_event("09:02:00", "login_failed"),
            make_event("09:03:00", "login_failed"),
        ]
        self.assertEqual(detect_repeated_failed_logins(events), [])

    def test_success_after_failures_fires(self):
        events = [
            make_event(f"09:02:{seconds:02d}", "login_failed")
            for seconds in (0, 10, 20, 30, 40)
        ]
        events.append(make_event("09:03:00", "login_success"))
        results = detect_success_after_failures(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "Critical")

    def test_normal_success_does_not_fire(self):
        events = [make_event("09:03:00", "login_success")]
        self.assertEqual(detect_success_after_failures(events), [])

    def test_privilege_change_fires(self):
        events = [
            make_event(
                "09:15:00",
                "privilege_change",
                username="admin",
                source_ip="192.168.1.5",
            )
        ]
        results = detect_privilege_changes(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["affected_username"], "admin")

    def test_repeated_access_denied_fires_at_limit(self):
        events = [
            make_event(
                f"09:10:{seconds:02d}",
                "access_denied",
                username="ali",
                source_ip="192.168.1.30",
            )
            for seconds in (0, 10, 20)
        ]
        results = detect_repeated_access_denied(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["rule_id"], "R4")

    def test_two_access_denied_events_do_not_fire(self):
        events = [
            make_event("09:10:00", "access_denied", username="ali"),
            make_event("09:10:10", "access_denied", username="ali"),
        ]
        self.assertEqual(detect_repeated_access_denied(events), [])

    def test_all_rules_together(self):
        events = []
        events.extend(
            make_event(f"09:02:{seconds:02d}", "login_failed")
            for seconds in (0, 10, 20, 30, 40)
        )
        events.append(make_event("09:03:00", "login_success"))
        events.extend(
            make_event(
                f"09:10:{seconds:02d}",
                "access_denied",
                username="ali",
                source_ip="192.168.1.30",
            )
            for seconds in (0, 10, 20)
        )
        events.append(
            make_event(
                "09:15:00",
                "privilege_change",
                username="admin",
                source_ip="192.168.1.5",
            )
        )
        self.assertEqual(len(run_all_rules(events)), 4)


if __name__ == "__main__":
    unittest.main()

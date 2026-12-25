"""Detection rules for the Security Log Analyzer.

Each rule receives normalized events. A normalized event is a dictionary with
timestamp, source, event_type, username, source_ip and message.

A rule does not save anything. It only returns suspicious results with the
evidence events, so alerts.py can turn those results into alert records.
"""

from collections import defaultdict
from datetime import datetime, timedelta


FAILED_LOGIN_LIMIT = 5
ACCESS_DENIED_LIMIT = 3
TIME_WINDOW_MINUTES = 10


def _event_time(event):
    """Convert the normalized ISO timestamp back into a datetime object."""
    return datetime.fromisoformat(event["timestamp"])


def _group_events(events, event_type):
    """Group one type of event by username and source IP."""
    groups = defaultdict(list)
    for event in events:
        if event["event_type"] == event_type:
            key = (event["username"], event["source_ip"])
            groups[key].append(event)

    for grouped_events in groups.values():
        grouped_events.sort(key=_event_time)
    return groups


def _first_busy_window(events, limit, window_minutes):
    """Return the first group of events that reaches the limit in time.

    Example: with a limit of 5 and a 10-minute window, five failed logins
    inside any 10 minutes are suspicious. Five failures spread over a whole
    day would not be returned by this helper.
    """
    window = timedelta(minutes=window_minutes)

    for start in range(len(events)):
        finish = start
        while (
            finish < len(events)
            and _event_time(events[finish]) - _event_time(events[start]) <= window
        ):
            finish += 1

        busy_events = events[start:finish]
        if len(busy_events) >= limit:
            return busy_events
    return []


def _make_result(rule_id, rule_name, severity, evidence, reason):
    """Build one consistent result dictionary for every rule."""
    first_event = evidence[0]
    return {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "severity": severity,
        "affected_username": first_event["username"],
        "affected_source_ip": first_event["source_ip"],
        "event_count": len(evidence),
        "first_seen": evidence[0]["timestamp"],
        "last_seen": evidence[-1]["timestamp"],
        "reason": reason,
        "evidence": evidence,
    }


def detect_repeated_failed_logins(
    events, limit=FAILED_LOGIN_LIMIT, window_minutes=TIME_WINDOW_MINUTES
):
    """Rule 1: many failed logins can mean password guessing."""
    results = []
    groups = _group_events(events, "login_failed")

    for (username, source_ip), failed_events in groups.items():
        evidence = _first_busy_window(failed_events, limit, window_minutes)
        if evidence:
            results.append(
                _make_result(
                    "R1",
                    "Repeated failed logins",
                    "High",
                    evidence,
                    f"{username} had {len(evidence)} failed logins from "
                    f"{source_ip} within {window_minutes} minutes.",
                )
            )
    return results


def detect_success_after_failures(
    events, limit=FAILED_LOGIN_LIMIT, window_minutes=TIME_WINDOW_MINUTES
):
    """Rule 2: success after many failures can mean a guessed password."""
    results = []
    failures = _group_events(events, "login_failed")
    window = timedelta(minutes=window_minutes)

    successes = [event for event in events if event["event_type"] == "login_success"]
    successes.sort(key=_event_time)

    for success in successes:
        key = (success["username"], success["source_ip"])
        success_time = _event_time(success)
        recent_failures = [
            event
            for event in failures.get(key, [])
            if success_time - window <= _event_time(event) <= success_time
        ]

        if len(recent_failures) >= limit:
            evidence = recent_failures + [success]
            results.append(
                _make_result(
                    "R2",
                    "Successful login after repeated failures",
                    "Critical",
                    evidence,
                    f"{success['username']} logged in successfully after "
                    f"{len(recent_failures)} failed attempts from "
                    f"{success['source_ip']}.",
                )
            )
    return results


def detect_privilege_changes(events):
    """Rule 3: every privilege change should be reviewed."""
    results = []
    changes = [event for event in events if event["event_type"] == "privilege_change"]
    changes.sort(key=_event_time)

    for event in changes:
        results.append(
            _make_result(
                "R3",
                "Privilege change",
                "High",
                [event],
                f"A privilege change was recorded for {event['username']} "
                f"from {event['source_ip']}.",
            )
        )
    return results


def detect_repeated_access_denied(
    events, limit=ACCESS_DENIED_LIMIT, window_minutes=TIME_WINDOW_MINUTES
):
    """Rule 4: repeated denied access can mean probing protected resources."""
    results = []
    groups = _group_events(events, "access_denied")

    for (username, source_ip), denied_events in groups.items():
        evidence = _first_busy_window(denied_events, limit, window_minutes)
        if evidence:
            results.append(
                _make_result(
                    "R4",
                    "Repeated access denied",
                    "Medium",
                    evidence,
                    f"{username} was denied access {len(evidence)} times from "
                    f"{source_ip} within {window_minutes} minutes.",
                )
            )
    return results


def run_all_rules(events):
    """Run all four checkpoint rules and return every suspicious result."""
    results = []
    results.extend(detect_repeated_failed_logins(events))
    results.extend(detect_success_after_failures(events))
    results.extend(detect_privilege_changes(events))
    results.extend(detect_repeated_access_denied(events))
    return results

"""Turn detection-rule results into consistent alert records."""


def create_alerts(rule_results):
    """Add an alert ID to every rule result.

    The rules decide what is suspicious. This file only gives each suspicious
    result a clean alert shape that storage.py can save as JSON.
    """
    alerts = []

    for number, result in enumerate(rule_results, start=1):
        alerts.append(
            {
                "alert_id": f"ALT-{number:04d}",
                "rule_id": result["rule_id"],
                "rule_name": result["rule_name"],
                "severity": result["severity"],
                "affected_username": result["affected_username"],
                "affected_source_ip": result["affected_source_ip"],
                "event_count": result["event_count"],
                "first_seen": result["first_seen"],
                "last_seen": result["last_seen"],
                "reason": result["reason"],
                "evidence": result["evidence"],
            }
        )

    return alerts

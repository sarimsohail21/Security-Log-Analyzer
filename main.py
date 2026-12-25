"""Run the Security Log Analyzer from start to finish.

Flow:
sample logs -> parser -> normalizer -> rules -> alerts -> JSON storage
"""

import argparse
from pathlib import Path

from src.alerts import create_alerts
from src.normalizer import normalize_events
from src.parser import read_logs
from src.rules import run_all_rules
from src.storage import save_alerts


DEFAULT_INPUT = Path("data/sample_logs.csv")
DEFAULT_OUTPUT = Path("Outputs/alerts.json")


def run(input_path=DEFAULT_INPUT, output_path=DEFAULT_OUTPUT):
    """Analyze one log file, save its alerts and return a summary."""
    input_path = Path(input_path)
    output_path = Path(output_path)

    rows, rejected_rows = read_logs(input_path)
    events, bad_records = normalize_events(rows)

    rule_results = run_all_rules(events)
    alerts = create_alerts(rule_results)
    save_alerts(alerts, output_path)

    return {
        "input_path": str(input_path),
        "output_path": str(output_path),
        "records_read": len(rows) + len(rejected_rows),
        "valid_records": len(events),
        "bad_records": len(rejected_rows) + len(bad_records),
        "rejected_rows": rejected_rows,
        "bad_record_details": bad_records,
        "alerts": alerts,
    }


def print_summary(summary):
    """Print the result in a simple form for the live demonstration."""
    print("Security Log Analyzer")
    print("---------------------")
    print(f"Input file: {summary['input_path']}")
    print(f"Records read: {summary['records_read']}")
    print(f"Valid records: {summary['valid_records']}")
    print(f"Bad records: {summary['bad_records']}")
    print(f"Alerts found: {len(summary['alerts'])}")

    for alert in summary["alerts"]:
        print(
            f"- {alert['alert_id']} [{alert['severity']}] "
            f"{alert['rule_name']} - {alert['affected_username']} "
            f"({alert['affected_source_ip']})"
        )

    print(f"Alerts saved to: {summary['output_path']}")


def main():
    parser = argparse.ArgumentParser(description="Analyze security log files.")
    parser.add_argument(
        "--input",
        default=str(DEFAULT_INPUT),
        help="CSV or JSON log file to analyze",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="Where to save alerts as JSON",
    )
    args = parser.parse_args()

    summary = run(args.input, args.output)
    print_summary(summary)


if __name__ == "__main__":
    main()

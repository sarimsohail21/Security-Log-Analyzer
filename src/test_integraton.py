import tempfile
import unittest
from pathlib import Path

from main import run
from src.storage import load_alerts


class IntegrationTests(unittest.TestCase):
    def test_sample_logs_create_four_expected_alerts(self):
        root = Path(__file__).resolve().parents[1]

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "alerts.json"
            summary = run(root / "data" / "sample_logs.csv", output_path)
            saved_alerts = load_alerts(output_path)

        self.assertEqual(summary["records_read"], 12)
        self.assertEqual(summary["valid_records"], 12)
        self.assertEqual(summary["bad_records"], 0)
        self.assertEqual(len(summary["alerts"]), 4)
        self.assertEqual(saved_alerts, summary["alerts"])

        rule_ids = [alert["rule_id"] for alert in summary["alerts"]]
        self.assertEqual(rule_ids, ["R1", "R2", "R3", "R4"])

        for alert in summary["alerts"]:
            self.assertTrue(alert["alert_id"].startswith("ALT-"))
            self.assertTrue(alert["severity"])
            self.assertTrue(alert["evidence"])


if __name__ == "__main__":
    unittest.main()

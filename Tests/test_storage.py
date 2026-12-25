
import unittest
import tempfile
from pathlib import Path

from src.storage import save_alerts, load_alerts


class StorageTests(unittest.TestCase):

    def test_save_and_load_alerts(self):
        sample_alerts = [
            {
                "alert_id": "ALT-0001",
                "rule_name": "Repeated failed logins",
                "severity": "High",
                "affected_entity": "ahmed"
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "alerts.json"

            save_alerts(sample_alerts, file_path)
            loaded_alerts = load_alerts(file_path)

            self.assertEqual(loaded_alerts, sample_alerts)


if __name__ == "__main__":
    unittest.main()

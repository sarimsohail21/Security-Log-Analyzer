
import unittest
import tempfile
from pathlib import Path

from src.parser import read_csv_logs, read_json_logs
from src.normalizer import normalize_events


class ParserTests(unittest.TestCase):

    def test_sample_csv(self):
        root = Path(__file__).resolve().parents[1]

        rows, rejected = read_csv_logs(
            root / "data" / "sample_logs.csv"
        )

        events, bad = normalize_events(rows)

        self.assertGreater(len(events), 0)
        self.assertEqual(rejected, [])
        self.assertEqual(bad, [])

        self.assertEqual(set(events[0]), {
            "timestamp", "source", "event_type",
            "username", "source_ip", "message"
        })

    def test_missing_csv_columns(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "bad.csv"
            file_path.write_text(
                "timestamp,username\n2026-11-01 09:00:00,ali",
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                read_csv_logs(file_path)

    def test_empty_csv(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "empty.csv"
            file_path.write_text("", encoding="utf-8")

            with self.assertRaises(ValueError):
                read_csv_logs(file_path)

    def test_json_logs(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            file_path = Path(temp_dir) / "logs.json"

            file_path.write_text(
                '[{"timestamp":"2026-11-01 09:00:00",'
                '"source":"Windows","event_type":"login_success",'
                '"username":"ali","source_ip":"192.168.1.10",'
                '"message":"Login successful"}]',
                encoding="utf-8"
            )

            rows, rejected = read_json_logs(file_path)

            self.assertEqual(len(rows), 1)
            self.assertEqual(rejected, [])


if __name__ == "__main__":
    unittest.main()

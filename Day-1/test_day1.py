"""
Day-1 Unit Tests
Tests log reading, CSV/TXT parsing, graceful handling of missing fields,
repeated failed-login detection, and non-flagging of isolated single typos.
Run with: python -m unittest test_day1.py -v
"""

import tempfile
import unittest
from pathlib import Path

from detector import FailedLoginDetector
from log_parser import parse_logs
from log_reader import LogFileError


class TestDay1Analyzer(unittest.TestCase):
    def test_missing_file_raises_log_file_error(self) -> None:
        with self.assertRaises(LogFileError):
            parse_logs(Path("missing_file.csv"))

    def test_empty_file_raises_log_file_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_csv = Path(tmp) / "empty.csv"
            empty_csv.write_text("", encoding="utf-8")
            with self.assertRaises(LogFileError):
                parse_logs(empty_csv)

    def test_graceful_handling_of_missing_timestamp_and_ip(self) -> None:
        content = (
            "timestamp,username,ip_address,event_type,status\n"
            ",alice.johnson,10.10.1.24,LOGIN,FAILED\n"
            "2026-01-15 09:00:00,bob.smith,bad_ip,LOGIN,SUCCESS\n"
            ",,,,\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "partial.csv"
            path.write_text(content, encoding="utf-8")
            report = parse_logs(path)

        self.assertEqual(len(report.events), 2)
        self.assertEqual(report.skipped_lines, 1)
        self.assertEqual(report.events[0].timestamp_raw, "MISSING")
        self.assertEqual(report.events[1].ip_address, "UNKNOWN")
        self.assertGreaterEqual(len(report.warnings), 3)

    def test_txt_key_value_log_parsing(self) -> None:
        txt_content = (
            "2026-01-15 10:00:00 username=david.kumar ip=203.0.113.45 event=LOGIN status=FAILED\n"
            "2026-01-15 10:01:00 username=david.kumar ip=203.0.113.45 event=LOGIN status=FAILED\n"
            "2026-01-15 10:02:00 username=david.kumar ip=203.0.113.45 event=LOGIN status=FAILED\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            txt_path = Path(tmp) / "auth.txt"
            txt_path.write_text(txt_content, encoding="utf-8")
            report = parse_logs(txt_path)

        alerts = FailedLoginDetector(threshold=3, window_minutes=15).detect_repeated_failures(report.events)
        self.assertEqual(len(report.events), 3)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].username, "david.kumar")

    def test_single_isolated_failed_login_not_flagged(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-15 08:30:05,bob.smith,10.10.2.15,LOGIN,FAILED\n"
            "2026-01-15 08:30:38,bob.smith,10.10.2.15,LOGIN,SUCCESS\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "typo.csv"
            csv_path.write_text(csv_text, encoding="utf-8")
            report = parse_logs(csv_path)

        alerts = FailedLoginDetector(threshold=3, window_minutes=15).detect_repeated_failures(report.events)
        self.assertEqual(len(alerts), 0)

    def test_sample_logs_end_to_end(self) -> None:
        sample_path = Path(__file__).resolve().parent / "sample_logs.csv"
        report = parse_logs(sample_path)
        alerts = FailedLoginDetector(threshold=3, window_minutes=15).detect_repeated_failures(report.events)
        self.assertEqual(len(report.events), 16)
        self.assertEqual(len(alerts), 2)
        flagged_users = {a.username for a in alerts}
        self.assertEqual(flagged_users, {"admin.ops", "david.kumar"})


if __name__ == "__main__":
    unittest.main()

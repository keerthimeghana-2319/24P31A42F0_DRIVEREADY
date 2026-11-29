"""
Unit tests for Day-4 Multi-Log Event Correlation & Configurable Rules.
Run with: python -m unittest test_day4.py -v
"""

import tempfile
import unittest
from pathlib import Path

from event_correlator import (
    LogFileValidationError,
    analyze_log_files,
    analyze_uploaded_streams,
    load_detection_rules,
)


class TestDay4EventCorrelator(unittest.TestCase):
    def test_load_detection_rules_json(self) -> None:
        cfg = load_detection_rules()
        self.assertEqual(cfg.analyzer_config.failed_login_threshold, 3)
        self.assertEqual(cfg.analyzer_config.time_window_minutes, 15)
        self.assertGreater(cfg.correlation_window_minutes, 0)
        self.assertIn("RULE-001", cfg.rules_metadata)

    def test_normal_successful_logins_only_no_findings(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 09:00:00,neha.verma,10.20.1.14,LOGIN,SUCCESS\n"
            "2026-01-16 09:05:00,priya.nair,10.20.1.29,LOGIN,SUCCESS\n"
            "2026-01-16 09:10:00,rohan.mehta,10.20.2.18,LOGIN,FAILED\n"
            "2026-01-16 09:10:30,rohan.mehta,10.20.2.18,LOGIN,SUCCESS\n"
        )
        res = analyze_uploaded_streams([("normal.csv", csv_text)])
        self.assertEqual(res.total_events_processed, 4)
        self.assertEqual(res.failed_login_count, 1)
        self.assertEqual(res.isolated_failed_login_count, 1)
        self.assertEqual(res.suspicious_finding_count, 0)
        self.assertEqual(res.overall_risk_level, "LOW")

    def test_missing_timestamp_and_invalid_csv_records_handled_gracefully(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            ",neha.verma,10.20.1.14,LOGIN,FAILED\n"
            "2026-01-16 09:01:00,priya.nair,not_an_ip,LOGIN,FAILED\n"
            "2026-01-16 09:02:00,rohan.mehta,10.20.2.18,LOGIN,SUCCESS\n"
            ",,,,\n"
        )
        res = analyze_uploaded_streams([("bad_rows.csv", csv_text)])
        self.assertEqual(res.total_rows_read, 4)
        self.assertEqual(res.total_events_processed, 1)
        self.assertEqual(res.skipped_rows, 3)
        self.assertGreaterEqual(len(res.warnings), 3)

    def test_empty_log_file_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_file = Path(tmp) / "empty.csv"
            empty_file.write_text("", encoding="utf-8")
            with self.assertRaises(LogFileValidationError):
                analyze_log_files([empty_file])

    def test_multi_file_correlation_is_reproducible(self) -> None:
        day4_sample = Path(__file__).resolve().parent / "sample_logs.csv"
        day1_sample = Path(__file__).resolve().parent.parent / "Day-1" / "sample_logs.csv"

        res1 = analyze_log_files([day1_sample, day4_sample])
        res2 = analyze_log_files([day1_sample, day4_sample])

        self.assertEqual(res1.total_events_processed, res2.total_events_processed)
        self.assertEqual(res1.suspicious_finding_count, res2.suspicious_finding_count)
        self.assertEqual(len(res1.incident_clusters), len(res2.incident_clusters))
        self.assertEqual(res1.total_events_processed, 54)
        self.assertGreater(res1.correlated_event_count, 0)
        self.assertGreater(len(res1.incident_clusters), 0)
        self.assertEqual(res1.overall_risk_level, "CRITICAL")

    def test_repeated_failures_and_post_failure_success_correlated_cluster(self) -> None:
        file_a = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 10:00:00,admin.ops,203.0.113.210,LOGIN,FAILED\n"
            "2026-01-16 10:00:30,admin.ops,203.0.113.210,LOGIN,FAILED\n"
            "2026-01-16 10:01:00,admin.ops,203.0.113.210,LOGIN,FAILED\n"
        )
        file_b = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 10:02:00,admin.ops,198.51.100.77,LOGIN,SUCCESS\n"
            "2026-01-16 10:03:00,admin.ops,198.51.100.77,MFA_DISABLED,SUCCESS\n"
        )
        res = analyze_uploaded_streams([("gateway.csv", file_a), ("iam.csv", file_b)])
        rules = {f.rule_id for f in res.findings}
        self.assertIn("RULE-001", rules)
        self.assertIn("RULE-002", rules)
        self.assertIn("RULE-005", rules)
        self.assertEqual(len(res.incident_clusters), 1)
        self.assertEqual(res.incident_clusters[0].severity, "CRITICAL")
        self.assertEqual(set(res.incident_clusters[0].source_files), {"gateway.csv", "iam.csv"})


if __name__ == "__main__":
    unittest.main()

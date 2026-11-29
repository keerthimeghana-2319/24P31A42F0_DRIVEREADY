"""
Unit tests for AI Security Log Analyzer Agent (Day-1).
Run with: python -m unittest test_task.py -v
"""

import tempfile
import unittest
from pathlib import Path

from task import (
    AnalyzerConfig,
    FutureLLMExplainer,
    LogFileValidationError,
    LogParser,
    SecurityLogAnalyzerAgent,
    SecurityReportFormatter,
)


class TestLogParser(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = LogParser()

    def test_missing_file_raises_validation_error(self) -> None:
        with self.assertRaises(LogFileValidationError):
            self.parser.parse_csv(Path("non_existent_log_file.csv"))

    def test_non_csv_file_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            txt_file = Path(tmpdir) / "logs.txt"
            txt_file.write_text("hello", encoding="utf-8")
            with self.assertRaises(LogFileValidationError):
                self.parser.parse_csv(txt_file)

    def test_missing_required_headers_raises_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_csv = Path(tmpdir) / "bad.csv"
            bad_csv.write_text("timestamp,username\n2026-01-10 09:00:00,alice\n", encoding="utf-8")
            with self.assertRaises(LogFileValidationError):
                self.parser.parse_csv(bad_csv)

    def test_graceful_handling_of_invalid_and_missing_values(self) -> None:
        csv_content = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 09:00:00,alice.johnson,10.0.0.15,LOGIN,SUCCESS\n"
            "not-a-timestamp,bob.smith,10.0.0.16,LOGIN,FAILED\n"
            "2026-01-10 09:02:00,charlie.patel,999.999.1.1,LOGIN,FAILED\n"
            "2026-01-10 09:03:00,,10.0.0.20,LOGIN,FAILED\n"
            ",,,,\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_file = Path(tmpdir) / "mixed.csv"
            csv_file.write_text(csv_content, encoding="utf-8")
            result = self.parser.parse_csv(csv_file)

        self.assertEqual(result.total_rows_read, 5)
        self.assertEqual(len(result.records), 2)
        self.assertEqual(result.skipped_rows, 3)
        self.assertEqual(result.records[1].username, "<unknown>")
        self.assertGreaterEqual(len(result.warnings), 4)


class TestDetectionEngine(unittest.TestCase):
    def _analyze_csv_text(self, csv_text: str, config: AnalyzerConfig | None = None):
        agent = SecurityLogAnalyzerAgent(config=config)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "test.csv"
            path.write_text(csv_text, encoding="utf-8")
            return agent.analyze_file(path)

    def test_single_isolated_failed_login_is_not_flagged(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 08:30:00,bob.smith,10.10.2.15,LOGIN,FAILED\n"
            "2026-01-10 08:30:35,bob.smith,10.10.2.15,LOGIN,SUCCESS\n"
            "2026-01-10 09:00:00,alice.johnson,10.10.2.10,LOGIN,SUCCESS\n"
        )
        report = self._analyze_csv_text(csv_text)
        self.assertEqual(report.total_records_analysed, 3)
        self.assertEqual(report.failed_login_count, 1)
        self.assertEqual(report.isolated_failed_login_count, 1)
        self.assertEqual(report.suspicious_activity_count, 0)
        self.assertEqual(report.overall_risk_level, "LOW")

    def test_repeated_failed_logins_triggers_rule_001(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 10:00:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-10 10:01:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-10 10:02:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-10 10:03:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
        )
        report = self._analyze_csv_text(csv_text)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("RULE-001", rule_ids)
        self.assertIn("david.kumar", report.affected_usernames)
        self.assertIn("203.0.113.45", report.relevant_source_ips)

    def test_low_severity_classification_for_borderline_failures(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 10:00:00,elena.ross,203.0.113.88,LOGIN,FAILED\n"
            "2026-01-10 10:04:00,elena.ross,203.0.113.88,LOGIN,FAILED\n"
            "2026-01-10 10:08:00,elena.ross,203.0.113.88,LOGIN,FAILED\n"
        )
        report = self._analyze_csv_text(csv_text)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].severity, "LOW")
        self.assertEqual(report.findings[0].risk_score, 25)

    def test_failures_outside_time_window_do_not_cluster(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 08:00:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-10 09:00:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-10 10:00:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
        )
        report = self._analyze_csv_text(csv_text, AnalyzerConfig(failed_login_threshold=3, time_window_minutes=15))
        self.assertEqual(report.suspicious_activity_count, 0)

    def test_success_after_repeated_failures_triggers_rule_002(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 11:00:00,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 11:00:30,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 11:01:00,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 11:01:45,admin.ops,198.51.100.77,LOGIN,SUCCESS\n"
        )
        report = self._analyze_csv_text(csv_text)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("RULE-001", rule_ids)
        self.assertIn("RULE-002", rule_ids)
        self.assertIn(report.overall_risk_level, {"HIGH", "CRITICAL"})

    def test_password_spraying_triggers_rule_003(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 12:00:00,alice.johnson,192.0.2.99,LOGIN,FAILED\n"
            "2026-01-10 12:01:00,bob.smith,192.0.2.99,LOGIN,FAILED\n"
            "2026-01-10 12:02:00,charlie.patel,192.0.2.99,LOGIN,FAILED\n"
            "2026-01-10 12:03:00,elena.ross,192.0.2.99,LOGIN,FAILED\n"
        )
        report = self._analyze_csv_text(csv_text)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("RULE-003", rule_ids)
        self.assertIn("192.0.2.99", report.relevant_source_ips)

    def test_distributed_failures_triggers_rule_004(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 13:00:00,svc.backup,192.0.2.150,LOGIN,FAILED\n"
            "2026-01-10 13:02:00,svc.backup,198.51.100.151,LOGIN,FAILED\n"
            "2026-01-10 13:04:00,svc.backup,203.0.113.152,LOGIN,FAILED\n"
        )
        report = self._analyze_csv_text(csv_text)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("RULE-004", rule_ids)

    def test_sensitive_action_after_failures_triggers_rule_005(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-10 14:00:00,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 14:00:20,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 14:00:40,admin.ops,198.51.100.77,LOGIN,FAILED\n"
            "2026-01-10 14:01:00,admin.ops,198.51.100.77,LOGIN,SUCCESS\n"
            "2026-01-10 14:02:00,admin.ops,198.51.100.77,PRIVILEGE_ESCALATION,SUCCESS\n"
        )
        report = self._analyze_csv_text(csv_text)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("RULE-005", rule_ids)
        self.assertEqual(report.overall_risk_level, "CRITICAL")

    def test_sample_logs_end_to_end(self) -> None:
        sample_path = Path(__file__).resolve().parent / "sample_logs.csv"
        agent = SecurityLogAnalyzerAgent()
        report = agent.analyze_file(sample_path)
        self.assertGreater(report.total_records_analysed, 20)
        self.assertGreater(report.suspicious_activity_count, 0)
        text_output = SecurityReportFormatter.format_text_report(report)
        self.assertIn("SUMMARY METRICS", text_output)
        self.assertIn("PRIORITIZED DEFENSIVE RECOMMENDATIONS", text_output)

    def test_future_llm_explainer_not_implemented_in_day1(self) -> None:
        llm = FutureLLMExplainer(user_consented=False)
        with self.assertRaises(NotImplementedError):
            llm.build_executive_summary(0, 0, 0, 0, [])


if __name__ == "__main__":
    unittest.main()

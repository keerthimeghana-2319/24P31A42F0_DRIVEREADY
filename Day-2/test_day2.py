"""
Day-2 Unit Tests
Tests detection rules, risk classification, incident grouping, secret redaction,
and Groq AI fallback/error handling independently of a live Groq API key.
Run with: python -m unittest test_day2.py -v
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import groq

from ai_analyzer import GroqSecurityAnalyzer
from detection_engine import AdvancedDetectionEngine
from incident_grouper import IncidentGrouper
from risk_classifier import RiskClassifier
from utils import LogFileError, extract_account_statuses, parse_logs, sanitize_text


class TestDay2DetectionAndGrouping(unittest.TestCase):
    def _run_pipeline_on_csv(self, csv_text: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.csv"
            path.write_text(csv_text, encoding="utf-8")
            report = parse_logs(path)
            acct = extract_account_statuses(path)
        alerts = AdvancedDetectionEngine().detect_all(report.events, account_statuses=acct)
        classified = RiskClassifier().classify_all(alerts)
        incidents = IncidentGrouper().group_alerts(classified)
        return report, classified, incidents

    def test_normal_login_activity_raises_no_alerts(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 09:00:00,neha.verma,10.20.1.14,LOGIN,SUCCESS\n"
            "2026-01-16 09:10:00,rohan.mehta,10.20.2.18,LOGIN,FAILED\n"
            "2026-01-16 09:10:30,rohan.mehta,10.20.2.18,LOGIN,SUCCESS\n"
        )
        _, alerts, incidents = self._run_pipeline_on_csv(csv_text)
        self.assertEqual(len(alerts), 0)
        self.assertEqual(len(incidents), 0)

    def test_multiple_failed_logins_classified_without_false_critical(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 10:00:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-16 10:01:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-16 10:02:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
            "2026-01-16 10:03:00,david.kumar,203.0.113.45,LOGIN,FAILED\n"
        )
        _, alerts, _ = self._run_pipeline_on_csv(csv_text)
        categories = {a.event_category for a in alerts}
        self.assertIn("REPEATED_FAILED_LOGINS", categories)
        # No post-failure success or privileged action -> must NOT be CRITICAL
        self.assertTrue(all(a.severity != "CRITICAL" for a in alerts))

    def test_failed_logins_followed_by_success_and_privileged_activity(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 10:12:05,admin.ops,203.0.113.50,LOGIN,FAILED\n"
            "2026-01-16 10:12:38,admin.ops,203.0.113.50,LOGIN,FAILED\n"
            "2026-01-16 10:13:11,admin.ops,203.0.113.50,LOGIN,FAILED\n"
            "2026-01-16 10:15:20,admin.ops,198.51.100.77,LOGIN,SUCCESS\n"
            "2026-01-16 10:16:05,admin.ops,198.51.100.77,PRIVILEGE_ESCALATION,SUCCESS\n"
        )
        _, alerts, incidents = self._run_pipeline_on_csv(csv_text)
        categories = {a.event_category for a in alerts}
        self.assertIn("REPEATED_FAILED_LOGINS", categories)
        self.assertIn("SUCCESS_AFTER_FAILED_LOGINS", categories)
        self.assertIn("PRIVILEGED_ACCOUNT_ACTIVITY", categories)
        self.assertEqual(incidents[0].severity, "CRITICAL")
        self.assertEqual(len(incidents), 1)

    def test_access_denied_and_inactive_account_detection(self) -> None:
        csv_text = (
            "timestamp,username,ip_address,event_type,status,account_status\n"
            "2026-01-16 10:45:10,former.intern,192.0.2.140,LOGIN,SUCCESS,INACTIVE\n"
            "2026-01-16 11:05:10,kiran.rao,192.0.2.88,RESOURCE_ACCESS,ACCESS_DENIED,ACTIVE\n"
            "2026-01-16 11:06:00,kiran.rao,192.0.2.88,RESOURCE_ACCESS,ACCESS_DENIED,ACTIVE\n"
            "2026-01-16 11:06:45,kiran.rao,192.0.2.88,RESOURCE_ACCESS,ACCESS_DENIED,ACTIVE\n"
        )
        _, alerts, _ = self._run_pipeline_on_csv(csv_text)
        categories = {a.event_category for a in alerts}
        self.assertIn("INACTIVE_ACCOUNT_ACTIVITY", categories)
        self.assertIn("REPEATED_ACCESS_DENIED", categories)

    def test_empty_log_file_raises_log_file_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.csv"
            empty.write_text("", encoding="utf-8")
            with self.assertRaises(LogFileError):
                parse_logs(empty)

    def test_secret_sanitization(self) -> None:
        dirty = "user=alice password=MySecret123 token=tok_abc999 gsk_1234567890abcdef"
        cleaned = sanitize_text(dirty)
        self.assertNotIn("MySecret123", cleaned)
        self.assertNotIn("tok_abc999", cleaned)
        self.assertNotIn("gsk_1234567890abcdef", cleaned)


class TestDay2GroqFallbackAndValidation(unittest.TestCase):
    def setUp(self) -> None:
        sample = Path(__file__).resolve().parent / "sample_logs_day2.csv"
        report = parse_logs(sample)
        acct = extract_account_statuses(sample)
        alerts = RiskClassifier().classify_all(
            AdvancedDetectionEngine().detect_all(report.events, acct)
        )
        self.incidents = IncidentGrouper().group_alerts(alerts)
        self.total_events = len(report.events)

    def test_missing_api_key_uses_rule_based_fallback(self) -> None:
        with patch.dict(os.environ, {"GROQ_API_KEY": "paste_your_groq_api_key_here"}, clear=False):
            ai_report = GroqSecurityAnalyzer().analyze_incidents(self.incidents, self.total_events)
        self.assertIn("Rule-Based Fallback", ai_report.analysis_source)
        self.assertTrue(ai_report.incident_explanations)
        self.assertTrue(ai_report.defensive_recommendations)

    def test_invalid_ai_json_response_triggers_safe_fallback(self) -> None:
        mock_client = MagicMock()
        mock_client.chat.completions.create.return_value = MagicMock(
            choices=[MagicMock(message=MagicMock(content="not valid json!"))]
        )
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test_fake_key_123456"}, clear=False):
            with patch("ai_analyzer.Groq", return_value=mock_client):
                ai_report = GroqSecurityAnalyzer().analyze_incidents(self.incidents, self.total_events)
        self.assertIn("Rule-Based Fallback", ai_report.analysis_source)
        self.assertIn("unexpected response", ai_report.status_notice)

    def test_groq_rate_limit_triggers_safe_fallback(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        err = groq.RateLimitError("rate limited", response=mock_resp, body=None)
        mock_client = MagicMock()
        mock_client.chat.completions.create.side_effect = err
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_test_fake_key_123456"}, clear=False):
            with patch("ai_analyzer.Groq", return_value=mock_client):
                ai_report = GroqSecurityAnalyzer().analyze_incidents(self.incidents, self.total_events)
        self.assertIn("Rule-Based Fallback", ai_report.analysis_source)
        self.assertIn("rate limit", ai_report.status_notice.lower())

    def test_valid_groq_json_response_accepted(self) -> None:
        valid_json = (
            '{"incident_summary": "Summary text.", '
            '"plain_language_explanation": "Plain explanation.", '
            '"why_investigation_needed": "Needs review.", '
            '"defensive_recommendations": ["Verify with user", "Enable MFA", "Review logs"]}'
        )
        mock_client = MagicMock()
        mock_client.chat.completions.create.return_value = MagicMock(
            choices=[MagicMock(message=MagicMock(content=valid_json))]
        )
        with patch.dict(
            os.environ,
            {"GROQ_API_KEY": "gsk_test_fake_key_123456", "GROQ_MODEL": "openai/gpt-oss-20b"},
            clear=False,
        ):
            with patch("ai_analyzer.Groq", return_value=mock_client):
                ai_report = GroqSecurityAnalyzer().analyze_incidents(self.incidents, self.total_events)
        self.assertEqual(ai_report.analysis_source, "Groq AI (openai/gpt-oss-20b)")
        self.assertEqual(ai_report.incident_summary, "Summary text.")


if __name__ == "__main__":
    unittest.main()

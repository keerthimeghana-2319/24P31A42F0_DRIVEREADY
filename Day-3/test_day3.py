"""
Day-3 End-to-End Integration & Dashboard Tests
Covers all 10 required test cases plus PDF/JSON/CSV report generation and
Streamlit AppTest UI verification.
Run with: python -m unittest test_day3.py -v
"""

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import groq
from streamlit.testing.v1 import AppTest

DAY3_DIR = Path(__file__).resolve().parent
if str(DAY3_DIR) not in sys.path:
    sys.path.insert(0, str(DAY3_DIR))

from file_handler import (  # noqa: E402
    analyze_log_path,
    analyze_uploaded_bytes,
    sanitize_filename,
)
from log_reader import LogFileError  # noqa: E402
from report_generator import (  # noqa: E402
    generate_alerts_csv,
    generate_json_report,
    generate_pdf_report,
)


class TestDay3IntegrationAndReports(unittest.TestCase):
    def test_01_normal_login_activity(self) -> None:
        normal_csv = DAY3_DIR / "sample_logs" / "normal_activity.csv"
        res = analyze_log_path(normal_csv, enable_groq_ai=False)
        self.assertEqual(res.file_info.parsed_events, 5)
        self.assertEqual(len(res.alerts), 0)
        self.assertEqual(len(res.incidents), 0)

    def test_02_to_06_all_suspicious_categories_csv_and_txt(self) -> None:
        sample_csv = DAY3_DIR / "sample_logs" / "sample_auth_events.csv"
        res = analyze_log_path(sample_csv, enable_groq_ai=False)
        categories = {a.event_category for a in res.alerts}
        self.assertIn("REPEATED_FAILED_LOGINS", categories)
        self.assertIn("SUCCESS_AFTER_FAILED_LOGINS", categories)
        self.assertIn("SUSPICIOUS_SOURCE_IP", categories)
        self.assertIn("PRIVILEGED_ACCOUNT_ACTIVITY", categories)
        self.assertIn("REPEATED_ACCESS_DENIED", categories)
        self.assertIn("INACTIVE_ACCOUNT_ACTIVITY", categories)
        self.assertIn("ABNORMAL_EVENT_FREQUENCY", categories)

        # Also verify TXT sample upload flow
        txt_bytes = (DAY3_DIR / "sample_logs" / "sample_sys_events.txt").read_bytes()
        txt_res = analyze_uploaded_bytes("sample_sys_events.txt", txt_bytes, enable_groq_ai=False)
        txt_cats = {a.event_category for a in txt_res.alerts}
        self.assertIn("REPEATED_FAILED_LOGINS", txt_cats)
        self.assertIn("SUCCESS_AFTER_FAILED_LOGINS", txt_cats)
        self.assertIn("REPEATED_ACCESS_DENIED", txt_cats)

    def test_07_empty_file_rejected_gracefully(self) -> None:
        with self.assertRaises(LogFileError):
            analyze_uploaded_bytes("empty.csv", b"")

    def test_08_invalid_file_format_and_filename_sanitization(self) -> None:
        self.assertEqual(sanitize_filename("../../evil<script>.csv"), "evil_script_.csv")
        with self.assertRaises(LogFileError):
            analyze_uploaded_bytes("malware.exe", b"MZ...")

    def test_09_missing_groq_api_key_still_works(self) -> None:
        sample_csv = DAY3_DIR / "sample_logs" / "sample_auth_events.csv"
        with patch.dict(os.environ, {"GROQ_API_KEY": "paste_your_groq_api_key_here"}, clear=False):
            res = analyze_log_path(sample_csv, enable_groq_ai=True)
        self.assertIn("Rule-Based Fallback", res.ai_report.analysis_source)
        self.assertGreater(len(res.alerts), 0)

    def test_10_groq_api_unavailable_fallback_and_reports(self) -> None:
        sample_csv = DAY3_DIR / "sample_logs" / "sample_auth_events.csv"
        mock_client = MagicMock()
        mock_client.chat.completions.create.side_effect = groq.APIConnectionError(
            request=MagicMock()
        )
        with patch.dict(os.environ, {"GROQ_API_KEY": "gsk_fake_test_key_12345"}, clear=False):
            with patch("ai_analyzer.Groq", return_value=mock_client):
                res = analyze_log_path(sample_csv, enable_groq_ai=True)

        self.assertIn("Rule-Based Fallback", res.ai_report.analysis_source)

        # Verify PDF, JSON, and CSV reports
        pdf_bytes = generate_pdf_report(res)
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

        json_data = json.loads(generate_json_report(res))
        self.assertEqual(json_data["uploaded_filename"], "sample_auth_events.csv")
        self.assertGreater(json_data["summary"]["total_incidents"], 0)

        csv_text = generate_alerts_csv(res)
        self.assertIn("Alert ID,Event Category,Username", csv_text)
        self.assertIn("sample_auth_events.csv", csv_text)

    def test_11_streamlit_dashboard_ui_end_to_end(self) -> None:
        at = AppTest.from_file(str(DAY3_DIR / "app.py"), default_timeout=30)
        at.run()
        self.assertFalse(at.exception, msg=f"Initial render failed: {at.exception}")

        analyze_btn = [b for b in at.button if "Analyze Log File" in b.label][0]
        analyze_btn.click().run()
        self.assertFalse(at.exception, msg=f"Analyze click failed: {at.exception}")

        metric_labels = {m.label for m in at.metric}
        self.assertIn("Total Log Records Analysed", metric_labels)
        self.assertIn("Total Incidents Identified", metric_labels)
        self.assertIn("CRITICAL Alerts", metric_labels)
        self.assertEqual(len(at.get("vega_lite_chart")), 4)
        self.assertEqual(len(at.get("download_button")), 3)


if __name__ == "__main__":
    unittest.main()

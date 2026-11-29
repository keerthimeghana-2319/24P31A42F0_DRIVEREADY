"""
Unit tests for Day-5 AI Investigation Agent & Day-6 Report Generator.
Run with: python -m unittest test_day5_day6.py -v
"""

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

DAY5_DIR = Path(__file__).resolve().parent
DAY4_DIR = DAY5_DIR.parent / "Day-4"
DAY6_DIR = DAY5_DIR.parent / "Day-6"
for _p in (str(DAY5_DIR), str(DAY4_DIR), str(DAY6_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ai_analyzer import AISecurityInvestigationAgent  # noqa: E402
from event_correlator import analyze_log_files, analyze_uploaded_streams  # noqa: E402
from prompts import build_sanitized_evidence_payload  # noqa: E402
from report_generator import (  # noqa: E402
    generate_findings_csv,
    generate_markdown_report,
    generate_pdf_report,
    is_pdf_supported,
)


class TestDay5AndDay6Integration(unittest.TestCase):
    def setUp(self) -> None:
        self.day4_sample = DAY4_DIR / "sample_logs.csv"
        self.analysis = analyze_log_files([self.day4_sample])
        self.agent = AISecurityInvestigationAgent()

    def test_offline_fallback_when_consent_not_granted(self) -> None:
        report = self.agent.investigate(self.analysis, allow_external_ai=False)
        self.assertIn("Local Rule-Based Fallback", report.analysis_mode)
        self.assertTrue(report.observed_facts)
        self.assertTrue(report.possible_explanations)
        self.assertTrue(report.defensive_recommendations)
        self.assertTrue(report.investigation_limitations)

    def test_api_unavailable_triggers_safe_fallback(self) -> None:
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}, clear=False):
            report = self.agent.investigate(self.analysis, allow_external_ai=True)
        self.assertIn("Local Rule-Based Fallback", report.analysis_mode)
        self.assertIn("Fallback active", report.api_notice)

    def test_interactive_security_questions_grounded_in_evidence(self) -> None:
        questions = [
            "What are the most suspicious findings?",
            "Which accounts require further investigation?",
            "Why was this event classified as high risk?",
            "What defensive steps should be considered?",
            "Summarize the authentication activity.",
        ]
        for q in questions:
            resp = self.agent.answer_security_question(q, self.analysis, allow_external_ai=False)
            self.assertTrue(resp.answer)
            self.assertIn("Local Rule-Based Fallback", resp.analysis_mode)

    def test_no_suspicious_findings_investigation_and_reports(self) -> None:
        benign_csv = (
            "timestamp,username,ip_address,event_type,status\n"
            "2026-01-16 08:00:00,neha.verma,10.20.1.14,LOGIN,SUCCESS\n"
            "2026-01-16 08:05:00,priya.nair,10.20.1.29,LOGIN,SUCCESS\n"
        )
        benign_analysis = analyze_uploaded_streams([("benign.csv", benign_csv)])
        inv = self.agent.investigate(benign_analysis, allow_external_ai=False)
        self.assertIn("No Suspicious Patterns Flagged", inv.incident_title)

        md = generate_markdown_report(benign_analysis, inv)
        self.assertIn("No suspicious findings exceeded", md)

    def test_redaction_masks_ips_and_usernames(self) -> None:
        payload = build_sanitized_evidence_payload(
            self.analysis, redact_ips=True, redact_usernames=True
        )
        self.assertTrue(all(ip.startswith("IP_") for ip in payload["source_ips"]))
        self.assertTrue(all(u.startswith("USER_") for u in payload["affected_usernames"]))

    def test_day6_markdown_csv_and_pdf_report_generation(self) -> None:
        inv = self.agent.investigate(self.analysis, allow_external_ai=False)
        md = generate_markdown_report(self.analysis, inv)
        csv_text = generate_findings_csv(self.analysis)

        self.assertIn("## 1. Analysis Summary", md)
        self.assertIn("## 5. Defensive Recommendations", md)
        self.assertIn("Finding ID,Event ID,Timestamp,Username,Source IP", csv_text)
        self.assertIn("FND-001", csv_text)

        if is_pdf_supported():
            pdf_bytes = generate_pdf_report(self.analysis, inv)
            self.assertIsNotNone(pdf_bytes)
            self.assertTrue(pdf_bytes.startswith(b"%PDF"))


if __name__ == "__main__":
    unittest.main()

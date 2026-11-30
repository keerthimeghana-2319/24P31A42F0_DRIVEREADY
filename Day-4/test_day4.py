"""
Day-4 Unit & Integration Tests
Tests Pydantic IncidentRecord validation, Google Sheets + CSV fallback logging,
all 4 LangChain @tool functions, and agent error/trace handling.
Run with: python -m unittest test_day4.py -v
"""

import csv
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import groq
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from pydantic import ValidationError

from agent import SecurityToolCallingAgent, print_agent_trace
from models import IncidentRecord
from sheets_logger import SHEET_HEADERS, log_incident_record
from tools import (
    check_ip_activity,
    check_user_activity,
    get_severity_summary,
    load_and_analyze_log_file,
    log_incident,
)

DAY4_DIR = Path(__file__).resolve().parent
SAMPLE_LOG = DAY4_DIR.parent / "Day-3" / "sample_logs" / "sample_auth_events.csv"


class TestDay4ModelsAndSheets(unittest.TestCase):
    def test_pydantic_incident_record_valid_and_defaults(self) -> None:
        rec = IncidentRecord(
            incident_id="INC-001",
            category="PRIVILEGED_ACCOUNT_ACTIVITY",
            severity="CRITICAL",
            username="  ",
            source_ip="",
            event_count=5,
            summary="Repeated failures followed by admin login.",
            recommended_action="Verify login with admin account owner.",
        )
        self.assertEqual(rec.username, "unknown")
        self.assertEqual(rec.source_ip, "unknown")
        self.assertEqual(len(rec.to_row()), 8)

    def test_pydantic_rejects_invalid_severity_and_zero_count(self) -> None:
        with self.assertRaises(ValidationError):
            IncidentRecord(
                incident_id="INC-002",
                category="LOGIN",
                severity="EXTREME",  # invalid
                username="alice",
                source_ip="10.0.0.1",
                event_count=2,
                summary="Invalid severity test.",
                recommended_action="Review logs.",
            )
        with self.assertRaises(ValidationError):
            IncidentRecord(
                incident_id="INC-003",
                category="LOGIN",
                severity="HIGH",
                username="alice",
                source_ip="10.0.0.1",
                event_count=0,  # must be >= 1
                summary="Zero count test.",
                recommended_action="Review logs.",
            )

    def test_sheets_logger_falls_back_to_local_csv_without_credentials(self) -> None:
        rec = IncidentRecord(
            incident_id="INC-900",
            category="REPEATED_FAILED_LOGINS",
            severity="HIGH",
            username="david.kumar",
            source_ip="203.0.113.45",
            event_count=4,
            summary="Repeated failed login attempts detected.",
            recommended_action="Verify with david.kumar and check MFA.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "fallback.csv"
            with patch.dict(
                os.environ,
                {"GOOGLE_SHEETS_CREDENTIALS_FILE": "paste_path_to_service_account_json_here"},
                clear=False,
            ):
                result = log_incident_record(rec, csv_fallback_path=csv_path)

            self.assertEqual(result.destination, "local_csv")
            self.assertTrue(csv_path.exists())
            with csv_path.open("r", encoding="utf-8", newline="") as f:
                rows = list(csv.reader(f))
            self.assertEqual(rows[0], SHEET_HEADERS)
            self.assertEqual(rows[1][0], "INC-900")
            self.assertEqual(rows[1][2], "HIGH")

    def test_sheets_logger_writes_to_mocked_google_sheet(self) -> None:
        rec = IncidentRecord(
            incident_id="INC-901",
            category="INACTIVE_ACCOUNT_ACTIVITY",
            severity="CRITICAL",
            username="former.contractor",
            source_ip="192.0.2.144",
            event_count=1,
            summary="Inactive contractor account logged in.",
            recommended_action="Verify account status with HR/IT immediately.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            fake_creds = Path(tmp) / "creds.json"
            fake_creds.write_text("{}", encoding="utf-8")

            mock_ws = MagicMock()
            mock_ws.get_all_values.return_value = []
            mock_client = MagicMock()
            mock_client.open.return_value.sheet1 = mock_ws

            with patch.dict(
                os.environ,
                {"GOOGLE_SHEETS_CREDENTIALS_FILE": str(fake_creds)},
                clear=False,
            ):
                with patch("sheets_logger.gspread.service_account", return_value=mock_client):
                    result = log_incident_record(rec)

            self.assertEqual(result.destination, "google_sheets")
            self.assertEqual(mock_ws.append_row.call_count, 2)
            mock_ws.append_row.assert_any_call(SHEET_HEADERS)
            mock_ws.append_row.assert_any_call(rec.to_row())


class TestDay4LangChainToolsAndAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        load_and_analyze_log_file(SAMPLE_LOG)

    def test_check_ip_activity_existing_and_nonexistent(self) -> None:
        found = check_ip_activity.invoke({"source_ip": "198.51.100.77"})
        self.assertIn("admin.ops", found)

        missing = check_ip_activity.invoke({"source_ip": "192.0.2.254"})
        self.assertIn("No suspicious alerts", missing)

    def test_check_user_activity_partial_match(self) -> None:
        res = check_user_activity.invoke({"username": "admin"})
        self.assertIn("admin.ops", res)

    def test_get_severity_summary_and_invalid_input(self) -> None:
        crit = get_severity_summary.invoke({"severity": "CRITICAL"})
        self.assertIn("CRITICAL", crit)

        bad = get_severity_summary.invoke({"severity": "SUPER"})
        self.assertIn("Invalid severity", bad)

    def test_log_incident_tool_catches_pydantic_validation_error(self) -> None:
        bad_res = log_incident.invoke(
            {
                "incident_id": "INC-099",
                "category": "LOGIN",
                "severity": "EXTREME",
                "username": "admin.ops",
                "source_ip": "198.51.100.77",
                "event_count": 3,
                "summary": "Invalid severity test.",
                "recommended_action": "Verify login.",
            }
        )
        self.assertIn("Validation failed", bad_res)

    def test_log_incident_tool_saves_valid_record_to_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_csv = Path(tmp) / "tool_fallback.csv"
            with patch("sheets_logger.LOCAL_CSV_FALLBACK", tmp_csv):
                with patch("tools.log_incident_record") as mock_logger:
                    mock_logger.return_value = MagicMock(
                        message="Saved incident 'INC-777' to local fallback CSV."
                    )
                    ok_res = log_incident.invoke(
                        {
                            "incident_id": "INC-777",
                            "category": "PRIVILEGED_ACCOUNT_ACTIVITY",
                            "severity": "critical",
                            "username": "admin.ops",
                            "source_ip": "198.51.100.77",
                            "event_count": 6,
                            "summary": "Admin escalation after repeated failures.",
                            "recommended_action": "Confirm activity with admin owner.",
                        }
                    )
        self.assertIn("INC-777", ok_res)
        self.assertIn("severity=CRITICAL", ok_res)

    def test_agent_handles_429_rate_limit_and_trace_printer(self) -> None:
        agent = SecurityToolCallingAgent()
        mock_compiled = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status_code = 429
        mock_compiled.invoke.side_effect = groq.RateLimitError(
            "429 Too Many Requests", response=mock_resp, body=None
        )
        agent._agent = mock_compiled  # noqa: SLF001
        agent._model_name = "openai/gpt-oss-20b"  # noqa: SLF001

        with patch.object(agent, "_ensure_agent", return_value=(True, "ok")):
            turn = agent.ask("What CRITICAL alerts do we have?")
        self.assertTrue(turn.used_fallback)
        self.assertIn("429", turn.answer)

        # Verify trace helper works cleanly with LangChain messages
        sample_msgs = [
            HumanMessage(content="Check CRITICAL alerts"),
            AIMessage(content="", tool_calls=[{"name": "get_severity_summary", "args": {"severity": "CRITICAL"}, "id": "call_1"}]),
            ToolMessage(content="CRITICAL: 3", tool_call_id="call_1", name="get_severity_summary"),
            AIMessage(content="There are 3 CRITICAL alerts."),
        ]
        buf = io.StringIO()
        with redirect_stdout(buf):
            print_agent_trace(sample_msgs)
        self.assertIn("AGENT TOOL-CALLING TRACE", buf.getvalue())
        self.assertIn("get_severity_summary", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

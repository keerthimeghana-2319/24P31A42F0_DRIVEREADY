"""
Day-4 Module 2: Google Sheets Incident Logger (with Local CSV Fallback)
Logs validated IncidentRecord rows to Google Sheets ("AI Security Incident Log")
using gspread and a service account JSON path loaded from .env.
Automatically falls back to Day-4/local_incident_log.csv when Google Sheets
credentials are missing or the remote sheet cannot be reached.
"""

from __future__ import annotations

import csv
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

from models import IncidentRecord

DAY4_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY4_DIR.parent
DEFAULT_SHEET_NAME = "AI Security Incident Log"
LOCAL_CSV_FALLBACK = DAY4_DIR / "local_incident_log.csv"
PLACEHOLDER_CREDS = "paste_path_to_service_account_json_here"

SHEET_HEADERS = [
    "incident_id",
    "category",
    "severity",
    "username",
    "source_ip",
    "event_count",
    "summary",
    "recommended_action",
]

try:
    import gspread
except ImportError:  # pragma: no cover
    gspread = None


@dataclass
class LogSaveResult:
    """Result metadata returned after logging an incident."""

    destination: str  # "google_sheets" or "local_csv"
    location: str
    message: str


def get_credentials_file_path() -> Optional[Path]:
    """Read GOOGLE_SHEETS_CREDENTIALS_FILE from project root .env safely."""
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=False)

    raw_path = os.getenv("GOOGLE_SHEETS_CREDENTIALS_FILE", "").strip().strip('"')
    if not raw_path or raw_path == PLACEHOLDER_CREDS:
        return None

    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        candidate = (PROJECT_ROOT / candidate).resolve()
    return candidate if candidate.exists() and candidate.is_file() else None


def append_to_local_csv(record: IncidentRecord, csv_path: Path = LOCAL_CSV_FALLBACK) -> Path:
    """Append a validated IncidentRecord to the local fallback CSV file."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    needs_header = not csv_path.exists() or csv_path.stat().st_size == 0

    with csv_path.open("a", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        if needs_header:
            writer.writerow(SHEET_HEADERS)
        writer.writerow(record.to_row())
    return csv_path


def log_incident_record(
    record: IncidentRecord,
    sheet_name: str = DEFAULT_SHEET_NAME,
    csv_fallback_path: Path = LOCAL_CSV_FALLBACK,
) -> LogSaveResult:
    """
    Save a validated IncidentRecord to Google Sheets, falling back to local CSV
    if credentials are missing, gspread is unavailable, or the API call fails.
    """
    creds_path = get_credentials_file_path()
    if creds_path is None:
        saved_path = append_to_local_csv(record, csv_fallback_path)
        return LogSaveResult(
            destination="local_csv",
            location=str(saved_path),
            message=(
                f"Google Sheets credentials not configured in .env; saved incident "
                f"'{record.incident_id}' to local fallback CSV: {saved_path.name}."
            ),
        )

    if gspread is None:
        saved_path = append_to_local_csv(record, csv_fallback_path)
        return LogSaveResult(
            destination="local_csv",
            location=str(saved_path),
            message=(
                f"gspread package unavailable; saved incident '{record.incident_id}' "
                f"to local fallback CSV: {saved_path.name}."
            ),
        )

    try:
        client = gspread.service_account(filename=str(creds_path))
        spreadsheet = client.open(sheet_name)
        worksheet = spreadsheet.sheet1

        existing = worksheet.get_all_values()
        if not existing:
            worksheet.append_row(SHEET_HEADERS)
        worksheet.append_row(record.to_row())

        return LogSaveResult(
            destination="google_sheets",
            location=sheet_name,
            message=(
                f"Successfully logged incident '{record.incident_id}' to Google Sheet "
                f"'{sheet_name}'."
            ),
        )
    except Exception as exc:
        saved_path = append_to_local_csv(record, csv_fallback_path)
        return LogSaveResult(
            destination="local_csv",
            location=str(saved_path),
            message=(
                f"Google Sheets unavailable ({type(exc).__name__}); automatically fell back "
                f"and saved incident '{record.incident_id}' to {saved_path.name}."
            ),
        )

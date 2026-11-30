"""
Day-2 Utilities:
- Safe import bridge to Day-1 modules (log_reader, log_parser, detector)
- Environment configuration loading (.env via python-dotenv) without exposing secrets
- Optional account_status extraction (from CSV/TXT when present)
- Secret/PII sanitization before sending any summary to the Groq LLM
"""

from __future__ import annotations

import csv
import os
import re
import sys
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv

DAY2_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY2_DIR.parent
DAY1_DIR = PROJECT_ROOT / "Day-1"

if str(DAY1_DIR) not in sys.path:
    sys.path.insert(0, str(DAY1_DIR))

from detector import FailedLoginDetector  # noqa: E402
from log_parser import LogEvent, ParseReport, parse_logs  # noqa: E402
from log_reader import LogFileError  # noqa: E402

DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
PLACEHOLDER_KEY = "paste_your_groq_api_key_here"
PLACEHOLDER_MODEL = "paste_a_currently_supported_groq_model_here"

# Patterns for redacting accidental secrets/credentials inside log text
SECRET_PATTERNS = (
    (re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(token|api[_-]?key|secret|auth)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{10,}\b"), "[REDACTED_GROQ_KEY]"),
)


def load_groq_settings() -> Dict[str, str]:
    """
    Load GROQ_API_KEY and GROQ_MODEL from project root .env without printing secrets.
    Returns status metadata alongside the loaded values.
    """
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(dotenv_path=env_path, override=False)

    raw_key = os.getenv("GROQ_API_KEY", "").strip()
    raw_model = os.getenv("GROQ_MODEL", "").strip()

    key_configured = bool(raw_key) and raw_key != PLACEHOLDER_KEY
    if not raw_model or raw_model == PLACEHOLDER_MODEL:
        model = DEFAULT_GROQ_MODEL
    else:
        model = raw_model

    return {
        "api_key": raw_key if key_configured else "",
        "key_configured": "true" if key_configured else "false",
        "model": model,
    }


def extract_account_statuses(file_path: Path) -> Dict[int, str]:
    """
    Extract optional account_status (e.g., ACTIVE, INACTIVE, DISABLED, LOCKED) keyed by
    source line number, only when the log file includes account status information.
    """
    statuses: Dict[int, str] = {}
    path = Path(file_path)
    if not path.exists():
        return statuses

    ext = path.suffix.lower()
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return statuses

    lines = text.splitlines()
    if ext == ".csv" and lines:
        reader = csv.DictReader(lines)
        if not reader.fieldnames:
            return statuses
        status_col: Optional[str] = None
        for col in reader.fieldnames:
            if col and col.strip().lower().replace(" ", "_") in {"account_status", "acct_status"}:
                status_col = col
                break
        if status_col is None:
            return statuses
        for line_num, row in enumerate(reader, start=2):
            val = (row.get(status_col) or "").strip().upper()
            if val:
                statuses[line_num] = val
    elif ext == ".txt":
        pattern = re.compile(r"(?i)\baccount_status=([^\s,;]+)")
        for line_num, line in enumerate(lines, start=1):
            match = pattern.search(line)
            if match:
                statuses[line_num] = match.group(1).strip().upper()

    return statuses


def sanitize_text(text: str) -> str:
    """Redact credentials, tokens, and control characters from untrusted log strings."""
    cleaned = (text or "").replace("\r", " ").replace("\n", " ").strip()
    for pattern, replacement in SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned[:220]

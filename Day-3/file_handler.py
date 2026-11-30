"""
Day-3 Module 2: Secure File Handler & Pipeline Integration Bridge
Validates uploaded CSV/TXT files (extension, size, encoding, safe filename),
stages them temporarily in read-only analysis flow, and runs Day-1 + Day-2 modules.
"""

from __future__ import annotations

import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DAY3_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY3_DIR.parent
DAY2_DIR = PROJECT_ROOT / "Day-2"
DAY1_DIR = PROJECT_ROOT / "Day-1"

for _p in (str(DAY3_DIR), str(DAY2_DIR), str(DAY1_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ai_analyzer import AIAnalysisReport, GroqSecurityAnalyzer  # noqa: E402
from detection_engine import (  # noqa: E402
    AdvancedDetectionEngine,
    DetectionConfig,
    SecurityAlert,
)
from incident_grouper import IncidentGrouper, SecurityIncident  # noqa: E402
from log_parser import ParseReport, parse_logs  # noqa: E402
from log_reader import LogFileError, SUPPORTED_EXTENSIONS  # noqa: E402
from risk_classifier import RiskClassifier  # noqa: E402
from utils import extract_account_statuses, load_groq_settings  # noqa: E402

DEFAULT_MAX_UPLOAD_MB = 5


@dataclass
class UploadedFileInfo:
    """Metadata describing the validated log file analysed by the pipeline."""

    filename: str
    extension: str
    size_bytes: int
    total_lines: int
    parsed_events: int
    skipped_lines: int


@dataclass
class FullAnalysisResult:
    """Unified Day-1 + Day-2 + Day-3 analysis state passed to dashboard and reports."""

    file_info: UploadedFileInfo
    parse_report: ParseReport
    alerts: List[SecurityAlert]
    incidents: List[SecurityIncident]
    ai_report: AIAnalysisReport
    use_ai_enabled: bool


def sanitize_filename(raw_name: str) -> str:
    """Strip directory components and unsafe characters from an uploaded filename."""
    base = Path(raw_name or "uploaded_log.csv").name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return cleaned or "uploaded_log.csv"


def validate_uploaded_bytes(
    filename: str,
    raw_bytes: bytes,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
) -> Tuple[str, str]:
    """
    Validate extension, non-empty content, maximum size limit, and UTF-8 encoding.
    Returns (safe_filename, decoded_text).
    """
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise LogFileError(
            f"Unsupported file type '{ext or 'unknown'}' for '{safe_name}'. "
            f"Please upload a .csv or .txt log file."
        )

    if not raw_bytes:
        raise LogFileError(f"Uploaded file '{safe_name}' is empty (0 bytes).")

    max_bytes = max_upload_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise LogFileError(
            f"Uploaded file '{safe_name}' ({len(raw_bytes) / (1024 * 1024):.2f} MB) "
            f"exceeds the {max_upload_mb} MB upload limit."
        )

    try:
        decoded = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogFileError(
            f"File '{safe_name}' could not be decoded as UTF-8 text: {exc}"
        ) from exc

    if not decoded.strip():
        raise LogFileError(f"Uploaded file '{safe_name}' contains only whitespace.")

    return safe_name, decoded


def list_sample_log_files() -> Dict[str, Path]:
    """Discover synthetic sample logs in Day-3/sample_logs, Day-2, and Day-1."""
    samples: Dict[str, Path] = {}
    sample_dir = DAY3_DIR / "sample_logs"
    if sample_dir.exists():
        preferred_order = ["sample_auth_events.csv", "sample_sys_events.txt", "normal_activity.csv"]
        files = {p.name: p for p in sample_dir.iterdir() if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS}
        ordered_names = [n for n in preferred_order if n in files] + sorted(n for n in files if n not in preferred_order)
        for name in ordered_names:
            samples[f"Day-3 Sample: {name}"] = files[name]
    day2_sample = DAY2_DIR / "sample_logs_day2.csv"
    if day2_sample.exists():
        samples["Day-2 Sample: sample_logs_day2.csv"] = day2_sample
    day1_sample = DAY1_DIR / "sample_logs.csv"
    if day1_sample.exists():
        samples["Day-1 Sample: sample_logs.csv"] = day1_sample
    return samples


def analyze_log_path(
    file_path: Path,
    display_name: Optional[str] = None,
    size_bytes: Optional[int] = None,
    failed_threshold: int = 3,
    time_window_minutes: int = 15,
    enable_groq_ai: bool = True,
) -> FullAnalysisResult:
    """
    Execute the complete integrated Day-1 + Day-2 pipeline on a validated log path:
    1. Day-1 parse_logs()
    2. Day-2 extract_account_statuses() + AdvancedDetectionEngine
    3. Day-2 RiskClassifier
    4. Day-2 IncidentGrouper
    5. Day-2 GroqSecurityAnalyzer (with safe fallback when key is missing/disabled)
    """
    parse_report = parse_logs(file_path)
    acct_statuses = extract_account_statuses(file_path)

    shown_name = display_name or Path(file_path).name
    actual_size = size_bytes if size_bytes is not None else Path(file_path).stat().st_size
    parse_report.source_file = shown_name

    det_cfg = DetectionConfig(
        failed_login_threshold=failed_threshold,
        time_window_minutes=time_window_minutes,
    )
    alerts = AdvancedDetectionEngine(det_cfg).detect_all(
        parse_report.events, account_statuses=acct_statuses
    )
    classified_alerts = RiskClassifier().classify_all(alerts)
    incidents = IncidentGrouper().group_alerts(classified_alerts)

    if enable_groq_ai:
        ai_report = GroqSecurityAnalyzer().analyze_incidents(
            incidents=incidents,
            total_events=len(parse_report.events),
        )
    else:
        ai_report = GroqSecurityAnalyzer._fallback_report(  # noqa: SLF001
            incidents,
            len(parse_report.events),
            notice="External Groq AI explanations paused by user toggle; showing rule-based analysis.",
        ) if incidents else GroqSecurityAnalyzer().analyze_incidents([], len(parse_report.events))

    file_info = UploadedFileInfo(
        filename=shown_name,
        extension=Path(shown_name).suffix.lower(),
        size_bytes=actual_size,
        total_lines=parse_report.total_lines,
        parsed_events=len(parse_report.events),
        skipped_lines=parse_report.skipped_lines,
    )

    return FullAnalysisResult(
        file_info=file_info,
        parse_report=parse_report,
        alerts=classified_alerts,
        incidents=incidents,
        ai_report=ai_report,
        use_ai_enabled=enable_groq_ai,
    )


def analyze_uploaded_bytes(
    filename: str,
    raw_bytes: bytes,
    max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB,
    failed_threshold: int = 3,
    time_window_minutes: int = 15,
    enable_groq_ai: bool = True,
) -> FullAnalysisResult:
    """Validate uploaded bytes, stage safely in a temp directory, and run analysis."""
    safe_name, decoded = validate_uploaded_bytes(
        filename=filename, raw_bytes=raw_bytes, max_upload_mb=max_upload_mb
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        staged_path = Path(tmpdir) / safe_name
        staged_path.write_text(decoded, encoding="utf-8")
        return analyze_log_path(
            file_path=staged_path,
            display_name=safe_name,
            size_bytes=len(raw_bytes),
            failed_threshold=failed_threshold,
            time_window_minutes=time_window_minutes,
            enable_groq_ai=enable_groq_ai,
        )


def get_non_sensitive_groq_status() -> Dict[str, str]:
    """Expose only non-sensitive Groq readiness metadata (never the API key)."""
    settings = load_groq_settings()
    return {
        "key_configured": settings["key_configured"],
        "model": settings["model"],
    }

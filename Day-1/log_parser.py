"""
Day-1 Module 2: Structured Log Parser
Extracts timestamp, username, IP address, event type, and authentication status
from CSV and TXT security logs while handling missing or invalid values safely.
"""

from __future__ import annotations

import csv
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from log_reader import LogFileError, read_log_lines

TIMESTAMP_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
)

HEADER_ALIASES: Dict[str, str] = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "datetime": "timestamp",
    "username": "username",
    "user": "username",
    "account": "username",
    "ip_address": "ip_address",
    "ip": "ip_address",
    "source_ip": "ip_address",
    "event_type": "event_type",
    "event": "event_type",
    "action": "event_type",
    "status": "status",
    "auth_status": "status",
    "result": "status",
}

REQUIRED_FIELDS = ("timestamp", "username", "ip_address", "event_type", "status")


@dataclass(frozen=True)
class LogEvent:
    """Normalized representation of one parsed security log record."""

    line_number: int
    timestamp: Optional[datetime]
    timestamp_raw: str
    username: str
    ip_address: str
    event_type: str
    status: str
    raw_line: str


@dataclass
class ParseReport:
    """Result container holding parsed LogEvents and non-fatal parsing warnings."""

    source_file: str
    total_lines: int
    events: List[LogEvent]
    warnings: List[str]
    skipped_lines: int


def parse_timestamp(raw_value: str) -> Optional[datetime]:
    """Parse common timestamp strings; return None if missing or invalid."""
    cleaned = (raw_value or "").strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1]
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def normalize_ip(raw_ip: str) -> Optional[str]:
    """Validate IPv4/IPv6 strings; return None if missing or malformed."""
    cleaned = (raw_ip or "").strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def normalize_status(raw_status: str) -> str:
    """Normalize authentication status labels into standard categories."""
    cleaned = (raw_status or "").strip().upper()
    if cleaned in {"SUCCESS", "SUCCEEDED", "OK", "ALLOW", "ALLOWED", "PASS"}:
        return "SUCCESS"
    if cleaned in {"FAILED", "FAIL", "FAILURE", "INVALID", "ERROR"}:
        return "FAILED"
    if cleaned in {"DENIED", "ACCESS_DENIED", "REJECTED", "BLOCKED"}:
        return "ACCESS_DENIED"
    return cleaned if cleaned else "UNKNOWN"


def _build_event(
    line_num: int,
    raw_ts: str,
    raw_user: str,
    raw_ip: str,
    raw_event: str,
    raw_status: str,
    raw_line: str,
    warnings: List[str],
) -> Optional[LogEvent]:
    """Convert raw extracted fields into a LogEvent, recording warnings for missing/bad values."""
    if not any(v.strip() for v in (raw_ts, raw_user, raw_ip, raw_event, raw_status)):
        warnings.append(f"Line {line_num}: Blank or empty record skipped.")
        return None

    parsed_ts = parse_timestamp(raw_ts)
    if parsed_ts is None:
        warnings.append(f"Line {line_num}: Missing or invalid timestamp '{raw_ts.strip()}'.")
        ts_label = "MISSING"
    else:
        ts_label = parsed_ts.strftime("%Y-%m-%d %H:%M:%S")

    valid_ip = normalize_ip(raw_ip)
    if valid_ip is None:
        warnings.append(f"Line {line_num}: Missing or invalid IP address '{raw_ip.strip()}'.")
        ip_label = "UNKNOWN"
    else:
        ip_label = valid_ip

    username = raw_user.strip() or "<unknown>"
    if username == "<unknown>":
        warnings.append(f"Line {line_num}: Missing username; set to '<unknown>'.")

    event_type = raw_event.strip().upper().replace(" ", "_") or "UNKNOWN_EVENT"
    status = normalize_status(raw_status)
    if status == "UNKNOWN":
        warnings.append(f"Line {line_num}: Missing or unrecognized status '{raw_status.strip()}'.")

    return LogEvent(
        line_number=line_num,
        timestamp=parsed_ts,
        timestamp_raw=ts_label,
        username=username,
        ip_address=ip_label,
        event_type=event_type,
        status=status,
        raw_line=raw_line,
    )


def _parse_csv_lines(lines: List[str], source_name: str) -> ParseReport:
    reader = csv.DictReader(lines)
    if not reader.fieldnames:
        raise LogFileError(f"CSV file '{source_name}' has no header row.")

    header_map: Dict[str, str] = {}
    for raw_header in reader.fieldnames:
        if raw_header is None:
            continue
        norm = raw_header.strip().lower().replace(" ", "_")
        canonical = HEADER_ALIASES.get(norm, norm)
        if canonical not in header_map:
            header_map[canonical] = raw_header

    missing = [f for f in REQUIRED_FIELDS if f not in header_map]
    if missing:
        raise LogFileError(
            f"CSV '{source_name}' is missing required column(s): {', '.join(missing)}."
        )

    events: List[LogEvent] = []
    warnings: List[str] = []
    total_lines = 0
    skipped = 0

    for idx, row in enumerate(reader, start=2):
        total_lines += 1
        raw_line = lines[idx - 1] if idx - 1 < len(lines) else ""
        ev = _build_event(
            line_num=idx,
            raw_ts=row.get(header_map["timestamp"]) or "",
            raw_user=row.get(header_map["username"]) or "",
            raw_ip=row.get(header_map["ip_address"]) or "",
            raw_event=row.get(header_map["event_type"]) or "",
            raw_status=row.get(header_map["status"]) or "",
            raw_line=raw_line,
            warnings=warnings,
        )
        if ev is None:
            skipped += 1
        else:
            events.append(ev)

    return ParseReport(
        source_file=source_name,
        total_lines=total_lines,
        events=events,
        warnings=warnings,
        skipped_lines=skipped,
    )


def _parse_txt_lines(lines: List[str], source_name: str) -> ParseReport:
    """
    Parse structured TXT logs supporting key=value format:
      2026-01-15 09:10:02 username=david.kumar ip=203.0.113.45 event=LOGIN status=FAILED
    or comma-separated lines.
    """
    events: List[LogEvent] = []
    warnings: List[str] = []
    total_lines = 0
    skipped = 0

    kv_pattern = re.compile(r"(\w+)=([^\s]+)")
    ts_prefix_pattern = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)")

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        total_lines += 1

        kv_matches = dict((k.lower(), v) for k, v in kv_pattern.findall(stripped))
        if kv_matches:
            ts_match = ts_prefix_pattern.match(stripped)
            raw_ts = kv_matches.get("timestamp") or kv_matches.get("time") or (
                ts_match.group(1) if ts_match else ""
            )
            ev = _build_event(
                line_num=idx,
                raw_ts=raw_ts,
                raw_user=kv_matches.get("username") or kv_matches.get("user") or "",
                raw_ip=kv_matches.get("ip_address") or kv_matches.get("ip") or "",
                raw_event=kv_matches.get("event_type") or kv_matches.get("event") or "",
                raw_status=kv_matches.get("status") or kv_matches.get("result") or "",
                raw_line=stripped,
                warnings=warnings,
            )
        else:
            parts = [p.strip() for p in stripped.split(",")]
            if len(parts) < 5:
                skipped += 1
                warnings.append(f"Line {idx}: Unrecognized TXT format; line skipped.")
                continue
            ev = _build_event(
                line_num=idx,
                raw_ts=parts[0],
                raw_user=parts[1],
                raw_ip=parts[2],
                raw_event=parts[3],
                raw_status=parts[4],
                raw_line=stripped,
                warnings=warnings,
            )

        if ev is None:
            skipped += 1
        else:
            events.append(ev)

    return ParseReport(
        source_file=source_name,
        total_lines=total_lines,
        events=events,
        warnings=warnings,
        skipped_lines=skipped,
    )


def parse_logs(file_path: Path) -> ParseReport:
    """Read and parse a CSV or TXT security log file into structured LogEvent records."""
    ext, lines = read_log_lines(file_path)
    source_name = Path(file_path).name
    if ext == ".csv":
        return _parse_csv_lines(lines, source_name)
    return _parse_txt_lines(lines, source_name)

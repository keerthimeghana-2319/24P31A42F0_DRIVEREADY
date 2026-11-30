"""
Day-4 Module 3: LangChain Security Investigation & Logging Tools
Reuses Day-1 log parsing and Day-2 detection, risk classification, and incident
grouping to expose structured @tool functions to the LangChain agent.
"""

from __future__ import annotations

import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from langchain.tools import tool
from pydantic import ValidationError

from models import IncidentRecord
from sheets_logger import log_incident_record

DAY4_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY4_DIR.parent
DAY2_DIR = PROJECT_ROOT / "Day-2"
DAY1_DIR = PROJECT_ROOT / "Day-1"

for _path in (str(DAY4_DIR), str(DAY2_DIR), str(DAY1_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from detection_engine import AdvancedDetectionEngine, SecurityAlert  # noqa: E402
from incident_grouper import IncidentGrouper, SecurityIncident  # noqa: E402
from log_parser import parse_logs  # noqa: E402
from risk_classifier import RiskClassifier  # noqa: E402
from utils import extract_account_statuses  # noqa: E402


@dataclass
class SecurityContextStore:
    """Holds the analysed Day-1/Day-2 alerts and incidents queried by Day-4 tools."""

    source_file: str = ""
    total_events: int = 0
    alerts: List[SecurityAlert] = field(default_factory=list)
    incidents: List[SecurityIncident] = field(default_factory=list)


_CONTEXT = SecurityContextStore()


def set_security_context(
    source_file: str,
    total_events: int,
    alerts: List[SecurityAlert],
    incidents: List[SecurityIncident],
) -> None:
    """Populate the in-memory store used by LangChain tools."""
    _CONTEXT.source_file = source_file
    _CONTEXT.total_events = total_events
    _CONTEXT.alerts = alerts
    _CONTEXT.incidents = incidents


def get_security_context() -> SecurityContextStore:
    """Return the currently loaded security analysis context."""
    return _CONTEXT


def load_and_analyze_log_file(file_path: Path) -> SecurityContextStore:
    """Reuse Day-1 parser and Day-2 detection/classification/grouping on `file_path`."""
    parse_report = parse_logs(file_path)
    acct_statuses = extract_account_statuses(file_path)

    alerts = AdvancedDetectionEngine().detect_all(
        parse_report.events, account_statuses=acct_statuses
    )
    classified = RiskClassifier().classify_all(alerts)
    incidents = IncidentGrouper().group_alerts(classified)

    set_security_context(
        source_file=parse_report.source_file,
        total_events=len(parse_report.events),
        alerts=classified,
        incidents=incidents,
    )
    return _CONTEXT


@tool
def check_ip_activity(source_ip: str) -> str:
    """
    Search the analysed security alerts and incidents for a specific source IP address.
    Use this tool whenever the user asks about activity from an IP address.
    """
    target_ip = (source_ip or "").strip()
    if not target_ip:
        return "Please provide a non-empty IP address to check (for example: 198.51.100.77)."

    if not _CONTEXT.alerts and not _CONTEXT.incidents:
        return f"No log data is currently loaded, or no alerts exist for IP {target_ip}."

    matching_alerts = [
        a
        for a in _CONTEXT.alerts
        if any(ip.strip() == target_ip for ip in a.source_ip.split(","))
    ]
    matching_incidents = [
        inc for inc in _CONTEXT.incidents if target_ip in inc.source_ips
    ]

    if not matching_alerts and not matching_incidents:
        return (
            f"No suspicious alerts or correlated incidents were found for source IP '{target_ip}' "
            f"in '{_CONTEXT.source_file}'."
        )

    lines = [
        f"Findings for source IP {target_ip} (source file: {_CONTEXT.source_file}):",
        f"Matching Incidents ({len(matching_incidents)}):",
    ]
    for inc in matching_incidents:
        lines.append(
            f"- {inc.incident_id} [{inc.severity}, score {inc.risk_score}/100]: {inc.title} | "
            f"users={', '.join(inc.affected_usernames)} | events={inc.total_related_events} | "
            f"window={inc.time_window}"
        )

    lines.append(f"Matching Alerts ({len(matching_alerts)}):")
    for a in matching_alerts:
        lines.append(
            f"- {a.alert_id} [{a.severity}]: {a.event_category} | user={a.username} | "
            f"count={a.event_count} | time={a.timestamp} | reason={a.reason}"
        )
    return "\n".join(lines)


@tool
def check_user_activity(username: str) -> str:
    """
    Search the analysed security alerts and incidents for a specific username (supports partial match).
    Use this tool whenever the user asks about a specific account or user activity.
    """
    query = (username or "").strip().lower()
    if not query:
        return "Please provide a non-empty username to check (for example: admin.ops)."

    if not _CONTEXT.alerts and not _CONTEXT.incidents:
        return f"No log data is currently loaded, or no alerts exist for user '{username}'."

    matching_alerts = [
        a
        for a in _CONTEXT.alerts
        if any(query in u.strip().lower() for u in a.username.split(","))
    ]
    matching_incidents = [
        inc
        for inc in _CONTEXT.incidents
        if any(query in u.lower() for u in inc.affected_usernames)
    ]

    if not matching_alerts and not matching_incidents:
        return (
            f"No suspicious alerts or correlated incidents were found for username matching "
            f"'{username}' in '{_CONTEXT.source_file}'."
        )

    lines = [
        f"Findings for user query '{username}' (source file: {_CONTEXT.source_file}):",
        f"Matching Incidents ({len(matching_incidents)}):",
    ]
    for inc in matching_incidents:
        lines.append(
            f"- {inc.incident_id} [{inc.severity}, score {inc.risk_score}/100]: {inc.title} | "
            f"users={', '.join(inc.affected_usernames)} | ips={', '.join(inc.source_ips)} | "
            f"categories={', '.join(inc.categories)} | events={inc.total_related_events} | "
            f"window={inc.time_window}"
        )

    lines.append(f"Matching Alerts ({len(matching_alerts)}):")
    for a in matching_alerts:
        lines.append(
            f"- {a.alert_id} [{a.severity}]: {a.event_category} | user={a.username} | "
            f"ip={a.source_ip} | count={a.event_count} | reason={a.reason}"
        )
    return "\n".join(lines)


@tool
def get_severity_summary(severity: str = "ALL") -> str:
    """
    Return the count and list of security alerts and incidents for a given severity level.
    Valid inputs are 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', or 'ALL'.
    Use this tool whenever the user asks for alerts by severity or an overall severity summary.
    """
    sev = (severity or "ALL").strip().upper()
    valid = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "ALL"}
    if sev not in valid:
        return (
            f"Invalid severity '{severity}'. Please pass one of: LOW, MEDIUM, HIGH, CRITICAL, or ALL."
        )

    if not _CONTEXT.alerts:
        return f"0 alerts recorded for '{_CONTEXT.source_file}' (analysed {_CONTEXT.total_events} events)."

    counts = Counter(a.severity for a in _CONTEXT.alerts)
    filtered_alerts = _CONTEXT.alerts if sev == "ALL" else [a for a in _CONTEXT.alerts if a.severity == sev]
    filtered_incidents = (
        _CONTEXT.incidents if sev == "ALL" else [i for i in _CONTEXT.incidents if i.severity == sev]
    )

    lines = [
        f"Severity Summary for '{_CONTEXT.source_file}' (Total events analysed: {_CONTEXT.total_events}):",
        f"Alert Counts -> CRITICAL: {counts.get('CRITICAL', 0)}, HIGH: {counts.get('HIGH', 0)}, "
        f"MEDIUM: {counts.get('MEDIUM', 0)}, LOW: {counts.get('LOW', 0)}",
        f"Filtered Alerts ({sev}): {len(filtered_alerts)}",
    ]
    for a in filtered_alerts:
        lines.append(
            f"- {a.alert_id} [{a.severity}, score {a.risk_score}]: {a.event_category} | "
            f"user={a.username} | ip={a.source_ip} | count={a.event_count} | time={a.timestamp}"
        )

    lines.append(f"Filtered Incidents ({sev}): {len(filtered_incidents)}")
    for inc in filtered_incidents:
        lines.append(
            f"- {inc.incident_id} [{inc.severity}, score {inc.risk_score}]: {inc.title} | "
            f"users={', '.join(inc.affected_usernames)} | ips={', '.join(inc.source_ips)} | "
            f"categories={', '.join(inc.categories)} | events={inc.total_related_events}"
        )
    return "\n".join(lines)


@tool
def log_incident(
    incident_id: str,
    category: str,
    severity: str,
    username: str,
    source_ip: str,
    event_count: int,
    summary: str,
    recommended_action: str,
) -> str:
    """
    Validate a security incident with Pydantic (IncidentRecord) and save it to Google Sheets
    ('AI Security Incident Log') or local CSV fallback (Day-4/local_incident_log.csv).
    Use this tool ONLY after checking the incident details and confirming all 8 fields.
    """
    try:
        record = IncidentRecord(
            incident_id=incident_id,
            category=category,
            severity=severity.strip().upper() if isinstance(severity, str) else severity,  # type: ignore[arg-type]
            username=username,
            source_ip=source_ip,
            event_count=event_count,
            summary=summary,
            recommended_action=recommended_action,
        )
    except ValidationError as exc:
        issues = "; ".join(
            f"{'.'.join(str(x) for x in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )
        return (
            f"Validation failed for IncidentRecord. Please fix these field(s) and try again: {issues}"
        )

    save_result = log_incident_record(record)
    return (
        f"{save_result.message} | "
        f"Details: id={record.incident_id}, category={record.category}, severity={record.severity}, "
        f"user={record.username}, ip={record.source_ip}, event_count={record.event_count}."
    )


ALL_TOOLS = [
    check_ip_activity,
    check_user_activity,
    get_severity_summary,
    log_incident,
]

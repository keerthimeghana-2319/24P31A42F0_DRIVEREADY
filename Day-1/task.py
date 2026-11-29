"""
AI Security Log Analyzer Agent - Day 1
Aditya University - Drive Ready AI Agents | One Person Company (OPC) Initiative 2026

A beginner-friendly, defensive cybersecurity log analysis agent that:
1. Parses and validates CSV authentication/security log files.
2. Detects repeated failed login attempts, post-failure successes, password spraying,
   distributed account targeting, and suspicious post-failure event sequences.
3. Classifies findings with configurable, evidence-based risk scoring
   (LOW, MEDIUM, HIGH, CRITICAL).
4. Separates deterministic detection from explanation/reporting logic so an
   optional, user-consented LLM explainer can be integrated in Day-2/Day-3.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import sys
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# 1. Configuration & Data Models
# ---------------------------------------------------------------------------

SEVERITY_ORDER: Dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

SUPPORTED_TIMESTAMP_FORMATS: Tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M",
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
    "src_ip": "ip_address",
    "event_type": "event_type",
    "event": "event_type",
    "action": "event_type",
    "status": "status",
    "auth_status": "status",
    "result": "status",
}

REQUIRED_CANONICAL_FIELDS: Tuple[str, ...] = (
    "timestamp",
    "username",
    "ip_address",
    "event_type",
    "status",
)


@dataclass
class AnalyzerConfig:
    """Configurable detection thresholds, correlation windows, and scoring cutoffs."""

    failed_login_threshold: int = 3
    time_window_minutes: int = 15
    post_failure_min_failures: int = 3
    post_failure_success_window_minutes: int = 30
    spraying_user_threshold: int = 3
    distributed_ip_threshold: int = 3
    sensitive_event_window_minutes: int = 15
    sensitive_event_types: Tuple[str, ...] = (
        "PRIVILEGE_ESCALATION",
        "MFA_DISABLED",
        "ROLE_CHANGE",
        "ADMIN_ACTION",
        "PASSWORD_RESET",
    )
    privileged_user_prefixes: Tuple[str, ...] = ("admin", "root", "svc", "sys")
    # Risk score cutoffs (0-100 scale)
    medium_score_cutoff: int = 30
    high_score_cutoff: int = 55
    critical_score_cutoff: int = 80

    def validate(self) -> None:
        """Ensure configuration values are positive and ordered properly."""
        if self.failed_login_threshold < 2:
            raise ValueError("failed_login_threshold must be at least 2 to avoid flagging single typos.")
        if self.time_window_minutes <= 0:
            raise ValueError("time_window_minutes must be greater than 0.")
        if self.post_failure_min_failures < 2:
            raise ValueError("post_failure_min_failures must be at least 2.")
        if self.post_failure_success_window_minutes <= 0:
            raise ValueError("post_failure_success_window_minutes must be greater than 0.")
        if self.spraying_user_threshold < 2:
            raise ValueError("spraying_user_threshold must be at least 2.")
        if self.distributed_ip_threshold < 2:
            raise ValueError("distributed_ip_threshold must be at least 2.")
        if not (0 < self.medium_score_cutoff < self.high_score_cutoff < self.critical_score_cutoff <= 100):
            raise ValueError("Severity score cutoffs must satisfy 0 < medium < high < critical <= 100.")


@dataclass(frozen=True)
class LogRecord:
    """Normalized representation of a single security log entry."""

    row_number: int
    timestamp: datetime
    username: str
    ip_address: str
    event_type: str
    status: str  # Normalized to SUCCESS, FAILED, or other observed uppercase value

    def to_evidence_dict(self) -> Dict[str, object]:
        return {
            "row": self.row_number,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "username": self.username,
            "ip_address": self.ip_address,
            "event_type": self.event_type,
            "status": self.status,
        }


@dataclass
class ParseWarning:
    """Records missing, malformed, or recovered values encountered during CSV parsing."""

    row_number: int
    issue: str
    raw_value: str = ""


@dataclass
class ParseResult:
    """Container for parsed records and data-quality diagnostics."""

    source_file: str
    total_rows_read: int
    records: List[LogRecord]
    warnings: List[ParseWarning]
    skipped_rows: int


@dataclass
class ScoreContribution:
    """One transparent factor contributing to a finding's numeric risk score."""

    factor: str
    points: int


@dataclass
class SecurityFinding:
    """Represents a detected suspicious pattern with raw evidence and risk scoring."""

    finding_id: str
    rule_id: str
    rule_name: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    risk_score: int
    score_breakdown: List[ScoreContribution]
    affected_usernames: List[str]
    source_ips: List[str]
    window_start: datetime
    window_end: datetime
    evidence_records: List[LogRecord]
    summary_metrics: Dict[str, object] = field(default_factory=dict)
    observed_evidence: str = ""
    interpretation: str = ""
    severity_rationale: str = ""
    recommendations: List[str] = field(default_factory=list)


@dataclass
class SecurityReport:
    """Complete Day-1 security analysis report produced by the agent."""

    generated_at: str
    source_file: str
    analyzer_mode: str
    config: AnalyzerConfig
    total_rows_read: int
    total_records_analysed: int
    skipped_rows: int
    parse_warnings: List[ParseWarning]
    successful_login_count: int
    failed_login_count: int
    isolated_failed_login_count: int
    other_event_count: int
    suspicious_activity_count: int
    overall_risk_level: str
    affected_usernames: List[str]
    relevant_source_ips: List[str]
    triggered_rules: List[str]
    findings: List[SecurityFinding]
    executive_summary: str
    global_recommendations: List[str]


# ---------------------------------------------------------------------------
# 2. Log File Processing & Validation
# ---------------------------------------------------------------------------

class LogFileValidationError(Exception):
    """Raised when the selected log file cannot be opened or fails structural validation."""


class LogParser:
    """Reads, validates, and normalizes CSV security log files."""

    @staticmethod
    def validate_file_path(file_path: Path) -> Path:
        """Validate that the target path exists, is a readable CSV file, and is non-empty."""
        resolved = file_path.expanduser()
        if not resolved.exists():
            raise LogFileValidationError(f"Log file not found: {resolved}")
        if not resolved.is_file():
            raise LogFileValidationError(f"Path is not a regular file: {resolved}")
        if resolved.suffix.lower() != ".csv":
            raise LogFileValidationError(
                f"Unsupported file type '{resolved.suffix}'. Please provide a .csv log file."
            )
        if resolved.stat().st_size == 0:
            raise LogFileValidationError(f"Log file is empty: {resolved}")
        return resolved

    @staticmethod
    def parse_timestamp(raw_timestamp: str) -> Optional[datetime]:
        """Try multiple common timestamp formats; return None if unparseable."""
        cleaned = (raw_timestamp or "").strip()
        if not cleaned:
            return None
        # Support trailing 'Z' in UTC ISO timestamps
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1]
        for fmt in SUPPORTED_TIMESTAMP_FORMATS:
            try:
                return datetime.strptime(cleaned, fmt)
            except ValueError:
                continue
        try:
            return datetime.fromisoformat(cleaned)
        except ValueError:
            return None

    @staticmethod
    def normalize_ip(raw_ip: str) -> Optional[str]:
        """Validate and normalize an IPv4/IPv6 address; return None if invalid."""
        cleaned = (raw_ip or "").strip()
        if not cleaned:
            return None
        try:
            return str(ipaddress.ip_address(cleaned))
        except ValueError:
            return None

    @staticmethod
    def normalize_status(raw_status: str) -> str:
        """Normalize authentication status strings into standard categories."""
        cleaned = (raw_status or "").strip().upper()
        if cleaned in {"SUCCESS", "SUCCEEDED", "OK", "ALLOW", "ALLOWED", "PASS", "PASSED"}:
            return "SUCCESS"
        if cleaned in {"FAILED", "FAIL", "FAILURE", "DENIED", "REJECTED", "INVALID", "ERROR"}:
            return "FAILED"
        return cleaned

    def parse_csv(self, file_path: Path) -> ParseResult:
        """Parse and validate a CSV log file, handling malformed rows gracefully."""
        validated_path = self.validate_file_path(file_path)
        records: List[LogRecord] = []
        warnings: List[ParseWarning] = []
        total_rows_read = 0
        skipped_rows = 0

        try:
            with validated_path.open("r", encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)
                if not reader.fieldnames:
                    raise LogFileValidationError("CSV file has no header row.")

                # Map actual CSV headers to canonical field names
                header_map: Dict[str, str] = {}
                for raw_header in reader.fieldnames:
                    if raw_header is None:
                        continue
                    norm_header = raw_header.strip().lower().replace(" ", "_")
                    canonical = HEADER_ALIASES.get(norm_header, norm_header)
                    if canonical not in header_map:
                        header_map[canonical] = raw_header

                missing_headers = [
                    field for field in REQUIRED_CANONICAL_FIELDS if field not in header_map
                ]
                if missing_headers:
                    raise LogFileValidationError(
                        "CSV is missing required column(s): "
                        + ", ".join(missing_headers)
                        + f". Expected columns: {', '.join(REQUIRED_CANONICAL_FIELDS)}."
                    )

                for line_idx, raw_row in enumerate(reader, start=2):
                    total_rows_read += 1

                    # Skip completely blank lines
                    if not raw_row or all((v is None or str(v).strip() == "") for v in raw_row.values()):
                        skipped_rows += 1
                        warnings.append(ParseWarning(line_idx, "Empty CSV row skipped."))
                        continue

                    # Guard against rows with extra unmapped columns
                    if None in raw_row and raw_row[None]:
                        warnings.append(
                            ParseWarning(
                                line_idx,
                                "Extra comma-separated columns found; extra values ignored.",
                                str(raw_row[None]),
                            )
                        )

                    raw_ts = (raw_row.get(header_map["timestamp"]) or "").strip()
                    raw_user = (raw_row.get(header_map["username"]) or "").strip()
                    raw_ip = (raw_row.get(header_map["ip_address"]) or "").strip()
                    raw_event = (raw_row.get(header_map["event_type"]) or "").strip()
                    raw_status = (raw_row.get(header_map["status"]) or "").strip()

                    parsed_ts = self.parse_timestamp(raw_ts)
                    if parsed_ts is None:
                        skipped_rows += 1
                        warnings.append(
                            ParseWarning(line_idx, "Invalid or missing timestamp; row skipped.", raw_ts)
                        )
                        continue

                    normalized_ip = self.normalize_ip(raw_ip)
                    if normalized_ip is None:
                        skipped_rows += 1
                        warnings.append(
                            ParseWarning(line_idx, "Invalid or missing IP address; row skipped.", raw_ip)
                        )
                        continue

                    normalized_status = self.normalize_status(raw_status)
                    if not normalized_status:
                        skipped_rows += 1
                        warnings.append(
                            ParseWarning(line_idx, "Missing authentication status; row skipped.")
                        )
                        continue

                    if not raw_user:
                        warnings.append(
                            ParseWarning(line_idx, "Missing username; assigned '<unknown>'.")
                        )
                        username = "<unknown>"
                    else:
                        username = raw_user

                    if not raw_event:
                        warnings.append(
                            ParseWarning(line_idx, "Missing event_type; assigned 'UNKNOWN_EVENT'.")
                        )
                        event_type = "UNKNOWN_EVENT"
                    else:
                        event_type = raw_event.upper().replace(" ", "_")

                    records.append(
                        LogRecord(
                            row_number=line_idx,
                            timestamp=parsed_ts,
                            username=username,
                            ip_address=normalized_ip,
                            event_type=event_type,
                            status=normalized_status,
                        )
                    )
        except UnicodeDecodeError as exc:
            raise LogFileValidationError(
                f"File encoding error while reading '{validated_path.name}': {exc}"
            ) from exc
        except csv.Error as exc:
            raise LogFileValidationError(
                f"CSV format error while reading '{validated_path.name}': {exc}"
            ) from exc
        except OSError as exc:
            raise LogFileValidationError(
                f"Unable to open '{validated_path.name}': {exc}"
            ) from exc

        # Sort chronologically so sliding time-window detection is order-independent
        records.sort(key=lambda r: (r.timestamp, r.row_number))
        return ParseResult(
            source_file=str(validated_path),
            total_rows_read=total_rows_read,
            records=records,
            warnings=warnings,
            skipped_rows=skipped_rows,
        )


# ---------------------------------------------------------------------------
# 3. Core Detection & Risk Classification Engine
# ---------------------------------------------------------------------------

class DetectionEngine:
    """
    Deterministic cybersecurity detection engine.
    Separates evidence collection and risk scoring from explanation/reporting.
    """

    def __init__(self, config: Optional[AnalyzerConfig] = None) -> None:
        self.config = config or AnalyzerConfig()
        self.config.validate()

    def classify_score(self, score: int) -> str:
        """Map a 0-100 risk score to LOW, MEDIUM, HIGH, or CRITICAL."""
        if score >= self.config.critical_score_cutoff:
            return "CRITICAL"
        if score >= self.config.high_score_cutoff:
            return "HIGH"
        if score >= self.config.medium_score_cutoff:
            return "MEDIUM"
        return "LOW"

    def _is_privileged_username(self, username: str) -> bool:
        lowered = username.lower()
        return any(lowered.startswith(prefix) for prefix in self.config.privileged_user_prefixes)

    @staticmethod
    def _find_burst_windows(
        sorted_records: Sequence[LogRecord],
        window_minutes: int,
        min_count: int,
    ) -> List[List[LogRecord]]:
        """
        Identify non-overlapping clusters where at least `min_count` events occur
        within `window_minutes`.
        """
        clusters: List[List[LogRecord]] = []
        n = len(sorted_records)
        if n < min_count:
            return clusters

        window_delta = timedelta(minutes=window_minutes)
        i = 0
        while i < n:
            j = i
            while j < n and (sorted_records[j].timestamp - sorted_records[i].timestamp) <= window_delta:
                j += 1
            cluster = list(sorted_records[i:j])
            if len(cluster) >= min_count:
                clusters.append(cluster)
                i = j  # Advance past this cluster to avoid duplicate alerts for the same burst
            else:
                i += 1
        return clusters

    def _score_finding(
        self,
        base_rule_points: int,
        rule_label: str,
        contributions: List[Tuple[str, int]],
    ) -> Tuple[int, List[ScoreContribution], str]:
        breakdown = [ScoreContribution(factor=rule_label, points=base_rule_points)]
        total = base_rule_points
        for factor, pts in contributions:
            if pts > 0:
                breakdown.append(ScoreContribution(factor=factor, points=pts))
                total += pts
        capped_score = min(total, 100)
        return capped_score, breakdown, self.classify_score(capped_score)

    def detect(self, records: Sequence[LogRecord]) -> Tuple[List[SecurityFinding], int]:
        """
        Run all detection rules against chronologically sorted log records.
        Returns (findings, isolated_failed_login_count).
        """
        findings: List[SecurityFinding] = []
        finding_counter = 1
        suspicious_failure_rows: Set[int] = set()

        failed_records = [r for r in records if r.status == "FAILED"]
        success_records = [r for r in records if r.status == "SUCCESS"]

        # --- RULE-001: Repeated Failed Logins (Same Username + Source IP) ---
        by_user_ip: Dict[Tuple[str, str], List[LogRecord]] = defaultdict(list)
        for rec in failed_records:
            by_user_ip[(rec.username, rec.ip_address)].append(rec)

        for (username, ip_addr), group in sorted(by_user_ip.items()):
            clusters = self._find_burst_windows(
                group,
                window_minutes=self.config.time_window_minutes,
                min_count=self.config.failed_login_threshold,
            )
            for cluster in clusters:
                for ev in cluster:
                    suspicious_failure_rows.add(ev.row_number)

                span_minutes = (cluster[-1].timestamp - cluster[0].timestamp).total_seconds() / 60.0
                extra_attempts = len(cluster) - self.config.failed_login_threshold
                factors: List[Tuple[str, int]] = []
                if extra_attempts > 0:
                    factors.append(
                        (f"Excess failed attempts (+{extra_attempts} above threshold)", min(extra_attempts * 7, 28))
                    )
                if span_minutes <= 5.0:
                    factors.append(("High velocity burst (<= 5 minutes)", 10))
                if self._is_privileged_username(username):
                    factors.append((f"Privileged/service account target ('{username}')", 12))

                score, breakdown, severity = self._score_finding(
                    base_rule_points=25,
                    rule_label="Base score: Repeated failed logins from same source IP",
                    contributions=factors,
                )

                findings.append(
                    SecurityFinding(
                        finding_id=f"FND-{finding_counter:03d}",
                        rule_id="RULE-001",
                        rule_name="Repeated Failed Logins (Same User & Source IP)",
                        severity=severity,
                        risk_score=score,
                        score_breakdown=breakdown,
                        affected_usernames=[username],
                        source_ips=[ip_addr],
                        window_start=cluster[0].timestamp,
                        window_end=cluster[-1].timestamp,
                        evidence_records=cluster,
                        summary_metrics={
                            "failure_count": len(cluster),
                            "duration_minutes": round(span_minutes, 2),
                            "threshold": self.config.failed_login_threshold,
                        },
                    )
                )
                finding_counter += 1

        # --- RULE-002: Successful Login Following Repeated Failures ---
        failures_by_user: Dict[str, List[LogRecord]] = defaultdict(list)
        for rec in failed_records:
            failures_by_user[rec.username].append(rec)

        successes_by_user: Dict[str, List[LogRecord]] = defaultdict(list)
        for rec in success_records:
            successes_by_user[rec.username].append(rec)

        post_fail_window = timedelta(minutes=self.config.post_failure_success_window_minutes)
        reported_post_fail_rows: Set[int] = set()

        for username, user_successes in sorted(successes_by_user.items()):
            user_failures = failures_by_user.get(username, [])
            if len(user_failures) < self.config.post_failure_min_failures:
                continue

            for succ in user_successes:
                prior_failures = [
                    f
                    for f in user_failures
                    if timedelta(0) <= (succ.timestamp - f.timestamp) <= post_fail_window
                    and f.row_number not in reported_post_fail_rows
                ]
                if len(prior_failures) >= self.config.post_failure_min_failures:
                    evidence = prior_failures + [succ]
                    for f in prior_failures:
                        suspicious_failure_rows.add(f.row_number)
                        reported_post_fail_rows.add(f.row_number)

                    unique_ips = sorted({r.ip_address for r in evidence})
                    failure_ips = {f.ip_address for f in prior_failures}
                    ip_changed = succ.ip_address not in failure_ips

                    factors = [
                        (
                            f"Preceding failure volume ({len(prior_failures)} failed attempts)",
                            min(len(prior_failures) * 5, 20),
                        )
                    ]
                    if ip_changed:
                        factors.append(("Success originated from a different IP than prior failures", 15))
                    else:
                        factors.append(("Success occurred from same IP as repeated failures", 8))
                    if self._is_privileged_username(username):
                        factors.append((f"Privileged/service account ('{username}')", 12))

                    score, breakdown, severity = self._score_finding(
                        base_rule_points=45,
                        rule_label="Base score: Successful authentication after repeated failures",
                        contributions=factors,
                    )

                    findings.append(
                        SecurityFinding(
                            finding_id=f"FND-{finding_counter:03d}",
                            rule_id="RULE-002",
                            rule_name="Successful Login Following Repeated Failures",
                            severity=severity,
                            risk_score=score,
                            score_breakdown=breakdown,
                            affected_usernames=[username],
                            source_ips=unique_ips,
                            window_start=evidence[0].timestamp,
                            window_end=evidence[-1].timestamp,
                            evidence_records=evidence,
                            summary_metrics={
                                "prior_failure_count": len(prior_failures),
                                "success_ip": succ.ip_address,
                                "ip_changed": ip_changed,
                            },
                        )
                    )
                    finding_counter += 1

        # --- RULE-003: Password Spraying Pattern (Single IP Targeting Multiple Users) ---
        failures_by_ip: Dict[str, List[LogRecord]] = defaultdict(list)
        for rec in failed_records:
            failures_by_ip[rec.ip_address].append(rec)

        spray_window = timedelta(minutes=self.config.time_window_minutes)
        for ip_addr, ip_failures in sorted(failures_by_ip.items()):
            n = len(ip_failures)
            i = 0
            while i < n:
                j = i
                targeted_users: Set[str] = set()
                while j < n and (ip_failures[j].timestamp - ip_failures[i].timestamp) <= spray_window:
                    targeted_users.add(ip_failures[j].username)
                    j += 1
                cluster = ip_failures[i:j]
                if len(targeted_users) >= self.config.spraying_user_threshold:
                    for ev in cluster:
                        suspicious_failure_rows.add(ev.row_number)

                    extra_users = len(targeted_users) - self.config.spraying_user_threshold
                    factors = []
                    if extra_users > 0:
                        factors.append((f"Additional targeted accounts (+{extra_users})", min(extra_users * 8, 24)))
                    if any(self._is_privileged_username(u) for u in targeted_users):
                        factors.append(("Includes privileged/service account in spray list", 10))

                    score, breakdown, severity = self._score_finding(
                        base_rule_points=45,
                        rule_label="Base score: Single source IP targeting multiple user accounts",
                        contributions=factors,
                    )

                    findings.append(
                        SecurityFinding(
                            finding_id=f"FND-{finding_counter:03d}",
                            rule_id="RULE-003",
                            rule_name="Password Spraying Pattern (Multiple Users from One IP)",
                            severity=severity,
                            risk_score=score,
                            score_breakdown=breakdown,
                            affected_usernames=sorted(targeted_users),
                            source_ips=[ip_addr],
                            window_start=cluster[0].timestamp,
                            window_end=cluster[-1].timestamp,
                            evidence_records=cluster,
                            summary_metrics={
                                "distinct_users_targeted": len(targeted_users),
                                "total_attempts": len(cluster),
                            },
                        )
                    )
                    finding_counter += 1
                    i = j
                else:
                    i += 1

        # --- RULE-004: Distributed Failed Attempts (Single User Across Multiple IPs) ---
        dist_window = timedelta(minutes=self.config.time_window_minutes)
        for username, user_failures in sorted(failures_by_user.items()):
            n = len(user_failures)
            i = 0
            while i < n:
                j = i
                distinct_ips: Set[str] = set()
                while j < n and (user_failures[j].timestamp - user_failures[i].timestamp) <= dist_window:
                    distinct_ips.add(user_failures[j].ip_address)
                    j += 1
                cluster = user_failures[i:j]
                if len(distinct_ips) >= self.config.distributed_ip_threshold:
                    for ev in cluster:
                        suspicious_failure_rows.add(ev.row_number)

                    extra_ips = len(distinct_ips) - self.config.distributed_ip_threshold
                    factors = []
                    if extra_ips > 0:
                        factors.append((f"Additional distinct source IPs (+{extra_ips})", min(extra_ips * 8, 24)))
                    if self._is_privileged_username(username):
                        factors.append((f"Privileged/service account target ('{username}')", 12))

                    score, breakdown, severity = self._score_finding(
                        base_rule_points=38,
                        rule_label="Base score: Failed logins against one account from multiple IPs",
                        contributions=factors,
                    )

                    findings.append(
                        SecurityFinding(
                            finding_id=f"FND-{finding_counter:03d}",
                            rule_id="RULE-004",
                            rule_name="Distributed Failed Attempts (Multiple IPs on One Account)",
                            severity=severity,
                            risk_score=score,
                            score_breakdown=breakdown,
                            affected_usernames=[username],
                            source_ips=sorted(distinct_ips),
                            window_start=cluster[0].timestamp,
                            window_end=cluster[-1].timestamp,
                            evidence_records=cluster,
                            summary_metrics={
                                "distinct_source_ips": len(distinct_ips),
                                "total_attempts": len(cluster),
                            },
                        )
                    )
                    finding_counter += 1
                    i = j
                else:
                    i += 1

        # --- RULE-005: Suspicious Post-Failure Sensitive Event Sequence ---
        sensitive_set = {e.upper() for e in self.config.sensitive_event_types}
        seq_window = timedelta(minutes=self.config.sensitive_event_window_minutes)
        events_by_user: Dict[str, List[LogRecord]] = defaultdict(list)
        for rec in records:
            events_by_user[rec.username].append(rec)

        for username, user_events in sorted(events_by_user.items()):
            for idx, rec in enumerate(user_events):
                if rec.event_type not in sensitive_set:
                    continue
                prior_failures = [
                    ev
                    for ev in user_events[:idx]
                    if ev.status == "FAILED" and timedelta(0) <= (rec.timestamp - ev.timestamp) <= seq_window
                ]
                if len(prior_failures) >= 2:
                    prior_successes = [
                        ev
                        for ev in user_events[:idx]
                        if ev.status == "SUCCESS"
                        and ev.timestamp >= prior_failures[0].timestamp
                        and ev.timestamp <= rec.timestamp
                    ]
                    sequence = prior_failures + prior_successes + [rec]
                    sequence.sort(key=lambda r: (r.timestamp, r.row_number))
                    for f in prior_failures:
                        suspicious_failure_rows.add(f.row_number)

                    factors = [
                        (f"Sensitive security event ('{rec.event_type}') followed {len(prior_failures)} failures", 20)
                    ]
                    if self._is_privileged_username(username):
                        factors.append((f"Privileged/service account ('{username}')", 12))

                    score, breakdown, severity = self._score_finding(
                        base_rule_points=52,
                        rule_label="Base score: Sensitive event sequence after failed logins",
                        contributions=factors,
                    )

                    findings.append(
                        SecurityFinding(
                            finding_id=f"FND-{finding_counter:03d}",
                            rule_id="RULE-005",
                            rule_name="Suspicious Sensitive Action After Failed Logins",
                            severity=severity,
                            risk_score=score,
                            score_breakdown=breakdown,
                            affected_usernames=[username],
                            source_ips=sorted({r.ip_address for r in sequence}),
                            window_start=sequence[0].timestamp,
                            window_end=sequence[-1].timestamp,
                            evidence_records=sequence,
                            summary_metrics={
                                "sensitive_event": rec.event_type,
                                "prior_failure_count": len(prior_failures),
                            },
                        )
                    )
                    finding_counter += 1

        # Sort findings by severity descending, then score descending, then start time
        findings.sort(
            key=lambda f: (-SEVERITY_ORDER[f.severity], -f.risk_score, f.window_start)
        )
        # Re-number finding IDs cleanly after severity sorting
        for idx, finding in enumerate(findings, start=1):
            finding.finding_id = f"FND-{idx:03d}"

        isolated_failed_count = sum(
            1 for r in failed_records if r.row_number not in suspicious_failure_rows
        )
        return findings, isolated_failed_count


# ---------------------------------------------------------------------------
# 4. AI Agent Explanation Layer (Separated from Detection Logic)
# ---------------------------------------------------------------------------

class BaseExplainer(ABC):
    """Abstract interface separating detection logic from explanation/AI analysis."""

    mode_name: str = "Base"

    @abstractmethod
    def explain_finding(self, finding: SecurityFinding) -> None:
        """Populate observed_evidence, interpretation, severity_rationale, and recommendations."""

    @abstractmethod
    def build_executive_summary(
        self,
        total_records: int,
        success_count: int,
        failed_count: int,
        isolated_failed_count: int,
        findings: Sequence[SecurityFinding],
    ) -> str:
        """Generate an understandable summary of the security posture."""


class RuleBasedExplainer(BaseExplainer):
    """
    Day-1 deterministic explainer.
    Produces evidence-backed explanations and clearly separates observed facts from
    defensive interpretations without claiming unverified compromise.
    """

    mode_name = "Deterministic Rule Engine + Structured Evidence Explainer (Day-1 Offline)"

    def explain_finding(self, finding: SecurityFinding) -> None:
        start_str = finding.window_start.strftime("%Y-%m-%d %H:%M:%S")
        end_str = finding.window_end.strftime("%Y-%m-%d %H:%M:%S")
        users_str = ", ".join(finding.affected_usernames)
        ips_str = ", ".join(finding.source_ips)
        rows_str = ", ".join(str(r.row_number) for r in finding.evidence_records)

        finding.observed_evidence = (
            f"{len(finding.evidence_records)} log event(s) (CSV rows: {rows_str}) "
            f"observed between {start_str} and {end_str} involving user(s) [{users_str}] "
            f"and IP(s) [{ips_str}]."
        )

        if finding.rule_id == "RULE-001":
            count = finding.summary_metrics.get("failure_count", len(finding.evidence_records))
            dur = finding.summary_metrics.get("duration_minutes", 0)
            finding.interpretation = (
                f"Account '{users_str}' experienced {count} failed logins from {ips_str} "
                f"within {dur} minute(s). This pattern is consistent with automated or manual "
                f"password guessing, though misconfigured scripts or cached credentials are also possible."
            )
            finding.recommendations = [
                f"Verify with the account owner ('{users_str}') whether they experienced lockouts or script errors.",
                f"Inspect network/VPN/firewall logs for IP {ips_str} for broader scanning activity.",
                "Ensure progressive login delays, account lockout thresholds, and MFA are enabled.",
            ]
        elif finding.rule_id == "RULE-002":
            prior_count = finding.summary_metrics.get("prior_failure_count", 0)
            succ_ip = finding.summary_metrics.get("success_ip", ips_str)
            ip_changed = bool(finding.summary_metrics.get("ip_changed", False))
            ip_note = (
                f"from a different IP ({succ_ip}) than the prior failures"
                if ip_changed
                else f"from the same IP ({succ_ip})"
            )
            finding.interpretation = (
                f"A successful authentication occurred for '{users_str}' {ip_note} after "
                f"{prior_count} failed attempts. While this does NOT prove compromise on its own "
                f"(a legitimate user may have finally recalled their password), it requires prompt "
                f"verification because it can also indicate a successful credential-guessing attempt."
            )
            finding.recommendations = [
                f"Confirm directly with user/owner of '{users_str}' whether the login from {succ_ip} was authorized.",
                "Review session activity, IP geolocation, and device fingerprint following the SUCCESS event.",
                "If unauthorized activity is confirmed by a human analyst, initiate password reset and session revocation.",
            ]
        elif finding.rule_id == "RULE-003":
            user_count = finding.summary_metrics.get("distinct_users_targeted", len(finding.affected_usernames))
            finding.interpretation = (
                f"Source IP {ips_str} failed authentication against {user_count} distinct accounts "
                f"in a short window. This horizontal pattern is characteristic of password spraying "
                f"(testing common passwords across many users to evade per-account lockouts)."
            )
            finding.recommendations = [
                f"Check threat intelligence and internal asset inventory for IP {ips_str}.",
                "Enforce MFA and strong/banned-password policies across all targeted accounts.",
                "Correlate with web/SSH/VPN gateway logs to see if any unlogged successes occurred from this IP.",
            ]
        elif finding.rule_id == "RULE-004":
            ip_count = finding.summary_metrics.get("distinct_source_ips", len(finding.source_ips))
            finding.interpretation = (
                f"Account '{users_str}' received failed login attempts from {ip_count} distinct IPs "
                f"in a short period. This may indicate distributed credential stuffing, proxy rotation, "
                f"or a misconfigured multi-node service."
            )
            finding.recommendations = [
                f"Review whether '{users_str}' is legitimately accessed from multiple hosts/IPs.",
                "Enable anomaly-based MFA challenges for unrecognized source networks.",
                "Audit service configurations if this is a service account.",
            ]
        elif finding.rule_id == "RULE-005":
            sec_event = finding.summary_metrics.get("sensitive_event", "SENSITIVE_EVENT")
            finding.interpretation = (
                f"Sensitive security event '{sec_event}' occurred for '{users_str}' shortly after "
                f"repeated authentication failures. This sequence warrants urgent human investigation "
                f"to confirm whether an authorized administrator performed recovery or an attacker gained access."
            )
            finding.recommendations = [
                f"Immediately review audit logs for '{sec_event}' performed by '{users_str}'.",
                "Verify change-management or helpdesk tickets for this timestamp.",
                "Escalate to the incident response lead for manual verification before taking containment steps.",
            ]

        parts = [f"{c.factor} (+{c.points})" for c in finding.score_breakdown]
        finding.severity_rationale = (
            f"Assigned {finding.severity} (Risk Score: {finding.risk_score}/100) based on: "
            + "; ".join(parts)
            + "."
        )

    def build_executive_summary(
        self,
        total_records: int,
        success_count: int,
        failed_count: int,
        isolated_failed_count: int,
        findings: Sequence[SecurityFinding],
    ) -> str:
        if not findings:
            return (
                f"Analysed {total_records} log record(s) ({success_count} successful, "
                f"{failed_count} failed). No suspicious patterns exceeded detection thresholds. "
                f"{isolated_failed_count} isolated failed login(s) were treated as normal user/typo activity."
            )

        counts_by_sev: Dict[str, int] = defaultdict(int)
        for f in findings:
            counts_by_sev[f.severity] += 1
        sev_summary = ", ".join(
            f"{sev}: {counts_by_sev[sev]}"
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            if counts_by_sev[sev] > 0
        )
        return (
            f"Analysed {total_records} log record(s) ({success_count} successful, {failed_count} failed). "
            f"Detected {len(findings)} suspicious finding(s) [{sev_summary}]. "
            f"{isolated_failed_count} isolated failed login(s) fell below suspicious thresholds and were not flagged as attacks. "
            f"Note: Findings reflect risk indicators requiring analyst verification, not confirmed compromises."
        )


class FutureLLMExplainer(BaseExplainer):
    """
    Architectural placeholder for Day-2 / Day-3 LLM integration.

    Design safeguards for future implementation:
    - Never send raw logs to an external LLM API without explicit user consent.
    - Redact or pseudonymize sensitive identifiers before external transmission.
    - Keep deterministic DetectionEngine evidence separate from LLM narrative text.
    """

    mode_name = "Future LLM Explainer (Not Enabled in Day-1)"

    def __init__(self, user_consented: bool = False) -> None:
        self.user_consented = user_consented

    def explain_finding(self, finding: SecurityFinding) -> None:
        raise NotImplementedError(
            "LLM-based explanation is reserved for Day-2/Day-3. Use RuleBasedExplainer in Day-1."
        )

    def build_executive_summary(
        self,
        total_records: int,
        success_count: int,
        failed_count: int,
        isolated_failed_count: int,
        findings: Sequence[SecurityFinding],
    ) -> str:
        raise NotImplementedError(
            "LLM-based summarization is reserved for Day-2/Day-3. Use RuleBasedExplainer in Day-1."
        )


# ---------------------------------------------------------------------------
# 5. Agent Orchestrator & Security Report Generator
# ---------------------------------------------------------------------------

class SecurityLogAnalyzerAgent:
    """High-level coordinator uniting LogParser, DetectionEngine, and BaseExplainer."""

    def __init__(
        self,
        config: Optional[AnalyzerConfig] = None,
        explainer: Optional[BaseExplainer] = None,
    ) -> None:
        self.config = config or AnalyzerConfig()
        self.config.validate()
        self.parser = LogParser()
        self.detector = DetectionEngine(self.config)
        self.explainer = explainer or RuleBasedExplainer()

    def analyze_file(self, file_path: Path) -> SecurityReport:
        """Run the end-to-end Day-1 log analysis pipeline on a CSV file."""
        parse_result = self.parser.parse_csv(file_path)
        records = parse_result.records

        findings, isolated_failed_count = self.detector.detect(records)
        for finding in findings:
            self.explainer.explain_finding(finding)

        success_count = sum(1 for r in records if r.status == "SUCCESS")
        failed_count = sum(1 for r in records if r.status == "FAILED")
        other_count = len(records) - success_count - failed_count

        affected_usernames = sorted({u for f in findings for u in f.affected_usernames})
        relevant_ips = sorted({ip for f in findings for ip in f.source_ips})
        triggered_rules = sorted({f"{f.rule_id} ({f.rule_name})" for f in findings})

        if findings:
            overall_risk = max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
        else:
            overall_risk = "LOW"

        executive_summary = self.explainer.build_executive_summary(
            total_records=len(records),
            success_count=success_count,
            failed_count=failed_count,
            isolated_failed_count=isolated_failed_count,
            findings=findings,
        )

        global_recommendations = self._collect_global_recommendations(findings)

        return SecurityReport(
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            source_file=parse_result.source_file,
            analyzer_mode=self.explainer.mode_name,
            config=self.config,
            total_rows_read=parse_result.total_rows_read,
            total_records_analysed=len(records),
            skipped_rows=parse_result.skipped_rows,
            parse_warnings=parse_result.warnings,
            successful_login_count=success_count,
            failed_login_count=failed_count,
            isolated_failed_login_count=isolated_failed_count,
            other_event_count=other_count,
            suspicious_activity_count=len(findings),
            overall_risk_level=overall_risk,
            affected_usernames=affected_usernames,
            relevant_source_ips=relevant_ips,
            triggered_rules=triggered_rules,
            findings=findings,
            executive_summary=executive_summary,
            global_recommendations=global_recommendations,
        )

    @staticmethod
    def _collect_global_recommendations(findings: Sequence[SecurityFinding]) -> List[str]:
        if not findings:
            return [
                "Continue routine log monitoring and keep multi-factor authentication (MFA) enforced.",
                "Periodically verify alert thresholds against baseline organizational login volume.",
            ]
        seen: Set[str] = set()
        ordered: List[str] = []
        for finding in findings:
            for rec in finding.recommendations:
                if rec not in seen:
                    seen.add(rec)
                    ordered.append(rec)
        ordered.append(
            "Keep a human analyst in the loop before disabling accounts or blocking source IPs."
        )
        return ordered


class SecurityReportFormatter:
    """Formats SecurityReport objects for readable Windows CMD / terminal output and JSON."""

    @staticmethod
    def format_text_report(report: SecurityReport) -> str:
        lines: List[str] = []
        divider = "=" * 76
        sub_divider = "-" * 76

        lines.append(divider)
        lines.append("AI SECURITY LOG ANALYZER AGENT - DAY 1 SECURITY REPORT")
        lines.append(divider)
        lines.append(f"Generated At            : {report.generated_at}")
        lines.append(f"Log File Analysed       : {report.source_file}")
        lines.append(f"Analyzer Mode           : {report.analyzer_mode}")
        lines.append(
            f"Detection Config        : threshold={report.config.failed_login_threshold} failures, "
            f"window={report.config.time_window_minutes} mins"
        )
        lines.append("")
        lines.append("SUMMARY METRICS")
        lines.append(sub_divider)
        lines.append(f"Total Log Records Analysed   : {report.total_records_analysed} (rows read: {report.total_rows_read}, skipped: {report.skipped_rows})")
        lines.append(f"Successful Login Count       : {report.successful_login_count}")
        lines.append(f"Failed Login Count           : {report.failed_login_count}")
        lines.append(f"Isolated/Normal Failures     : {report.isolated_failed_login_count}")
        lines.append(f"Suspicious Activity Count    : {report.suspicious_activity_count}")
        lines.append(f"Overall Risk Classification  : [{report.overall_risk_level}]")
        lines.append(
            "Affected Usernames           : "
            + (", ".join(report.affected_usernames) if report.affected_usernames else "None")
        )
        lines.append(
            "Relevant Source IP Addresses : "
            + (", ".join(report.relevant_source_ips) if report.relevant_source_ips else "None")
        )
        lines.append(
            "Detection Rules Triggered    : "
            + (", ".join(report.triggered_rules) if report.triggered_rules else "None")
        )
        lines.append("")
        lines.append("EXECUTIVE SUMMARY")
        lines.append(sub_divider)
        lines.append(report.executive_summary)

        if report.parse_warnings:
            lines.append("")
            lines.append(f"DATA QUALITY WARNINGS ({len(report.parse_warnings)})")
            lines.append(sub_divider)
            for warn in report.parse_warnings[:10]:
                detail = f" (value: '{warn.raw_value}')" if warn.raw_value else ""
                lines.append(f"  - Row {warn.row_number}: {warn.issue}{detail}")
            if len(report.parse_warnings) > 10:
                lines.append(f"  ... and {len(report.parse_warnings) - 10} more warning(s).")

        lines.append("")
        lines.append(f"DETAILED SECURITY FINDINGS ({len(report.findings)})")
        lines.append(sub_divider)
        if not report.findings:
            lines.append("No suspicious activity findings triggered.")
        else:
            for finding in report.findings:
                lines.append(
                    f"[{finding.severity}] {finding.finding_id} | {finding.rule_id}: {finding.rule_name} "
                    f"(Score: {finding.risk_score}/100)"
                )
                lines.append(f"  Affected User(s) : {', '.join(finding.affected_usernames)}")
                lines.append(f"  Source IP(s)     : {', '.join(finding.source_ips)}")
                lines.append(f"  [Observed Evidence]  {finding.observed_evidence}")
                lines.append(f"  [Risk Rationale]     {finding.severity_rationale}")
                lines.append(f"  [Interpretation]     {finding.interpretation}")
                lines.append("  [Evidence Timeline]:")
                for ev in finding.evidence_records:
                    lines.append(
                        f"    - Row {ev.row_number:>2} | {ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')} | "
                        f"user={ev.username} | ip={ev.ip_address} | event={ev.event_type} | status={ev.status}"
                    )
                lines.append("  [Defensive Recommendations]:")
                for rec in finding.recommendations:
                    lines.append(f"    * {rec}")
                lines.append(sub_divider)

        lines.append("")
        lines.append("PRIORITIZED DEFENSIVE RECOMMENDATIONS")
        lines.append(sub_divider)
        for idx, rec in enumerate(report.global_recommendations, start=1):
            lines.append(f"  {idx}. {rec}")
        lines.append(divider)
        return "\n".join(lines)

    @staticmethod
    def to_json(report: SecurityReport) -> str:
        """Serialize the report to pretty-printed JSON."""
        payload = {
            "generated_at": report.generated_at,
            "source_file": report.source_file,
            "analyzer_mode": report.analyzer_mode,
            "config": asdict(report.config),
            "metrics": {
                "total_rows_read": report.total_rows_read,
                "total_records_analysed": report.total_records_analysed,
                "skipped_rows": report.skipped_rows,
                "successful_login_count": report.successful_login_count,
                "failed_login_count": report.failed_login_count,
                "isolated_failed_login_count": report.isolated_failed_login_count,
                "other_event_count": report.other_event_count,
                "suspicious_activity_count": report.suspicious_activity_count,
                "overall_risk_level": report.overall_risk_level,
                "affected_usernames": report.affected_usernames,
                "relevant_source_ips": report.relevant_source_ips,
                "triggered_rules": report.triggered_rules,
            },
            "executive_summary": report.executive_summary,
            "parse_warnings": [asdict(w) for w in report.parse_warnings],
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "rule_id": f.rule_id,
                    "rule_name": f.rule_name,
                    "severity": f.severity,
                    "risk_score": f.risk_score,
                    "score_breakdown": [asdict(s) for s in f.score_breakdown],
                    "affected_usernames": f.affected_usernames,
                    "source_ips": f.source_ips,
                    "window_start": f.window_start.strftime("%Y-%m-%d %H:%M:%S"),
                    "window_end": f.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                    "observed_evidence": f.observed_evidence,
                    "severity_rationale": f.severity_rationale,
                    "interpretation": f.interpretation,
                    "recommendations": f.recommendations,
                    "evidence_records": [ev.to_evidence_dict() for ev in f.evidence_records],
                }
                for f in report.findings
            ],
            "global_recommendations": report.global_recommendations,
        }
        return json.dumps(payload, indent=2)


# ---------------------------------------------------------------------------
# 6. Command-Line Interface (Interactive + Flag Mode)
# ---------------------------------------------------------------------------

def get_default_sample_log_path() -> Path:
    """Resolve sample_logs.csv relative to this script without hardcoding absolute paths."""
    return Path(__file__).resolve().parent / "sample_logs.csv"


def discover_local_csv_files() -> List[Path]:
    """List CSV files in the Day-1 folder so beginners can pick one easily."""
    base_dir = Path(__file__).resolve().parent
    return sorted(base_dir.glob("*.csv"))


def run_analysis_and_print(
    file_path: Path,
    config: AnalyzerConfig,
    json_out: Optional[Path] = None,
) -> int:
    """Execute analysis on `file_path` and print the formatted report."""
    agent = SecurityLogAnalyzerAgent(config=config)
    try:
        report = agent.analyze_file(file_path)
    except LogFileValidationError as exc:
        print(f"\n[ERROR] {exc}")
        return 1
    except Exception as exc:  # Safety net for unexpected runtime errors
        print(f"\n[ERROR] Unexpected failure during analysis: {exc}")
        return 1

    print(SecurityReportFormatter.format_text_report(report))

    if json_out is not None:
        json_out.write_text(SecurityReportFormatter.to_json(report), encoding="utf-8")
        print(f"\n[INFO] JSON report saved to: {json_out}")
    return 0


def interactive_cli(config: AnalyzerConfig) -> int:
    """Beginner-friendly menu-driven CLI for selecting and analysing log files."""
    sample_path = get_default_sample_log_path()

    while True:
        print("\n" + "=" * 62)
        print("  AI Security Log Analyzer Agent - Day 1 CLI")
        print("  Drive Ready AI Agents | OPC Initiative 2026")
        print("=" * 62)
        print(f"Current Settings: failed_threshold={config.failed_login_threshold}, "
              f"window={config.time_window_minutes} mins")
        print("1. Analyse default synthetic dataset (sample_logs.csv)")
        print("2. Select or enter a custom CSV log file path")
        print("3. Configure detection threshold & time window")
        print("4. Exit")

        choice = input("\nSelect an option (1-4): ").strip()

        if choice == "1":
            run_analysis_and_print(sample_path, config)
        elif choice == "2":
            local_csvs = discover_local_csv_files()
            if local_csvs:
                print("\nAvailable CSV files in current directory:")
                for idx, csv_file in enumerate(local_csvs, start=1):
                    print(f"  {idx}. {csv_file.name}")
            raw_input_path = input(
                "Enter file number from list OR type path to a .csv file: "
            ).strip().strip('"')
            if not raw_input_path:
                print("[WARN] No file path entered.")
                continue
            if raw_input_path.isdigit() and local_csvs:
                selected_idx = int(raw_input_path) - 1
                if 0 <= selected_idx < len(local_csvs):
                    target_path = local_csvs[selected_idx]
                else:
                    print("[WARN] Selection number out of range.")
                    continue
            else:
                target_path = Path(raw_input_path)
            run_analysis_and_print(target_path, config)
        elif choice == "3":
            try:
                new_thresh = input(
                    f"Enter failed login threshold (>= 2, current={config.failed_login_threshold}): "
                ).strip()
                new_window = input(
                    f"Enter time window in minutes (> 0, current={config.time_window_minutes}): "
                ).strip()
                updated = AnalyzerConfig(
                    failed_login_threshold=int(new_thresh) if new_thresh else config.failed_login_threshold,
                    time_window_minutes=int(new_window) if new_window else config.time_window_minutes,
                )
                updated.validate()
                config = updated
                print("[INFO] Detection settings updated successfully.")
            except ValueError as exc:
                print(f"[ERROR] Invalid configuration: {exc}")
        elif choice == "4":
            print("Exiting AI Security Log Analyzer Agent. Stay defensive!")
            return 0
        else:
            print("[WARN] Invalid choice. Please enter 1, 2, 3, or 4.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI Security Log Analyzer Agent (Day-1) - Defensive CSV Log Analysis CLI"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=Path,
        help="Path to CSV log file to analyse directly (skips interactive menu).",
    )
    parser.add_argument(
        "--threshold",
        "-t",
        type=int,
        default=3,
        help="Failed login attempts threshold within the time window (default: 3).",
    )
    parser.add_argument(
        "--window",
        "-w",
        type=int,
        default=15,
        help="Time window in minutes for grouping failed login attempts (default: 15).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Optional output path to export the structured report as JSON.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        config = AnalyzerConfig(
            failed_login_threshold=args.threshold,
            time_window_minutes=args.window,
        )
        config.validate()
    except ValueError as exc:
        print(f"[ERROR] Invalid configuration: {exc}")
        return 1

    if args.file is not None:
        return run_analysis_and_print(args.file, config, json_out=args.json_out)

    # If invoked interactively without --file, launch the beginner-friendly menu
    return interactive_cli(config)


if __name__ == "__main__":
    sys.exit(main())

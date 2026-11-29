"""
Day-4 Event Correlation & Configurable Rules Engine
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026

Builds directly on Day-1's LogParser, DetectionEngine, AnalyzerConfig, and
RuleBasedExplainer to support:
- Multi-file CSV ingestion and unified chronological timelines
- Externalized rules via detection_rules.json
- Entity grouping (by username and source IP)
- Cross-finding correlation into investigation clusters
- Evidence-based risk classification without claiming unverified compromise
"""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# 1. Safe Integration Bridge to Day-1 Module (avoids task.py name collisions)
# ---------------------------------------------------------------------------

def _load_day1_module():
    """Load Day-1/task.py under a unique module name so Day-4/5/6 never collide."""
    module_name = "day1_security_analyzer"
    if module_name in sys.modules:
        return sys.modules[module_name]

    day1_path = Path(__file__).resolve().parent.parent / "Day-1" / "task.py"
    if not day1_path.exists():
        raise FileNotFoundError(f"Expected Day-1 module not found at: {day1_path}")

    spec = importlib.util.spec_from_file_location(module_name, day1_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load Day-1 module specification from {day1_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


day1 = _load_day1_module()

AnalyzerConfig = day1.AnalyzerConfig
DetectionEngine = day1.DetectionEngine
LogFileValidationError = day1.LogFileValidationError
LogParser = day1.LogParser
LogRecord = day1.LogRecord
ParseWarning = day1.ParseWarning
RuleBasedExplainer = day1.RuleBasedExplainer
ScoreContribution = day1.ScoreContribution
SecurityFinding = day1.SecurityFinding
SEVERITY_ORDER: Dict[str, int] = day1.SEVERITY_ORDER


# ---------------------------------------------------------------------------
# 2. Data Models for Multi-Log Correlation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CorrelatedEvent:
    """Normalized log event enriched with global Event ID and source file provenance."""

    event_id: str
    source_file: str
    row_number: int
    timestamp: datetime
    username: str
    ip_address: str
    event_type: str
    status: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source_file": self.source_file,
            "row_number": self.row_number,
            "timestamp": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "username": self.username,
            "ip_address": self.ip_address,
            "event_type": self.event_type,
            "status": self.status,
        }


@dataclass
class FileIngestionSummary:
    """Tracks per-file parsing statistics and validation issues."""

    source_file: str
    rows_read: int
    valid_records: int
    skipped_rows: int
    warnings: List[ParseWarning] = field(default_factory=list)


@dataclass
class CombinedLogDataset:
    """Unified, chronologically ordered dataset across one or more CSV log files."""

    events: List[CorrelatedEvent]
    file_summaries: List[FileIngestionSummary]
    all_warnings: List[Tuple[str, ParseWarning]]
    total_rows_read: int
    total_skipped_rows: int


@dataclass
class CorrelatedFinding:
    """Day-4 finding wrapping Day-1/Day-4 detection evidence with global Event IDs."""

    finding_id: str
    primary_event_id: str
    rule_id: str
    rule_name: str
    severity: str
    risk_score: int
    score_breakdown: List[ScoreContribution]
    affected_usernames: List[str]
    source_ips: List[str]
    source_files: List[str]
    window_start: datetime
    window_end: datetime
    events: List[CorrelatedEvent]
    observed_evidence: str
    severity_rationale: str
    interpretation: str
    recommendations: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "primary_event_id": self.primary_event_id,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "score_breakdown": [
                {"factor": s.factor, "points": s.points} for s in self.score_breakdown
            ],
            "affected_usernames": self.affected_usernames,
            "source_ips": self.source_ips,
            "source_files": self.source_files,
            "window_start": self.window_start.strftime("%Y-%m-%d %H:%M:%S"),
            "window_end": self.window_end.strftime("%Y-%m-%d %H:%M:%S"),
            "observed_evidence": self.observed_evidence,
            "severity_rationale": self.severity_rationale,
            "interpretation": self.interpretation,
            "recommendations": self.recommendations,
            "events": [e.to_dict() for e in self.events],
        }


@dataclass
class IncidentCluster:
    """
    Correlates multiple related findings (sharing username or source IP within
    correlation_window_minutes) into a single investigation timeline.
    """

    cluster_id: str
    title: str
    severity: str
    risk_score: int
    affected_usernames: List[str]
    source_ips: List[str]
    source_files: List[str]
    rule_ids: List[str]
    finding_ids: List[str]
    window_start: datetime
    window_end: datetime
    timeline_events: List[CorrelatedEvent]
    correlation_reason: str
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "title": self.title,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "affected_usernames": self.affected_usernames,
            "source_ips": self.source_ips,
            "source_files": self.source_files,
            "rule_ids": self.rule_ids,
            "finding_ids": self.finding_ids,
            "window_start": self.window_start.strftime("%Y-%m-%d %H:%M:%S"),
            "window_end": self.window_end.strftime("%Y-%m-%d %H:%M:%S"),
            "correlation_reason": self.correlation_reason,
            "explanation": self.explanation,
            "timeline_events": [e.to_dict() for e in self.timeline_events],
        }


@dataclass
class RuleConfiguration:
    """Parsed external detection rules from detection_rules.json."""

    config_path: str
    analyzer_config: AnalyzerConfig
    correlation_window_minutes: int
    rules_metadata: Dict[str, Dict[str, Any]]


@dataclass
class Day4AnalysisResult:
    """Complete Day-4 multi-log correlation and risk analysis output."""

    generated_at: str
    rules_source: str
    source_files: List[str]
    total_rows_read: int
    total_events_processed: int
    skipped_rows: int
    successful_login_count: int
    failed_login_count: int
    isolated_failed_login_count: int
    correlated_event_count: int
    suspicious_finding_count: int
    high_risk_alert_count: int
    overall_risk_level: str
    affected_usernames: List[str]
    source_ips: List[str]
    all_events: List[CorrelatedEvent]
    findings: List[CorrelatedFinding]
    incident_clusters: List[IncidentCluster]
    user_timelines: Dict[str, List[CorrelatedEvent]]
    ip_timelines: Dict[str, List[CorrelatedEvent]]
    file_summaries: List[FileIngestionSummary]
    warnings: List[Tuple[str, ParseWarning]]


# ---------------------------------------------------------------------------
# 3. Configurable Rules Loader
# ---------------------------------------------------------------------------

def get_default_rules_path() -> Path:
    """Resolve Day-4/detection_rules.json relative to this file."""
    return Path(__file__).resolve().parent / "detection_rules.json"


def load_detection_rules(
    rules_path: Optional[Path] = None,
    threshold_override: Optional[int] = None,
    window_override: Optional[int] = None,
) -> RuleConfiguration:
    """Load and validate detection_rules.json, applying optional CLI/UI overrides."""
    target = (rules_path or get_default_rules_path()).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"Detection rules file not found: {target}")

    raw_data = json.loads(target.read_text(encoding="utf-8"))
    thresholds = raw_data.get("thresholds", {})
    scoring = raw_data.get("risk_scoring", {})
    cutoffs = scoring.get("severity_cutoffs", {})
    rules_meta = raw_data.get("rules", {})

    analyzer_cfg = AnalyzerConfig(
        failed_login_threshold=int(
            threshold_override
            if threshold_override is not None
            else thresholds.get("failed_login_threshold", 3)
        ),
        time_window_minutes=int(
            window_override
            if window_override is not None
            else thresholds.get("time_window_minutes", 15)
        ),
        post_failure_min_failures=int(thresholds.get("post_failure_min_failures", 3)),
        post_failure_success_window_minutes=int(
            thresholds.get("post_failure_success_window_minutes", 30)
        ),
        spraying_user_threshold=int(thresholds.get("spraying_user_threshold", 3)),
        distributed_ip_threshold=int(thresholds.get("distributed_ip_threshold", 3)),
        sensitive_event_window_minutes=int(thresholds.get("sensitive_event_window_minutes", 15)),
        sensitive_event_types=tuple(
            scoring.get(
                "sensitive_event_types",
                (
                    "PRIVILEGE_ESCALATION",
                    "MFA_DISABLED",
                    "ROLE_CHANGE",
                    "ADMIN_ACTION",
                    "PASSWORD_RESET",
                ),
            )
        ),
        privileged_user_prefixes=tuple(
            scoring.get("privileged_user_prefixes", ("admin", "root", "svc", "sys"))
        ),
        medium_score_cutoff=int(cutoffs.get("MEDIUM", 30)),
        high_score_cutoff=int(cutoffs.get("HIGH", 55)),
        critical_score_cutoff=int(cutoffs.get("CRITICAL", 80)),
    )
    analyzer_cfg.validate()

    correlation_window = int(thresholds.get("correlation_window_minutes", 45))
    if correlation_window <= 0:
        raise ValueError("correlation_window_minutes must be greater than 0.")

    return RuleConfiguration(
        config_path=str(target),
        analyzer_config=analyzer_cfg,
        correlation_window_minutes=correlation_window,
        rules_metadata=rules_meta,
    )


# ---------------------------------------------------------------------------
# 4. Multi-Log File Ingestion (Reuses Day-1 LogParser Validation Logic)
# ---------------------------------------------------------------------------

class MultiLogProcessor:
    """Combines one or more CSV log files or uploaded CSV buffers into a unified dataset."""

    def __init__(self) -> None:
        self.parser = LogParser()

    def _parse_csv_stream(self, source_name: str, text_content: str) -> Tuple[List[LogRecord], FileIngestionSummary]:
        """Parse an in-memory CSV string using Day-1 normalization rules."""
        if not text_content or not text_content.strip():
            raise LogFileValidationError(f"Uploaded log file '{source_name}' is empty.")

        stream = io.StringIO(text_content.lstrip("\ufeff"), newline="")
        reader = csv.DictReader(stream)
        if not reader.fieldnames:
            raise LogFileValidationError(f"CSV file '{source_name}' has no header row.")

        header_map: Dict[str, str] = {}
        for raw_header in reader.fieldnames:
            if raw_header is None:
                continue
            norm_header = raw_header.strip().lower().replace(" ", "_")
            canonical = day1.HEADER_ALIASES.get(norm_header, norm_header)
            if canonical not in header_map:
                header_map[canonical] = raw_header

        missing_headers = [
            f for f in day1.REQUIRED_CANONICAL_FIELDS if f not in header_map
        ]
        if missing_headers:
            raise LogFileValidationError(
                f"CSV '{source_name}' is missing required column(s): {', '.join(missing_headers)}."
            )

        records: List[LogRecord] = []
        warnings: List[ParseWarning] = []
        rows_read = 0
        skipped_rows = 0

        for line_idx, raw_row in enumerate(reader, start=2):
            rows_read += 1
            if not raw_row or all((v is None or str(v).strip() == "") for v in raw_row.values()):
                skipped_rows += 1
                warnings.append(ParseWarning(line_idx, "Empty CSV row skipped."))
                continue

            raw_ts = (raw_row.get(header_map["timestamp"]) or "").strip()
            raw_user = (raw_row.get(header_map["username"]) or "").strip()
            raw_ip = (raw_row.get(header_map["ip_address"]) or "").strip()
            raw_event = (raw_row.get(header_map["event_type"]) or "").strip()
            raw_status = (raw_row.get(header_map["status"]) or "").strip()

            parsed_ts = self.parser.parse_timestamp(raw_ts)
            if parsed_ts is None:
                skipped_rows += 1
                warnings.append(ParseWarning(line_idx, "Invalid or missing timestamp; row skipped.", raw_ts))
                continue

            normalized_ip = self.parser.normalize_ip(raw_ip)
            if normalized_ip is None:
                skipped_rows += 1
                warnings.append(ParseWarning(line_idx, "Invalid or missing IP address; row skipped.", raw_ip))
                continue

            normalized_status = self.parser.normalize_status(raw_status)
            if not normalized_status:
                skipped_rows += 1
                warnings.append(ParseWarning(line_idx, "Missing authentication status; row skipped."))
                continue

            username = raw_user if raw_user else "<unknown>"
            if not raw_user:
                warnings.append(ParseWarning(line_idx, "Missing username; assigned '<unknown>'."))

            event_type = raw_event.upper().replace(" ", "_") if raw_event else "UNKNOWN_EVENT"
            if not raw_event:
                warnings.append(ParseWarning(line_idx, "Missing event_type; assigned 'UNKNOWN_EVENT'."))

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

        summary = FileIngestionSummary(
            source_file=source_name,
            rows_read=rows_read,
            valid_records=len(records),
            skipped_rows=skipped_rows,
            warnings=warnings,
        )
        return records, summary

    def ingest_files(self, file_paths: Sequence[Path]) -> CombinedLogDataset:
        """Read, validate, and combine multiple CSV log files on disk."""
        if not file_paths:
            raise LogFileValidationError("At least one CSV log file must be provided.")

        staged: List[Tuple[str, LogRecord]] = []
        file_summaries: List[FileIngestionSummary] = []
        all_warnings: List[Tuple[str, ParseWarning]] = []
        total_rows = 0
        total_skipped = 0

        # Disambiguate files with identical basenames (e.g., Day-1/sample_logs.csv vs Day-4/sample_logs.csv)
        base_names = [Path(p).name for p in file_paths]
        has_duplicate_names = len(base_names) != len(set(base_names))

        for path in file_paths:
            parsed = self.parser.parse_csv(path)
            resolved = Path(parsed.source_file).resolve()
            label = f"{resolved.parent.name}/{resolved.name}" if has_duplicate_names else resolved.name
            summary = FileIngestionSummary(
                source_file=label,
                rows_read=parsed.total_rows_read,
                valid_records=len(parsed.records),
                skipped_rows=parsed.skipped_rows,
                warnings=parsed.warnings,
            )
            file_summaries.append(summary)
            total_rows += parsed.total_rows_read
            total_skipped += parsed.skipped_rows
            for w in parsed.warnings:
                all_warnings.append((label, w))
            for rec in parsed.records:
                staged.append((label, rec))

        return self._finalize_dataset(staged, file_summaries, all_warnings, total_rows, total_skipped)

    def ingest_streams(self, named_streams: Sequence[Tuple[str, str]]) -> CombinedLogDataset:
        """Read, validate, and combine multiple in-memory CSV streams (used by Streamlit)."""
        if not named_streams:
            raise LogFileValidationError("No uploaded CSV log files provided.")

        staged: List[Tuple[str, LogRecord]] = []
        file_summaries: List[FileIngestionSummary] = []
        all_warnings: List[Tuple[str, ParseWarning]] = []
        total_rows = 0
        total_skipped = 0

        for filename, content in named_streams:
            if not filename.lower().endswith(".csv"):
                raise LogFileValidationError(
                    f"Unsupported file type for '{filename}'. Please upload .csv files only."
                )
            records, summary = self._parse_csv_stream(filename, content)
            file_summaries.append(summary)
            total_rows += summary.rows_read
            total_skipped += summary.skipped_rows
            for w in summary.warnings:
                all_warnings.append((filename, w))
            for rec in records:
                staged.append((filename, rec))

        return self._finalize_dataset(staged, file_summaries, all_warnings, total_rows, total_skipped)

    @staticmethod
    def _finalize_dataset(
        staged: List[Tuple[str, LogRecord]],
        file_summaries: List[FileIngestionSummary],
        all_warnings: List[Tuple[str, ParseWarning]],
        total_rows: int,
        total_skipped: int,
    ) -> CombinedLogDataset:
        # Sort deterministically by timestamp, source filename, then row number
        staged.sort(key=lambda item: (item[1].timestamp, item[0], item[1].row_number))
        events: List[CorrelatedEvent] = []
        for idx, (source_label, rec) in enumerate(staged, start=1):
            events.append(
                CorrelatedEvent(
                    event_id=f"EVT-{idx:04d}",
                    source_file=source_label,
                    row_number=rec.row_number,
                    timestamp=rec.timestamp,
                    username=rec.username,
                    ip_address=rec.ip_address,
                    event_type=rec.event_type,
                    status=rec.status,
                )
            )
        return CombinedLogDataset(
            events=events,
            file_summaries=file_summaries,
            all_warnings=all_warnings,
            total_rows_read=total_rows,
            total_skipped_rows=total_skipped,
        )


# ---------------------------------------------------------------------------
# 5. Event Correlator (Day-1 Detection + Cross-Event Investigation Clusters)
# ---------------------------------------------------------------------------

class EventCorrelator:
    """
    Correlates combined log events across usernames, source IPs, and time windows.
    Reuses Day-1 DetectionEngine with collision-safe global sequence IDs.
    """

    def __init__(self, rule_config: Optional[RuleConfiguration] = None) -> None:
        self.rule_config = rule_config or load_detection_rules()
        self.detector = DetectionEngine(self.rule_config.analyzer_config)
        self.explainer = RuleBasedExplainer()

    def analyze_dataset(self, dataset: CombinedLogDataset) -> Day4AnalysisResult:
        """Run Day-1 detection + Day-4 entity grouping & incident clustering."""
        events = dataset.events
        user_timelines: Dict[str, List[CorrelatedEvent]] = defaultdict(list)
        ip_timelines: Dict[str, List[CorrelatedEvent]] = defaultdict(list)

        # Assign unique synthetic row_number (1..N) to prevent cross-file collisions
        # inside Day-1 DetectionEngine while mapping back cleanly to CorrelatedEvent.
        synthetic_records: List[LogRecord] = []
        seq_to_event: Dict[int, CorrelatedEvent] = {}

        for seq_idx, ev in enumerate(events, start=1):
            user_timelines[ev.username].append(ev)
            ip_timelines[ev.ip_address].append(ev)
            seq_to_event[seq_idx] = ev
            synthetic_records.append(
                LogRecord(
                    row_number=seq_idx,
                    timestamp=ev.timestamp,
                    username=ev.username,
                    ip_address=ev.ip_address,
                    event_type=ev.event_type,
                    status=ev.status,
                )
            )

        raw_findings, isolated_failed_count = self.detector.detect(synthetic_records)
        rules_meta = self.rule_config.rules_metadata

        findings: List[CorrelatedFinding] = []
        correlated_event_ids: Set[str] = set()

        for raw_f in raw_findings:
            rule_meta = rules_meta.get(raw_f.rule_id, {})
            if rule_meta and not rule_meta.get("enabled", True):
                continue

            self.explainer.explain_finding(raw_f)
            mapped_events = [seq_to_event[r.row_number] for r in raw_f.evidence_records]
            for ev in mapped_events:
                correlated_event_ids.add(ev.event_id)

            source_files = sorted({ev.source_file for ev in mapped_events})
            ev_ids_str = ", ".join(ev.event_id for ev in mapped_events)
            observed_evidence = (
                f"{len(mapped_events)} event(s) [{ev_ids_str}] across file(s) "
                f"[{', '.join(source_files)}] between "
                f"{raw_f.window_start.strftime('%Y-%m-%d %H:%M:%S')} and "
                f"{raw_f.window_end.strftime('%Y-%m-%d %H:%M:%S')}."
            )

            findings.append(
                CorrelatedFinding(
                    finding_id=raw_f.finding_id,
                    primary_event_id=mapped_events[-1].event_id,
                    rule_id=raw_f.rule_id,
                    rule_name=raw_f.rule_name,
                    severity=raw_f.severity,
                    risk_score=raw_f.risk_score,
                    score_breakdown=raw_f.score_breakdown,
                    affected_usernames=raw_f.affected_usernames,
                    source_ips=raw_f.source_ips,
                    source_files=source_files,
                    window_start=raw_f.window_start,
                    window_end=raw_f.window_end,
                    events=mapped_events,
                    observed_evidence=observed_evidence,
                    severity_rationale=raw_f.severity_rationale,
                    interpretation=raw_f.interpretation,
                    recommendations=raw_f.recommendations,
                )
            )

        # Correlate related findings into IncidentClusters (RULE-006 / timeline clustering)
        clusters = self._build_incident_clusters(findings)
        for cluster in clusters:
            for ev in cluster.timeline_events:
                correlated_event_ids.add(ev.event_id)

        success_count = sum(1 for e in events if e.status == "SUCCESS")
        failed_count = sum(1 for e in events if e.status == "FAILED")
        high_risk_count = sum(1 for f in findings if f.severity in {"HIGH", "CRITICAL"})

        if findings:
            overall_risk = max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
        else:
            overall_risk = "LOW"

        affected_users = sorted({u for f in findings for u in f.affected_usernames})
        affected_ips = sorted({ip for f in findings for ip in f.source_ips})

        return Day4AnalysisResult(
            generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            rules_source=self.rule_config.config_path,
            source_files=[fs.source_file for fs in dataset.file_summaries],
            total_rows_read=dataset.total_rows_read,
            total_events_processed=len(events),
            skipped_rows=dataset.total_skipped_rows,
            successful_login_count=success_count,
            failed_login_count=failed_count,
            isolated_failed_login_count=isolated_failed_count,
            correlated_event_count=len(correlated_event_ids),
            suspicious_finding_count=len(findings),
            high_risk_alert_count=high_risk_count,
            overall_risk_level=overall_risk,
            affected_usernames=affected_users,
            source_ips=affected_ips,
            all_events=events,
            findings=findings,
            incident_clusters=clusters,
            user_timelines=dict(user_timelines),
            ip_timelines=dict(ip_timelines),
            file_summaries=dataset.file_summaries,
            warnings=dataset.all_warnings,
        )

    def _build_incident_clusters(self, findings: Sequence[CorrelatedFinding]) -> List[IncidentCluster]:
        """
        Group findings that share a username or source IP within correlation_window_minutes
        into connected investigation clusters.
        """
        if not findings:
            return []

        corr_delta = timedelta(minutes=self.rule_config.correlation_window_minutes)
        n = len(findings)
        visited = [False] * n
        clusters: List[IncidentCluster] = []

        def _are_connected(a: CorrelatedFinding, b: CorrelatedFinding) -> bool:
            shared_user = bool(set(a.affected_usernames) & set(b.affected_usernames))
            shared_ip = bool(set(a.source_ips) & set(b.source_ips))
            if not (shared_user or shared_ip):
                return False
            gap = max(a.window_start, b.window_start) - min(a.window_end, b.window_end)
            return gap <= corr_delta

        cluster_idx = 1
        for i in range(n):
            if visited[i]:
                continue
            queue = [i]
            visited[i] = True
            group_indices = []
            while queue:
                curr = queue.pop(0)
                group_indices.append(curr)
                for j in range(n):
                    if not visited[j] and _are_connected(findings[curr], findings[j]):
                        visited[j] = True
                        queue.append(j)

            grouped = [findings[idx] for idx in group_indices]
            unique_events_map: Dict[str, CorrelatedEvent] = {}
            for f in grouped:
                for ev in f.events:
                    unique_events_map[ev.event_id] = ev
            timeline = sorted(
                unique_events_map.values(),
                key=lambda e: (e.timestamp, e.event_id),
            )

            users = sorted({u for f in grouped for u in f.affected_usernames})
            ips = sorted({ip for f in grouped for ip in f.source_ips})
            files = sorted({sf for f in grouped for sf in f.source_files})
            rules = sorted({f.rule_id for f in grouped})
            finding_ids = [f.finding_id for f in grouped]

            max_finding = max(grouped, key=lambda f: (SEVERITY_ORDER[f.severity], f.risk_score))
            # Multi-rule correlation increases investigation priority without exceeding 100
            bonus = 8 if len(grouped) > 1 else 0
            cluster_score = min(max_finding.risk_score + bonus, 100)
            cluster_sev = self.detector.classify_score(cluster_score)

            if len(grouped) > 1:
                reason = (
                    f"Correlated {len(grouped)} related findings ({', '.join(finding_ids)}) "
                    f"sharing entity overlap across user(s) [{', '.join(users)}] and IP(s) "
                    f"[{', '.join(ips)}] within {self.rule_config.correlation_window_minutes} minutes."
                )
                title = f"Correlated Multi-Rule Activity: {', '.join(users[:3])}"
            else:
                reason = (
                    f"Single-rule investigation group ({finding_ids[0]}) involving "
                    f"user(s) [{', '.join(users)}] and IP(s) [{', '.join(ips)}]."
                )
                title = f"{grouped[0].rule_name}: {', '.join(users[:3])}"

            explanation = (
                f"Timeline spans {timeline[0].timestamp.strftime('%Y-%m-%d %H:%M:%S')} to "
                f"{timeline[-1].timestamp.strftime('%Y-%m-%d %H:%M:%S')} across {len(timeline)} event(s). "
                f"Correlated rules [{', '.join(rules)}] indicate suspicious behavior requiring "
                f"analyst review rather than definitive proof of compromise."
            )

            clusters.append(
                IncidentCluster(
                    cluster_id=f"INC-{cluster_idx:03d}",
                    title=title,
                    severity=cluster_sev,
                    risk_score=cluster_score,
                    affected_usernames=users,
                    source_ips=ips,
                    source_files=files,
                    rule_ids=rules,
                    finding_ids=finding_ids,
                    window_start=timeline[0].timestamp,
                    window_end=timeline[-1].timestamp,
                    timeline_events=timeline,
                    correlation_reason=reason,
                    explanation=explanation,
                )
            )
            cluster_idx += 1

        clusters.sort(key=lambda c: (-SEVERITY_ORDER[c.severity], -c.risk_score, c.window_start))
        for idx, cluster in enumerate(clusters, start=1):
            cluster.cluster_id = f"INC-{idx:03d}"
        return clusters


def analyze_log_files(
    file_paths: Sequence[Path],
    rules_path: Optional[Path] = None,
    threshold_override: Optional[int] = None,
    window_override: Optional[int] = None,
) -> Day4AnalysisResult:
    """Convenience helper for Day-4 CLI, Day-5 agent, and tests."""
    rule_cfg = load_detection_rules(
        rules_path=rules_path,
        threshold_override=threshold_override,
        window_override=window_override,
    )
    processor = MultiLogProcessor()
    dataset = processor.ingest_files(file_paths)
    correlator = EventCorrelator(rule_cfg)
    return correlator.analyze_dataset(dataset)


def analyze_uploaded_streams(
    named_streams: Sequence[Tuple[str, str]],
    rules_path: Optional[Path] = None,
    threshold_override: Optional[int] = None,
    window_override: Optional[int] = None,
) -> Day4AnalysisResult:
    """Convenience helper for Day-6 Streamlit uploaded CSV buffers."""
    rule_cfg = load_detection_rules(
        rules_path=rules_path,
        threshold_override=threshold_override,
        window_override=window_override,
    )
    processor = MultiLogProcessor()
    dataset = processor.ingest_streams(named_streams)
    correlator = EventCorrelator(rule_cfg)
    return correlator.analyze_dataset(dataset)

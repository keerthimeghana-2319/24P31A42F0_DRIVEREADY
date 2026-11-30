"""
Day-2 Module 3: Incident Grouper
Groups related SecurityAlerts sharing username, source IP, or time proximity
into structured SecurityIncident objects for triage and AI explanation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence, Set

from detection_engine import SecurityAlert
from log_parser import LogEvent

SEVERITY_RANK: Dict[str, int] = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class SecurityIncident:
    """Correlated group of related security alerts and supporting evidence."""

    incident_id: str
    title: str
    severity: str
    risk_score: int
    affected_usernames: List[str]
    source_ips: List[str]
    categories: List[str]
    alert_ids: List[str]
    total_related_events: int
    time_window: str
    supporting_evidence: List[str]
    alerts: List[SecurityAlert] = field(default_factory=list)
    grouping_reason: str = ""


class IncidentGrouper:
    """Correlates individual alerts into unified investigation incidents."""

    def __init__(self, group_window_minutes: int = 45) -> None:
        self.group_window_minutes = group_window_minutes

    @staticmethod
    def _alert_bounds(alert: SecurityAlert) -> Optional[tuple[datetime, datetime]]:
        timed = [e.timestamp for e in alert.evidence_events if e.timestamp is not None]
        if not timed:
            return None
        return min(timed), max(timed)

    @staticmethod
    def _split_csv_field(value: str) -> Set[str]:
        return {part.strip() for part in value.split(",") if part.strip() and part.strip() not in {"UNKNOWN", "<unknown>"}}

    def _alerts_related(self, a: SecurityAlert, b: SecurityAlert) -> bool:
        users_a = self._split_csv_field(a.username)
        users_b = self._split_csv_field(b.username)
        ips_a = self._split_csv_field(a.source_ip)
        ips_b = self._split_csv_field(b.source_ip)

        shared_entity = bool(users_a & users_b) or bool(ips_a & ips_b)
        if not shared_entity:
            return False

        bounds_a = self._alert_bounds(a)
        bounds_b = self._alert_bounds(b)
        if bounds_a is None or bounds_b is None:
            return True

        gap = max(bounds_a[0], bounds_b[0]) - min(bounds_a[1], bounds_b[1])
        return gap <= timedelta(minutes=self.group_window_minutes)

    def group_alerts(self, alerts: Sequence[SecurityAlert]) -> List[SecurityIncident]:
        """Group connected alerts using BFS and synthesize structured incidents."""
        if not alerts:
            return []

        n = len(alerts)
        visited = [False] * n
        incidents: List[SecurityIncident] = []

        for i in range(n):
            if visited[i]:
                continue
            queue = [i]
            visited[i] = True
            group_indices: List[int] = []

            while queue:
                curr = queue.pop(0)
                group_indices.append(curr)
                for j in range(n):
                    if not visited[j] and self._alerts_related(alerts[curr], alerts[j]):
                        visited[j] = True
                        queue.append(j)

            grouped = [alerts[idx] for idx in group_indices]
            users = sorted({u for a in grouped for u in self._split_csv_field(a.username)}) or ["<unknown>"]
            ips = sorted({ip for a in grouped for ip in self._split_csv_field(a.source_ip)}) or ["UNKNOWN"]
            categories = sorted({a.event_category for a in grouped})
            alert_ids = [a.alert_id for a in grouped]

            # Deduplicate supporting evidence lines preserving chronological order
            unique_events_map: Dict[int, LogEvent] = {}
            evidence_lines: List[str] = []
            seen_ev_str: Set[str] = set()
            for a in grouped:
                for ev in a.evidence_events:
                    unique_events_map[ev.line_number] = ev
                for line in a.supporting_evidence:
                    if line not in seen_ev_str:
                        seen_ev_str.add(line)
                        evidence_lines.append(line)

            timed_all = sorted(
                [e.timestamp for e in unique_events_map.values() if e.timestamp is not None]
            )
            if timed_all:
                time_window = (
                    f"{timed_all[0].strftime('%Y-%m-%d %H:%M:%S')} -> "
                    f"{timed_all[-1].strftime('%Y-%m-%d %H:%M:%S')}"
                )
            else:
                time_window = grouped[0].timestamp

            top_alert = max(grouped, key=lambda a: (SEVERITY_RANK.get(a.severity, 0), a.risk_score))
            severity = top_alert.severity
            risk_score = min(top_alert.risk_score + (5 if len(grouped) > 1 else 0), 100)

            if len(grouped) > 1:
                title = f"Correlated {', '.join(categories[:2])} Activity ({', '.join(users[:2])})"
                reason = (
                    f"Grouped {len(grouped)} related alerts ({', '.join(alert_ids)}) sharing "
                    f"username/IP overlap within {self.group_window_minutes} minutes."
                )
            else:
                title = f"{grouped[0].event_category.replace('_', ' ').title()} ({', '.join(users[:2])})"
                reason = f"Single-alert incident derived from {alert_ids[0]}."

            incidents.append(
                SecurityIncident(
                    incident_id=f"INC-{len(incidents) + 1:03d}",
                    title=title,
                    severity=severity,
                    risk_score=risk_score,
                    affected_usernames=users,
                    source_ips=ips,
                    categories=categories,
                    alert_ids=alert_ids,
                    total_related_events=len(unique_events_map) or sum(a.event_count for a in grouped),
                    time_window=time_window,
                    supporting_evidence=evidence_lines,
                    alerts=grouped,
                    grouping_reason=reason,
                )
            )

        incidents.sort(key=lambda inc: (-SEVERITY_RANK.get(inc.severity, 0), -inc.risk_score))
        for idx, inc in enumerate(incidents, start=1):
            inc.incident_id = f"INC-{idx:03d}"
        return incidents

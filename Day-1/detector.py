"""
Day-1 Module 3: Basic Rule-Based Detection Engine
Identifies repeated failed login attempts grouped by (username, ip_address)
using a configurable attempt threshold and time window.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Dict, List, Sequence, Tuple

from log_parser import LogEvent


@dataclass
class DetectionAlert:
    """Represents a repeated failed-login finding with supporting log evidence."""

    alert_id: str
    rule_name: str
    username: str
    ip_address: str
    failure_count: int
    window_minutes: int
    first_seen: str
    last_seen: str
    evidence_lines: List[int]
    evidence_events: List[LogEvent]
    explanation: str


class FailedLoginDetector:
    """
    Rule-based detector for repeated failed login attempts.
    Single isolated failures (< threshold) are NOT flagged as suspicious attacks.
    """

    def __init__(self, threshold: int = 3, window_minutes: int = 15) -> None:
        if threshold < 2:
            raise ValueError("Threshold must be at least 2 to avoid flagging single login typos.")
        if window_minutes <= 0:
            raise ValueError("Time window must be greater than 0 minutes.")
        self.threshold = threshold
        self.window_minutes = window_minutes

    def detect_repeated_failures(self, events: Sequence[LogEvent]) -> List[DetectionAlert]:
        """Group FAILED login events by (username, ip_address) and detect bursts."""
        grouped: Dict[Tuple[str, str], List[LogEvent]] = defaultdict(list)
        for ev in events:
            if ev.status == "FAILED":
                grouped[(ev.username, ev.ip_address)].append(ev)

        alerts: List[DetectionAlert] = []
        window_delta = timedelta(minutes=self.window_minutes)
        alert_num = 1

        for (username, ip_address), group in sorted(grouped.items()):
            timed = sorted(
                [e for e in group if e.timestamp is not None],
                key=lambda e: (e.timestamp, e.line_number),
            )
            untimed = [e for e in group if e.timestamp is None]

            # Sliding time-window clustering for timestamped events
            i = 0
            while i < len(timed):
                j = i
                while (
                    j < len(timed)
                    and timed[j].timestamp is not None
                    and timed[i].timestamp is not None
                    and (timed[j].timestamp - timed[i].timestamp) <= window_delta
                ):
                    j += 1
                cluster = timed[i:j]
                if len(cluster) >= self.threshold:
                    alerts.append(
                        DetectionAlert(
                            alert_id=f"ALERT-{alert_num:03d}",
                            rule_name="Repeated Failed Login Attempts",
                            username=username,
                            ip_address=ip_address,
                            failure_count=len(cluster),
                            window_minutes=self.window_minutes,
                            first_seen=cluster[0].timestamp_raw,
                            last_seen=cluster[-1].timestamp_raw,
                            evidence_lines=[e.line_number for e in cluster],
                            evidence_events=cluster,
                            explanation=(
                                f"Observed {len(cluster)} failed login attempts for user '{username}' "
                                f"from IP {ip_address} within {self.window_minutes} minutes "
                                f"(threshold={self.threshold}). Indicator requires verification; "
                                f"does not alone confirm compromise."
                            ),
                        )
                    )
                    alert_num += 1
                    i = j
                else:
                    i += 1

            # Fallback grouping when timestamps were missing in raw logs
            if len(untimed) >= self.threshold:
                alerts.append(
                    DetectionAlert(
                        alert_id=f"ALERT-{alert_num:03d}",
                        rule_name="Repeated Failed Login Attempts (Missing Timestamps)",
                        username=username,
                        ip_address=ip_address,
                        failure_count=len(untimed),
                        window_minutes=self.window_minutes,
                        first_seen="MISSING",
                        last_seen="MISSING",
                        evidence_lines=[e.line_number for e in untimed],
                        evidence_events=untimed,
                        explanation=(
                            f"Observed {len(untimed)} failed login attempts for user '{username}' "
                            f"from IP {ip_address} without valid timestamps (threshold={self.threshold}). "
                            f"Verify raw log source."
                        ),
                    )
                )
                alert_num += 1

        return alerts

"""
Day-2 Module 1: Advanced Security Detection Engine
Extends Day-1's FailedLoginDetector with 8 defensive detection rules:
1. Repeated failed login attempts (reuses Day-1 FailedLoginDetector)
2. Successful login following multiple failed attempts
3. Suspicious source IP activity (multi-user spraying / high failure volume)
4. Unusual login activity (multi-IP logins or off-hours activity)
5. Inactive account activity (only when account_status metadata is available)
6. Privileged account activity
7. Repeated access-denied events
8. Abnormal event frequency
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Dict, List, Optional, Sequence, Set, Tuple

from utils import FailedLoginDetector, LogEvent, sanitize_text


@dataclass
class DetectionConfig:
    """Configurable thresholds and time windows for Day-2 detection rules."""

    failed_login_threshold: int = 3
    time_window_minutes: int = 15
    post_failure_min_failures: int = 2
    post_failure_window_minutes: int = 30
    suspicious_ip_user_threshold: int = 3
    suspicious_ip_failure_threshold: int = 4
    unusual_multi_ip_threshold: int = 2
    off_hours_start: int = 0
    off_hours_end: int = 5
    access_denied_threshold: int = 3
    abnormal_freq_threshold: int = 8
    abnormal_freq_window_minutes: int = 5
    privileged_prefixes: Tuple[str, ...] = ("admin", "root", "sys", "svc", "secops")
    sensitive_actions: Tuple[str, ...] = (
        "PRIVILEGE_ESCALATION",
        "ROLE_CHANGE",
        "MFA_DISABLED",
        "ADMIN_ACTION",
        "PASSWORD_RESET",
        "SUDO",
    )
    inactive_statuses: Tuple[str, ...] = ("INACTIVE", "DISABLED", "SUSPENDED", "LOCKED")


@dataclass
class SecurityAlert:
    """Structured security finding containing evidence and metadata for risk/AI stages."""

    alert_id: str
    event_category: str
    username: str
    source_ip: str
    timestamp: str
    event_count: int
    supporting_evidence: List[str]
    evidence_events: List[LogEvent] = field(default_factory=list)
    severity: str = "LOW"
    risk_score: int = 0
    severity_reason: str = ""
    reason: str = ""
    metadata: Dict[str, object] = field(default_factory=dict)


class AdvancedDetectionEngine:
    """Deterministic multi-rule security detection engine (independent of LLM)."""

    def __init__(self, config: Optional[DetectionConfig] = None) -> None:
        self.config = config or DetectionConfig()
        self.day1_detector = FailedLoginDetector(
            threshold=self.config.failed_login_threshold,
            window_minutes=self.config.time_window_minutes,
        )

    def _is_privileged(self, username: str) -> bool:
        lowered = username.lower()
        return any(lowered.startswith(prefix) for prefix in self.config.privileged_prefixes)

    @staticmethod
    def _format_evidence(events: Sequence[LogEvent]) -> List[str]:
        return [
            f"Line {ev.line_number}: {ev.timestamp_raw} | user={sanitize_text(ev.username)} | "
            f"ip={ev.ip_address} | event={ev.event_type} | status={ev.status}"
            for ev in events
        ]

    @staticmethod
    def _time_span(events: Sequence[LogEvent]) -> str:
        if not events:
            return "MISSING"
        if events[0].timestamp_raw == events[-1].timestamp_raw:
            return events[0].timestamp_raw
        return f"{events[0].timestamp_raw} -> {events[-1].timestamp_raw}"

    def detect_all(
        self,
        events: Sequence[LogEvent],
        account_statuses: Optional[Dict[int, str]] = None,
    ) -> List[SecurityAlert]:
        """Run all 8 detection rules on parsed LogEvent records."""
        alerts: List[SecurityAlert] = []
        acct_map = account_statuses or {}
        counter = 1

        def next_id() -> str:
            nonlocal counter
            aid = f"ALT-{counter:03d}"
            counter += 1
            return aid

        # 1. Repeated Failed Login Attempts (reuses Day-1 detector directly)
        day1_alerts = self.day1_detector.detect_repeated_failures(events)
        for d1 in day1_alerts:
            alerts.append(
                SecurityAlert(
                    alert_id=next_id(),
                    event_category="REPEATED_FAILED_LOGINS",
                    username=d1.username,
                    source_ip=d1.ip_address,
                    timestamp=f"{d1.first_seen} -> {d1.last_seen}",
                    event_count=d1.failure_count,
                    supporting_evidence=self._format_evidence(d1.evidence_events),
                    evidence_events=list(d1.evidence_events),
                    reason=(
                        f"Repeated failed login attempts ({d1.failure_count} failures within "
                        f"{d1.window_minutes} mins) for '{d1.username}' from {d1.ip_address}. "
                        f"Potentially suspicious; requires analyst verification."
                    ),
                    metadata={"privileged_user": self._is_privileged(d1.username)},
                )
            )

        # Group events by user and IP for behavioral rules 2-8
        timed_events = sorted(
            [e for e in events if e.timestamp is not None],
            key=lambda e: (e.timestamp, e.line_number),
        )
        failed_by_user: Dict[str, List[LogEvent]] = defaultdict(list)
        success_by_user: Dict[str, List[LogEvent]] = defaultdict(list)
        failed_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        success_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        denied_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
        events_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)

        for ev in timed_events:
            events_by_ip[ev.ip_address].append(ev)
            if ev.status == "FAILED":
                failed_by_user[ev.username].append(ev)
                failed_by_ip[ev.ip_address].append(ev)
            elif ev.status == "SUCCESS":
                success_by_user[ev.username].append(ev)
                success_by_ip[ev.ip_address].append(ev)
            elif ev.status == "ACCESS_DENIED":
                denied_by_ip[ev.ip_address].append(ev)

        # 2. Successful Login Following Multiple Failed Attempts
        post_window = timedelta(minutes=self.config.post_failure_window_minutes)
        seen_post_fail_lines: Set[int] = set()
        for username, successes in sorted(success_by_user.items()):
            failures = failed_by_user.get(username, [])
            if len(failures) < self.config.post_failure_min_failures:
                continue
            for succ in successes:
                if "LOGIN" not in succ.event_type and "AUTH" not in succ.event_type:
                    continue
                prior = [
                    f
                    for f in failures
                    if timedelta(0) <= (succ.timestamp - f.timestamp) <= post_window
                    and f.line_number not in seen_post_fail_lines
                ]
                if len(prior) >= self.config.post_failure_min_failures:
                    for p in prior:
                        seen_post_fail_lines.add(p.line_number)
                    evidence = prior + [succ]
                    ip_changed = succ.ip_address not in {p.ip_address for p in prior}
                    alerts.append(
                        SecurityAlert(
                            alert_id=next_id(),
                            event_category="SUCCESS_AFTER_FAILED_LOGINS",
                            username=username,
                            source_ip=", ".join(sorted({e.ip_address for e in evidence})),
                            timestamp=self._time_span(evidence),
                            event_count=len(evidence),
                            supporting_evidence=self._format_evidence(evidence),
                            evidence_events=evidence,
                            reason=(
                                f"Successful login for '{username}' from {succ.ip_address} followed "
                                f"{len(prior)} failed attempts"
                                + (" (from a different IP)" if ip_changed else "")
                                + ". Potentially suspicious; confirm with account owner."
                            ),
                            metadata={
                                "prior_failures": len(prior),
                                "ip_changed": ip_changed,
                                "privileged_user": self._is_privileged(username),
                            },
                        )
                    )

        # 3. Suspicious Source IP Activity (multi-user spraying or high failure ratio)
        spray_delta = timedelta(minutes=self.config.time_window_minutes)
        for ip_addr, ip_fails in sorted(failed_by_ip.items()):
            distinct_users = sorted({e.username for e in ip_fails})
            ip_succ_count = len(success_by_ip.get(ip_addr, []))
            if len(distinct_users) >= self.config.suspicious_ip_user_threshold:
                # Check if failures happened within window
                if (ip_fails[-1].timestamp - ip_fails[0].timestamp) <= spray_delta or len(ip_fails) >= 3:
                    alerts.append(
                        SecurityAlert(
                            alert_id=next_id(),
                            event_category="SUSPICIOUS_SOURCE_IP",
                            username=", ".join(distinct_users),
                            source_ip=ip_addr,
                            timestamp=self._time_span(ip_fails),
                            event_count=len(ip_fails),
                            supporting_evidence=self._format_evidence(ip_fails),
                            evidence_events=ip_fails,
                            reason=(
                                f"Source IP {ip_addr} generated {len(ip_fails)} failed attempts targeting "
                                f"{len(distinct_users)} distinct user accounts ({', '.join(distinct_users)}). "
                                f"Consistent with potential password spraying; requires investigation."
                            ),
                            metadata={"distinct_users": len(distinct_users), "zero_successes": ip_succ_count == 0},
                        )
                    )
            elif len(ip_fails) >= self.config.suspicious_ip_failure_threshold and ip_succ_count == 0:
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="SUSPICIOUS_SOURCE_IP",
                        username=", ".join(distinct_users),
                        source_ip=ip_addr,
                        timestamp=self._time_span(ip_fails),
                        event_count=len(ip_fails),
                        supporting_evidence=self._format_evidence(ip_fails),
                        evidence_events=ip_fails,
                        reason=(
                            f"Source IP {ip_addr} recorded {len(ip_fails)} failed attempts with 0 successful "
                            f"authentications. Potentially suspicious; review firewall/gateway context."
                        ),
                        metadata={"distinct_users": len(distinct_users), "zero_successes": True},
                    )
                )

        # 4. Unusual Login Activity (multi-IP logins for same user or off-hours logins)
        login_window = timedelta(minutes=self.config.time_window_minutes)
        for username, successes in sorted(success_by_user.items()):
            login_successes = [e for e in successes if "LOGIN" in e.event_type]
            distinct_ips = sorted({e.ip_address for e in login_successes})
            if (
                len(distinct_ips) >= self.config.unusual_multi_ip_threshold
                and login_successes
                and (login_successes[-1].timestamp - login_successes[0].timestamp) <= login_window
            ):
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="UNUSUAL_LOGIN_ACTIVITY",
                        username=username,
                        source_ip=", ".join(distinct_ips),
                        timestamp=self._time_span(login_successes),
                        event_count=len(login_successes),
                        supporting_evidence=self._format_evidence(login_successes),
                        evidence_events=login_successes,
                        reason=(
                            f"User '{username}' authenticated successfully from {len(distinct_ips)} distinct "
                            f"IPs ({', '.join(distinct_ips)}) within {self.config.time_window_minutes} minutes. "
                            f"Could reflect VPN switching or shared credentials; verify with user."
                        ),
                        metadata={"distinct_ips": len(distinct_ips)},
                    )
                )

            off_hours = [
                e
                for e in login_successes
                if self.config.off_hours_start <= e.timestamp.hour < self.config.off_hours_end
            ]
            if off_hours:
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="UNUSUAL_LOGIN_ACTIVITY",
                        username=username,
                        source_ip=", ".join(sorted({e.ip_address for e in off_hours})),
                        timestamp=self._time_span(off_hours),
                        event_count=len(off_hours),
                        supporting_evidence=self._format_evidence(off_hours),
                        evidence_events=off_hours,
                        reason=(
                            f"User '{username}' logged in during off-hours "
                            f"({self.config.off_hours_start:02d}:00-{self.config.off_hours_end:02d}:00). "
                            f"May indicate scheduled maintenance or anomalous access."
                        ),
                        metadata={"off_hours": True},
                    )
                )

        # 5. Inactive Account Activity (ONLY when account_status metadata is available)
        if acct_map:
            inactive_events = [
                ev
                for ev in events
                if acct_map.get(ev.line_number, "") in self.config.inactive_statuses
            ]
            by_inactive_user: Dict[str, List[LogEvent]] = defaultdict(list)
            for ev in inactive_events:
                by_inactive_user[ev.username].append(ev)
            for username, ev_list in sorted(by_inactive_user.items()):
                statuses_seen = sorted({acct_map[e.line_number] for e in ev_list})
                has_success = any(e.status == "SUCCESS" for e in ev_list)
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="INACTIVE_ACCOUNT_ACTIVITY",
                        username=username,
                        source_ip=", ".join(sorted({e.ip_address for e in ev_list})),
                        timestamp=self._time_span(ev_list),
                        event_count=len(ev_list),
                        supporting_evidence=self._format_evidence(ev_list),
                        evidence_events=ev_list,
                        reason=(
                            f"Activity observed for account '{username}' marked {', '.join(statuses_seen)} "
                            f"({len(ev_list)} event(s)). Requires prompt identity & HR/IT verification."
                        ),
                        metadata={"account_statuses": statuses_seen, "has_success": has_success},
                    )
                )

        # 6. Privileged Account Activity
        priv_events_by_user: Dict[str, List[LogEvent]] = defaultdict(list)
        for ev in events:
            if self._is_privileged(ev.username) or ev.event_type in self.config.sensitive_actions:
                if ev.event_type in self.config.sensitive_actions or ev.status in {"FAILED", "ACCESS_DENIED"} or self._is_privileged(ev.username):
                    priv_events_by_user[ev.username].append(ev)

        for username, p_events in sorted(priv_events_by_user.items()):
            sensitive_hits = [e for e in p_events if e.event_type in self.config.sensitive_actions]
            failed_hits = [e for e in p_events if e.status == "FAILED"]
            # Flag privileged activity when sensitive actions or failures occur
            if sensitive_hits or len(failed_hits) >= 2:
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="PRIVILEGED_ACCOUNT_ACTIVITY",
                        username=username,
                        source_ip=", ".join(sorted({e.ip_address for e in p_events})),
                        timestamp=self._time_span(p_events),
                        event_count=len(p_events),
                        supporting_evidence=self._format_evidence(p_events),
                        evidence_events=p_events,
                        reason=(
                            f"Privileged/sensitive activity detected for '{username}' "
                            f"(sensitive actions={len(sensitive_hits)}, failures={len(failed_hits)}). "
                            f"Verify against authorized change tickets."
                        ),
                        metadata={
                            "sensitive_actions": sorted({e.event_type for e in sensitive_hits}),
                            "has_failures": bool(failed_hits),
                        },
                    )
                )

        # 7. Repeated Access-Denied Events
        for ip_addr, denied_list in sorted(denied_by_ip.items()):
            if len(denied_list) >= self.config.access_denied_threshold:
                users = sorted({e.username for e in denied_list})
                alerts.append(
                    SecurityAlert(
                        alert_id=next_id(),
                        event_category="REPEATED_ACCESS_DENIED",
                        username=", ".join(users),
                        source_ip=ip_addr,
                        timestamp=self._time_span(denied_list),
                        event_count=len(denied_list),
                        supporting_evidence=self._format_evidence(denied_list),
                        evidence_events=denied_list,
                        reason=(
                            f"Detected {len(denied_list)} ACCESS_DENIED events from IP {ip_addr} "
                            f"involving user(s) {', '.join(users)}. May indicate unauthorized probing "
                            f"or misconfigured permissions."
                        ),
                    )
                )

        # 8. Abnormal Event Frequency
        freq_delta = timedelta(minutes=self.config.abnormal_freq_window_minutes)
        for ip_addr, ip_events in sorted(events_by_ip.items()):
            i = 0
            while i < len(ip_events):
                j = i
                while j < len(ip_events) and (ip_events[j].timestamp - ip_events[i].timestamp) <= freq_delta:
                    j += 1
                burst = ip_events[i:j]
                if len(burst) >= self.config.abnormal_freq_threshold:
                    users = sorted({e.username for e in burst})
                    alerts.append(
                        SecurityAlert(
                            alert_id=next_id(),
                            event_category="ABNORMAL_EVENT_FREQUENCY",
                            username=", ".join(users),
                            source_ip=ip_addr,
                            timestamp=self._time_span(burst),
                            event_count=len(burst),
                            supporting_evidence=self._format_evidence(burst),
                            evidence_events=burst,
                            reason=(
                                f"Abnormal burst of {len(burst)} events from IP {ip_addr} within "
                                f"{self.config.abnormal_freq_window_minutes} minutes "
                                f"(threshold={self.config.abnormal_freq_threshold}). Requires investigation."
                            ),
                        )
                    )
                    i = j
                else:
                    i += 1

        return alerts

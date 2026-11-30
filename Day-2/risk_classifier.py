"""
Day-2 Module 2: Evidence-Based Risk Classifier
Classifies detected SecurityAlerts into LOW, MEDIUM, HIGH, or CRITICAL
using configurable scoring rules and strict evidence gates.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from detection_engine import SecurityAlert


@dataclass
class RiskConfig:
    """Configurable numeric cutoffs for severity levels."""

    medium_cutoff: int = 30
    high_cutoff: int = 55
    critical_cutoff: int = 80


BASE_CATEGORY_SCORES: Dict[str, int] = {
    "REPEATED_FAILED_LOGINS": 25,
    "SUCCESS_AFTER_FAILED_LOGINS": 50,
    "SUSPICIOUS_SOURCE_IP": 40,
    "UNUSUAL_LOGIN_ACTIVITY": 30,
    "INACTIVE_ACCOUNT_ACTIVITY": 55,
    "PRIVILEGED_ACCOUNT_ACTIVITY": 45,
    "REPEATED_ACCESS_DENIED": 35,
    "ABNORMAL_EVENT_FREQUENCY": 35,
}


class RiskClassifier:
    """Assigns transparent, evidence-based risk levels (LOW, MEDIUM, HIGH, CRITICAL)."""

    def __init__(self, config: Optional[RiskConfig] = None) -> None:
        self.config = config or RiskConfig()

    def classify_alert(self, alert: SecurityAlert) -> SecurityAlert:
        """Compute score and assign severity + explanation to a single SecurityAlert."""
        base = BASE_CATEGORY_SCORES.get(alert.event_category, 25)
        reasons: List[Tuple[str, int]] = [(f"Base risk for {alert.event_category}", base)]
        score = base

        # Event volume bonus
        if alert.event_count >= 5:
            vol_bonus = min((alert.event_count - 3) * 5, 20)
            score += vol_bonus
            reasons.append((f"High event volume ({alert.event_count} events)", vol_bonus))

        meta = alert.metadata or {}

        # Contextual evidence multipliers
        if meta.get("privileged_user"):
            score += 12
            reasons.append(("Privileged/service account involved", 12))

        if meta.get("ip_changed"):
            score += 15
            reasons.append(("Successful login from different IP than prior failures", 15))

        if meta.get("sensitive_actions"):
            actions = ", ".join(str(a) for a in meta["sensitive_actions"])
            score += 22
            reasons.append((f"Sensitive security action(s): {actions}", 22))

        if meta.get("has_failures") and alert.event_category == "PRIVILEGED_ACCOUNT_ACTIVITY":
            score += 12
            reasons.append(("Privileged sensitive action accompanied by failed logins", 12))

        if meta.get("has_success") and alert.event_category == "INACTIVE_ACCOUNT_ACTIVITY":
            score += 25
            reasons.append(("Inactive/disabled account recorded a SUCCESS event", 25))

        score = min(score, 100)

        # Guardrail: Never assign CRITICAL without strong corroborating evidence
        strong_critical_evidence = bool(
            (alert.event_category == "SUCCESS_AFTER_FAILED_LOGINS" and (meta.get("prior_failures", 0) >= 3 or meta.get("privileged_user")))
            or (alert.event_category == "INACTIVE_ACCOUNT_ACTIVITY" and meta.get("has_success"))
            or (alert.event_category == "PRIVILEGED_ACCOUNT_ACTIVITY" and meta.get("sensitive_actions") and meta.get("has_failures"))
        )

        if score >= self.config.critical_cutoff and strong_critical_evidence:
            severity = "CRITICAL"
        elif score >= self.config.high_cutoff or (score >= self.config.critical_cutoff and not strong_critical_evidence):
            severity = "HIGH"
        elif score >= self.config.medium_cutoff:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        breakdown = "; ".join(f"{label} (+{pts})" for label, pts in reasons)
        cap_note = (
            " [Capped at HIGH because CRITICAL requires corroborating post-failure/inactive success or privileged escalation evidence]"
            if score >= self.config.critical_cutoff and not strong_critical_evidence
            else ""
        )

        alert.risk_score = score
        alert.severity = severity
        alert.severity_reason = f"Assigned {severity} (Score {score}/100): {breakdown}.{cap_note}"
        return alert

    def classify_all(self, alerts: List[SecurityAlert]) -> List[SecurityAlert]:
        """Classify a list of alerts and sort by severity descending."""
        order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        for alert in alerts:
            self.classify_alert(alert)
        alerts.sort(key=lambda a: (-order.get(a.severity, 0), -a.risk_score, a.alert_id))
        return alerts

"""
Day-5 Prompt Engineering Templates & Evidence Context Builder
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026

Designs structured, evidence-grounded prompts for defensive incident analysis
and interactive security Q&A. Explicitly forbids fabricating log records and
requires separating observed facts from analytical interpretations.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List


INCIDENT_SYSTEM_PROMPT = """You are a senior defensive cybersecurity analyst assisting a Security Operations Center (SOC).

STRICT EVIDENCE & SAFETY RULES:
1. Base EVERY statement strictly on the provided structured JSON log findings and metrics.
2. NEVER invent timestamps, IP addresses, usernames, event IDs, or attack outcomes that do not appear in the input.
3. Explicitly separate OBSERVED FACTS (directly recorded in logs) from POSSIBLE EXPLANATIONS (analytical hypotheses).
4. NEVER claim that suspicious activity proves a confirmed compromise or successful breach; treat findings as risk indicators requiring human verification.
5. Provide strictly defensive, non-destructive recommendations (no offensive actions, no automatic IP blocking or account disabling without human approval).
6. Respond ONLY with valid JSON matching the exact schema requested."""


INCIDENT_USER_PROMPT_TEMPLATE = """Analyze the following structured security log correlation results and return a JSON object with these exact keys:
- "incident_title": concise descriptive title (string)
- "executive_summary": 2-4 sentence summary citing key counts and overall risk (string)
- "supporting_evidence": list of specific evidence strings citing Event IDs, timestamps, usernames, IPs, and rule IDs
- "observed_facts": list of strictly factual statements directly observed in the data
- "possible_explanations": list of plausible defensive AND benign explanations (e.g., credential guessing vs. user typo/misconfigured script)
- "risk_assessment": explanation of why the assigned severity levels are warranted based on evidence (string)
- "defensive_recommendations": list of actionable, human-verified defensive next steps
- "investigation_limitations": list of gaps/limitations in the available log evidence

STRUCTURED EVIDENCE PAYLOAD:
{evidence_json}
"""


QA_SYSTEM_PROMPT = """You are a defensive cybersecurity assistant answering an analyst's question about analysed authentication logs.

RULES:
1. Cite only observed Event IDs, Finding IDs, usernames, IPs, timestamps, and metrics present in the evidence JSON.
2. Clearly distinguish Observed Facts from Possible Interpretations.
3. If the evidence does not contain enough information to answer, state that limitation honestly instead of guessing.
4. Keep recommendations defensive and human-in-the-loop."""


QA_USER_PROMPT_TEMPLATE = """Evidence Summary:
{evidence_json}

Analyst Question:
{question}

Provide a clear, structured, evidence-grounded answer."""


def build_sanitized_evidence_payload(
    analysis_result: Any,
    redact_ips: bool = False,
    redact_usernames: bool = False,
    max_findings: int = 15,
) -> Dict[str, Any]:
    """
    Convert Day4AnalysisResult into a compact JSON-serializable summary for AI prompts.
    Supports optional pseudonymization of usernames and IP addresses prior to external API calls.
    """
    user_map: Dict[str, str] = {}
    ip_map: Dict[str, str] = {}

    def _mask_user(name: str) -> str:
        if not redact_usernames:
            return name
        if name not in user_map:
            user_map[name] = f"USER_{len(user_map) + 1:02d}"
        return user_map[name]

    def _mask_ip(ip: str) -> str:
        if not redact_ips:
            return ip
        if ip not in ip_map:
            ip_map[ip] = f"IP_{len(ip_map) + 1:02d}"
        return ip_map[ip]

    findings_payload: List[Dict[str, Any]] = []
    for f in analysis_result.findings[:max_findings]:
        findings_payload.append(
            {
                "finding_id": f.finding_id,
                "primary_event_id": f.primary_event_id,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "affected_usernames": [_mask_user(u) for u in f.affected_usernames],
                "source_ips": [_mask_ip(ip) for ip in f.source_ips],
                "window_start": f.window_start.strftime("%Y-%m-%d %H:%M:%S"),
                "window_end": f.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                "event_ids": [e.event_id for e in f.events],
                "severity_rationale": f.severity_rationale,
            }
        )

    clusters_payload: List[Dict[str, Any]] = []
    for c in analysis_result.incident_clusters[:10]:
        clusters_payload.append(
            {
                "cluster_id": c.cluster_id,
                "title": c.title if not redact_usernames else f"Correlated Incident {c.cluster_id}",
                "severity": c.severity,
                "risk_score": c.risk_score,
                "rule_ids": c.rule_ids,
                "finding_ids": c.finding_ids,
                "affected_usernames": [_mask_user(u) for u in c.affected_usernames],
                "source_ips": [_mask_ip(ip) for ip in c.source_ips],
                "window_start": c.window_start.strftime("%Y-%m-%d %H:%M:%S"),
                "window_end": c.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                "event_count": len(c.timeline_events),
            }
        )

    return {
        "source_files": analysis_result.source_files,
        "metrics": {
            "total_events_processed": analysis_result.total_events_processed,
            "successful_login_count": analysis_result.successful_login_count,
            "failed_login_count": analysis_result.failed_login_count,
            "isolated_failed_login_count": analysis_result.isolated_failed_login_count,
            "correlated_event_count": analysis_result.correlated_event_count,
            "suspicious_finding_count": analysis_result.suspicious_finding_count,
            "high_risk_alert_count": analysis_result.high_risk_alert_count,
            "overall_risk_level": analysis_result.overall_risk_level,
        },
        "affected_usernames": [_mask_user(u) for u in analysis_result.affected_usernames],
        "source_ips": [_mask_ip(ip) for ip in analysis_result.source_ips],
        "findings": findings_payload,
        "incident_clusters": clusters_payload,
    }


def format_incident_prompt(evidence_payload: Dict[str, Any]) -> str:
    """Format the structured incident analysis prompt."""
    return INCIDENT_USER_PROMPT_TEMPLATE.format(
        evidence_json=json.dumps(evidence_payload, indent=2)
    )


def format_qa_prompt(evidence_payload: Dict[str, Any], question: str) -> str:
    """Format the analyst Q&A prompt."""
    return QA_USER_PROMPT_TEMPLATE.format(
        evidence_json=json.dumps(evidence_payload, indent=2),
        question=question.strip(),
    )

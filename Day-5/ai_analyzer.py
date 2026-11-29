"""
Day-5 AI-Powered Security Investigation Agent
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026

Features:
- Accepts structured Day-4 correlation findings (Day4AnalysisResult).
- Optional OpenAI-compatible LLM integration loaded from environment variables (.env).
- Strict user consent guard: never uploads private log summaries without consent.
- Transparent fallback: when no API key is configured, consent is not granted, or
  the LLM service is unavailable, uses a local deterministic investigation engine
  and clearly labels the output as rule-based fallback (never pretending it is AI).
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure Day-4 and Day-5 modules can be imported cleanly via relative paths
DAY5_DIR = Path(__file__).resolve().parent
DAY4_DIR = DAY5_DIR.parent / "Day-4"
for _p in (str(DAY5_DIR), str(DAY4_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from event_correlator import Day4AnalysisResult, SEVERITY_ORDER  # noqa: E402
from prompts import (  # noqa: E402
    INCIDENT_SYSTEM_PROMPT,
    QA_SYSTEM_PROMPT,
    build_sanitized_evidence_payload,
    format_incident_prompt,
    format_qa_prompt,
)

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - optional dependency safety
    load_dotenv = None

try:
    from openai import OpenAI
except ImportError:  # pragma: no cover - optional dependency safety
    OpenAI = None


# ---------------------------------------------------------------------------
# 1. Structured Investigation Output Models
# ---------------------------------------------------------------------------

@dataclass
class AIInvestigationReport:
    """Structured incident investigation report produced by Day-5 agent."""

    incident_title: str
    executive_summary: str
    supporting_evidence: List[str]
    observed_facts: List[str]
    possible_explanations: List[str]
    risk_assessment: str
    defensive_recommendations: List[str]
    investigation_limitations: List[str]
    analysis_mode: str  # Explicitly distinguishes Live LLM vs Local Rule-Based Fallback
    consent_status: str
    api_notice: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityQAResponse:
    """Structured answer to an analyst's interactive security question."""

    question: str
    answer: str
    cited_evidence: List[str]
    analysis_mode: str
    limitations: str


# ---------------------------------------------------------------------------
# 2. Environment Configuration Helper (Never Exposes Secrets)
# ---------------------------------------------------------------------------

def load_ai_environment() -> None:
    """Load optional .env from Day-5 or repository root without logging keys."""
    if load_dotenv is None:
        return
    for candidate in (DAY5_DIR / ".env", DAY5_DIR.parent / ".env"):
        if candidate.exists():
            load_dotenv(dotenv_path=candidate, override=False)


def get_llm_status() -> Dict[str, Any]:
    """Return non-sensitive readiness status for LLM API integration."""
    load_ai_environment()
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    base_url = os.getenv("OPENAI_BASE_URL", "").strip()
    model = os.getenv("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
    return {
        "sdk_installed": OpenAI is not None,
        "api_key_configured": bool(api_key),
        "base_url_configured": bool(base_url),
        "model": model,
    }


# ---------------------------------------------------------------------------
# 3. AI Investigation Agent (Live LLM + Transparent Local Fallback)
# ---------------------------------------------------------------------------

class AISecurityInvestigationAgent:
    """
    Investigates Day-4 correlated findings using an optional consented LLM API,
    with a transparent local rule-based investigation fallback when offline.
    """

    MODE_LIVE_LLM = "AI-Assisted Analysis (Live LLM API)"
    MODE_LOCAL_FALLBACK = "Local Rule-Based Fallback (No External AI API Used)"

    def __init__(self, timeout_seconds: float = 25.0) -> None:
        load_ai_environment()
        self.timeout_seconds = timeout_seconds

    def _create_client(self):
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key or OpenAI is None:
            return None
        base_url = os.getenv("OPENAI_BASE_URL", "").strip() or None
        return OpenAI(api_key=api_key, base_url=base_url, timeout=self.timeout_seconds)

    def investigate(
        self,
        analysis_result: Day4AnalysisResult,
        allow_external_ai: bool = False,
        redact_ips: bool = True,
        redact_usernames: bool = False,
    ) -> AIInvestigationReport:
        """
        Produce a structured investigation report from Day-4 findings.
        External LLM calls occur ONLY when `allow_external_ai=True`, an API key is
        configured, and the OpenAI-compatible client succeeds.
        """
        status = get_llm_status()
        if not allow_external_ai:
            return self._local_fallback_investigation(
                analysis_result,
                consent_status="External AI upload NOT enabled (user kept analysis local).",
                api_notice="Running in offline mode because external AI consent was not enabled.",
            )

        if not status["sdk_installed"]:
            return self._local_fallback_investigation(
                analysis_result,
                consent_status="User consented, but 'openai' Python package is not installed.",
                api_notice="Fallback active: install 'openai' package to enable live LLM calls.",
            )

        if not status["api_key_configured"]:
            return self._local_fallback_investigation(
                analysis_result,
                consent_status="User consented, but OPENAI_API_KEY is not configured.",
                api_notice="Fallback active: no API key configured in environment or .env.",
            )

        evidence_payload = build_sanitized_evidence_payload(
            analysis_result,
            redact_ips=redact_ips,
            redact_usernames=redact_usernames,
        )
        prompt = format_incident_prompt(evidence_payload)

        try:
            client = self._create_client()
            if client is None:
                raise RuntimeError("LLM client could not be initialized.")

            response = client.chat.completions.create(
                model=status["model"],
                temperature=0.2,
                messages=[
                    {"role": "system", "content": INCIDENT_SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
            )
            raw_text = (response.choices[0].message.content or "").strip()
            parsed = self._extract_json_object(raw_text)

            return AIInvestigationReport(
                incident_title=str(parsed.get("incident_title", "Security Log Investigation Summary")),
                executive_summary=str(parsed.get("executive_summary", "")),
                supporting_evidence=[str(x) for x in parsed.get("supporting_evidence", [])],
                observed_facts=[str(x) for x in parsed.get("observed_facts", [])],
                possible_explanations=[str(x) for x in parsed.get("possible_explanations", [])],
                risk_assessment=str(parsed.get("risk_assessment", "")),
                defensive_recommendations=[str(x) for x in parsed.get("defensive_recommendations", [])],
                investigation_limitations=[str(x) for x in parsed.get("investigation_limitations", [])],
                analysis_mode=f"{self.MODE_LIVE_LLM} ({status['model']})",
                consent_status=(
                    f"User explicitly consented (redact_ips={redact_ips}, redact_usernames={redact_usernames})."
                ),
                api_notice="Live LLM synthesis completed; verify all interpretations against observed evidence.",
            )
        except Exception as exc:
            return self._local_fallback_investigation(
                analysis_result,
                consent_status="User consented, but external LLM API call failed.",
                api_notice=f"LLM API unavailable ({type(exc).__name__}); safely reverted to local rule-based fallback.",
            )

    def answer_security_question(
        self,
        question: str,
        analysis_result: Day4AnalysisResult,
        allow_external_ai: bool = False,
        redact_ips: bool = True,
        redact_usernames: bool = False,
    ) -> SecurityQAResponse:
        """Answer an analyst's question strictly from Day-4 evidence (LLM or local fallback)."""
        cleaned_q = (question or "").strip()
        if not cleaned_q:
            return SecurityQAResponse(
                question="",
                answer="Please enter a security investigation question about the analysed logs.",
                cited_evidence=[],
                analysis_mode=self.MODE_LOCAL_FALLBACK,
                limitations="No question was provided.",
            )

        status = get_llm_status()
        if allow_external_ai and status["sdk_installed"] and status["api_key_configured"]:
            evidence_payload = build_sanitized_evidence_payload(
                analysis_result,
                redact_ips=redact_ips,
                redact_usernames=redact_usernames,
            )
            prompt = format_qa_prompt(evidence_payload, cleaned_q)
            try:
                client = self._create_client()
                if client is None:
                    raise RuntimeError("LLM client unavailable.")
                resp = client.chat.completions.create(
                    model=status["model"],
                    temperature=0.2,
                    messages=[
                        {"role": "system", "content": QA_SYSTEM_PROMPT},
                        {"role": "user", "content": prompt},
                    ],
                )
                answer_text = (resp.choices[0].message.content or "").strip()
                cited = [
                    f"{f.finding_id} ({f.rule_id}, {f.severity})"
                    for f in analysis_result.findings[:5]
                ]
                return SecurityQAResponse(
                    question=cleaned_q,
                    answer=answer_text,
                    cited_evidence=cited,
                    analysis_mode=f"{self.MODE_LIVE_LLM} ({status['model']})",
                    limitations="AI answer is scoped strictly to the uploaded log summary and requires analyst verification.",
                )
            except Exception as exc:
                fallback = self._local_qa_fallback(cleaned_q, analysis_result)
                fallback.limitations = (
                    f"External LLM unavailable ({type(exc).__name__}); answered using local deterministic fallback. "
                    + fallback.limitations
                )
                return fallback

        return self._local_qa_fallback(cleaned_q, analysis_result)

    # -----------------------------------------------------------------------
    # 4. Local Deterministic Fallbacks (Transparently Labeled)
    # -----------------------------------------------------------------------

    def _local_fallback_investigation(
        self,
        result: Day4AnalysisResult,
        consent_status: str,
        api_notice: str,
    ) -> AIInvestigationReport:
        if result.total_events_processed == 0:
            return AIInvestigationReport(
                incident_title="No Log Events Available for Investigation",
                executive_summary="Zero valid log records were available after parsing.",
                supporting_evidence=[],
                observed_facts=["0 valid authentication records processed."],
                possible_explanations=["Empty CSV file or all rows failed structural validation."],
                risk_assessment="LOW (no valid events to evaluate).",
                defensive_recommendations=["Verify log export pipeline and re-upload valid CSV logs."],
                investigation_limitations=["No log records were available for analysis."],
                analysis_mode=self.MODE_LOCAL_FALLBACK,
                consent_status=consent_status,
                api_notice=api_notice,
            )

        if not result.findings:
            return AIInvestigationReport(
                incident_title="Routine Authentication Activity - No Suspicious Patterns Flagged",
                executive_summary=(
                    f"Examined {result.total_events_processed} event(s) across {len(result.source_files)} file(s): "
                    f"{result.successful_login_count} successful and {result.failed_login_count} failed. "
                    f"No rules crossed suspicious thresholds ({result.isolated_failed_login_count} isolated failure(s) "
                    f"were treated as normal user mistakes)."
                ),
                supporting_evidence=[
                    f"Processed {result.total_events_processed} events from {', '.join(result.source_files)}."
                ],
                observed_facts=[
                    f"Total events: {result.total_events_processed} (SUCCESS={result.successful_login_count}, FAILED={result.failed_login_count}).",
                    "Zero findings triggered RULE-001 through RULE-005.",
                ],
                possible_explanations=[
                    "Observed authentication failures remained within normal human typo expectations."
                ],
                risk_assessment="Overall Risk: LOW. No multi-attempt bursts or anomalous sequences detected.",
                defensive_recommendations=[
                    "Maintain multi-factor authentication (MFA) and periodic log reviews.",
                    "Correlate with endpoint or firewall logs if external alerts exist.",
                ],
                investigation_limitations=[
                    "Local rule-based fallback only; no external threat intelligence or LLM synthesis performed."
                ],
                analysis_mode=self.MODE_LOCAL_FALLBACK,
                consent_status=consent_status,
                api_notice=api_notice,
            )

        top_cluster = result.incident_clusters[0] if result.incident_clusters else None
        title = (
            f"[{result.overall_risk_level}] {top_cluster.title}"
            if top_cluster
            else f"[{result.overall_risk_level}] Authentication Anomaly Investigation"
        )

        exec_summary = (
            f"Correlated {result.total_events_processed} event(s) across {', '.join(result.source_files)} "
            f"({result.successful_login_count} successful, {result.failed_login_count} failed). "
            f"Identified {result.suspicious_finding_count} suspicious finding(s) grouped into "
            f"{len(result.incident_clusters)} incident cluster(s), including {result.high_risk_alert_count} "
            f"HIGH/CRITICAL alert(s). {result.isolated_failed_login_count} isolated failure(s) were excluded "
            f"as likely normal user typos. These indicators require human analyst verification and do not "
            f"alone prove confirmed compromise."
        )

        supporting_evidence: List[str] = []
        observed_facts: List[str] = []
        possible_explanations: List[str] = []
        recommendations: List[str] = []
        seen_recs = set()

        for f in result.findings[:8]:
            supporting_evidence.append(
                f"{f.finding_id} [{f.severity}, score {f.risk_score}/100] ({f.rule_id}): "
                f"{f.observed_evidence}"
            )
            observed_facts.append(
                f"[{f.finding_id}] {f.rule_name} for user(s) {', '.join(f.affected_usernames)} "
                f"from IP(s) {', '.join(f.source_ips)} ({len(f.events)} event(s))."
            )
            possible_explanations.append(f"[{f.finding_id}] {f.interpretation}")
            for rec in f.recommendations:
                if rec not in seen_recs:
                    seen_recs.add(rec)
                    recommendations.append(rec)

        recommendations.append(
            "Confirm legitimacy with account owners and change-management records before taking containment actions."
        )

        top_findings_str = ", ".join(
            f"{f.finding_id}={f.severity}({f.risk_score})" for f in result.findings[:4]
        )
        risk_assessment = (
            f"Overall Risk Level is {result.overall_risk_level}. Highest-priority findings: {top_findings_str}. "
            f"Elevated scores reflect combinations of repeated failure bursts, post-failure successes, "
            f"privileged account involvement, multi-user spraying, or sensitive post-failure actions."
        )

        limitations = [
            "Generated by the local rule-based fallback engine (not an external LLM).",
            "Authentication logs alone cannot verify user intent, device health, or post-login payload actions.",
            "Suspicious correlations represent triage priorities, not confirmed breaches.",
        ]

        return AIInvestigationReport(
            incident_title=title,
            executive_summary=exec_summary,
            supporting_evidence=supporting_evidence,
            observed_facts=observed_facts,
            possible_explanations=possible_explanations,
            risk_assessment=risk_assessment,
            defensive_recommendations=recommendations,
            investigation_limitations=limitations,
            analysis_mode=self.MODE_LOCAL_FALLBACK,
            consent_status=consent_status,
            api_notice=api_notice,
        )

    def _local_qa_fallback(self, question: str, result: Day4AnalysisResult) -> SecurityQAResponse:
        q = question.lower()
        cited: List[str] = []

        if not result.all_events:
            return SecurityQAResponse(
                question=question,
                answer="No valid log events have been analysed yet, so there is no evidence to query.",
                cited_evidence=[],
                analysis_mode=self.MODE_LOCAL_FALLBACK,
                limitations="Empty dataset.",
            )

        if any(k in q for k in ("most suspicious", "top", "critical", "worst", "priority")):
            if not result.findings:
                answer = "No suspicious findings were triggered in the analysed dataset."
            else:
                top = result.findings[:3]
                bullets = []
                for f in top:
                    cited.append(f"{f.finding_id} ({f.rule_id}, {f.severity}, {f.risk_score}/100)")
                    bullets.append(
                        f"- {f.finding_id} [{f.severity}, {f.risk_score}/100]: {f.rule_name} "
                        f"involving {', '.join(f.affected_usernames)} from {', '.join(f.source_ips)}."
                    )
                answer = (
                    "Observed Fact - Top suspicious findings ranked by risk score:\n"
                    + "\n".join(bullets)
                    + "\n\nInterpretation: Prioritize CRITICAL/HIGH items involving post-failure successes or sensitive events for immediate user verification."
                )
        elif any(k in q for k in ("account", "user", "who")):
            if not result.affected_usernames:
                answer = "No user accounts were flagged by suspicious detection rules."
            else:
                user_lines = []
                for user in result.affected_usernames:
                    user_findings = [f for f in result.findings if user in f.affected_usernames]
                    top_sev = max(user_findings, key=lambda x: SEVERITY_ORDER[x.severity]).severity
                    rules = sorted({f.rule_id for f in user_findings})
                    cited.extend(f"{f.finding_id} ({user})" for f in user_findings)
                    user_lines.append(
                        f"- {user}: highest severity [{top_sev}], rules={', '.join(rules)} ({len(user_findings)} finding(s))"
                    )
                answer = (
                    "Observed Fact - Accounts requiring investigation:\n"
                    + "\n".join(user_lines)
                    + "\n\nInterpretation: Privileged/service accounts and accounts with post-failure successes should be verified with their owners first."
                )
        elif any(k in q for k in ("high risk", "why", "severity", "score", "critical")):
            high_items = [f for f in result.findings if f.severity in {"HIGH", "CRITICAL"}] or result.findings[:2]
            if not high_items:
                answer = "No findings reached MEDIUM, HIGH, or CRITICAL severity in this dataset."
            else:
                parts = []
                for f in high_items[:3]:
                    cited.append(f"{f.finding_id} ({f.severity}, {f.risk_score}/100)")
                    parts.append(f"- {f.finding_id} ({f.rule_id}): {f.severity_rationale}")
                answer = "Observed Fact - Risk scoring breakdown:\n" + "\n".join(parts)
        elif any(k in q for k in ("recommend", "defensive", "step", "mitigat", "prevent", "action")):
            recs: List[str] = []
            seen = set()
            for f in result.findings:
                cited.append(f.finding_id)
                for r in f.recommendations:
                    if r not in seen:
                        seen.add(r)
                        recs.append(f"- {r}")
            if not recs:
                recs = ["- Continue enforcing MFA and baseline authentication monitoring."]
            answer = (
                "Recommended Defensive Steps (Human-in-the-Loop):\n"
                + "\n".join(recs[:8])
                + "\n\nNote: Avoid automatic IP blocking or account disabling until a human analyst confirms unauthorized activity."
            )
        else:
            # General authentication summary
            cited = [f"{f.finding_id} ({f.rule_id})" for f in result.findings[:5]]
            answer = (
                f"Observed Fact - Authentication Summary:\n"
                f"- Files analysed: {', '.join(result.source_files)}\n"
                f"- Total events: {result.total_events_processed} "
                f"(Successful: {result.successful_login_count}, Failed: {result.failed_login_count}, "
                f"Isolated normal failures: {result.isolated_failed_login_count})\n"
                f"- Correlated suspicious findings: {result.suspicious_finding_count} across "
                f"{len(result.incident_clusters)} incident cluster(s); Overall Risk: {result.overall_risk_level}\n"
                f"- Affected users: {', '.join(result.affected_usernames) if result.affected_usernames else 'None'}\n"
                f"- Relevant source IPs: {', '.join(result.source_ips) if result.source_ips else 'None'}"
            )

        return SecurityQAResponse(
            question=question,
            answer=answer,
            cited_evidence=sorted(set(cited)),
            analysis_mode=self.MODE_LOCAL_FALLBACK,
            limitations="Answered via local deterministic evidence engine (no external LLM API used).",
        )

    @staticmethod
    def _extract_json_object(raw_text: str) -> Dict[str, Any]:
        """Parse JSON even if wrapped in markdown code fences."""
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            cleaned = "\n".join(lines).strip()
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
        return json.loads(cleaned)

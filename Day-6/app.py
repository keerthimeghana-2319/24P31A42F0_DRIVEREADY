"""
Day-6 Interactive SOC Dashboard (Streamlit)
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026

Integrates:
- Day-1: Core log validation and deterministic detection engine
- Day-4: Multi-file log ingestion, correlation timelines, and JSON rule config
- Day-5: AI investigation agent (with opt-in consent & transparent offline fallback)
- Day-6: Interactive SOC visualizations, findings table, Q&A panel, and report exports
"""

from __future__ import annotations

import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

import streamlit as st

DAY6_DIR = Path(__file__).resolve().parent
DAY5_DIR = DAY6_DIR.parent / "Day-5"
DAY4_DIR = DAY6_DIR.parent / "Day-4"
DAY1_DIR = DAY6_DIR.parent / "Day-1"

for _path in (str(DAY6_DIR), str(DAY5_DIR), str(DAY4_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from ai_analyzer import AISecurityInvestigationAgent, get_llm_status  # noqa: E402
from event_correlator import (  # noqa: E402
    Day4AnalysisResult,
    LogFileValidationError,
    analyze_log_files,
    analyze_uploaded_streams,
    load_detection_rules,
)
from report_generator import (  # noqa: E402
    generate_findings_csv,
    generate_markdown_report,
    generate_pdf_report,
    is_pdf_supported,
    save_report_to_reports_dir,
)


st.set_page_config(
    page_title="AI Security Log Analyzer Agent | SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
)


def _init_session_state() -> None:
    defaults = {
        "analysis_result": None,
        "investigation_report": None,
        "qa_history": [],
        "last_error": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _run_pipeline(
    source_mode: str,
    sample_choice: str,
    uploaded_files,
    threshold: int,
    window: int,
    allow_external_ai: bool,
    redact_ips: bool,
    redact_usernames: bool,
) -> None:
    st.session_state.last_error = None
    st.session_state.qa_history = []

    try:
        if source_mode == "Sample Dataset":
            day4_sample = DAY4_DIR / "sample_logs.csv"
            day1_sample = DAY1_DIR / "sample_logs.csv"
            if sample_choice == "Day-4 Synthetic Logs (VPN & Portal)":
                selected_paths = [day4_sample]
            elif sample_choice == "Day-1 Synthetic Logs (Auth Baseline)":
                selected_paths = [day1_sample]
            else:
                selected_paths = [p for p in (day1_sample, day4_sample) if p.exists()]

            result = analyze_log_files(
                file_paths=selected_paths,
                threshold_override=threshold,
                window_override=window,
            )
        else:
            if not uploaded_files:
                st.session_state.last_error = "Please upload at least one .csv log file before clicking Analyze Logs."
                return
            streams: List[Tuple[str, str]] = []
            for up in uploaded_files:
                raw_bytes = up.getvalue()
                if not raw_bytes:
                    st.session_state.last_error = f"Uploaded file '{up.name}' is empty."
                    return
                try:
                    decoded = raw_bytes.decode("utf-8-sig")
                except UnicodeDecodeError:
                    decoded = raw_bytes.decode("latin-1", errors="replace")
                streams.append((up.name, decoded))

            result = analyze_uploaded_streams(
                named_streams=streams,
                threshold_override=threshold,
                window_override=window,
            )

        agent = AISecurityInvestigationAgent()
        investigation = agent.investigate(
            result,
            allow_external_ai=allow_external_ai,
            redact_ips=redact_ips,
            redact_usernames=redact_usernames,
        )
        st.session_state.analysis_result = result
        st.session_state.investigation_report = investigation
    except (LogFileValidationError, FileNotFoundError, ValueError) as exc:
        st.session_state.analysis_result = None
        st.session_state.investigation_report = None
        st.session_state.last_error = str(exc)
    except Exception as exc:
        st.session_state.analysis_result = None
        st.session_state.investigation_report = None
        st.session_state.last_error = f"Unexpected error during log analysis: {exc}"


def _floor_5min(dt: datetime) -> str:
    floored_min = (dt.minute // 5) * 5
    return dt.replace(minute=floored_min, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M")


def main() -> None:
    _init_session_state()

    st.title("AI Security Log Analyzer Agent — Interactive SOC Dashboard")
    st.caption(
        "Aditya University | Drive Ready AI Agents – One Person Company (OPC) Initiative 2026 | "
        "Defensive Log Correlation, Risk Classification & AI-Assisted Investigation"
    )

    default_rules = load_detection_rules()
    llm_status = get_llm_status()

    # -----------------------------------------------------------------------
    # Sidebar: Ingestion, Rule Thresholds, AI Consent & Table Filters
    # -----------------------------------------------------------------------
    with st.sidebar:
        st.header("1. Log Ingestion")
        source_mode = st.radio(
            "Select Log Source",
            options=["Sample Dataset", "Upload CSV Log File(s)"],
            index=0,
        )

        sample_choice = "Combined Day-1 + Day-4 Synthetic Logs"
        uploaded_files = None
        if source_mode == "Sample Dataset":
            sample_choice = st.selectbox(
                "Choose Synthetic Dataset",
                options=[
                    "Combined Day-1 + Day-4 Synthetic Logs",
                    "Day-4 Synthetic Logs (VPN & Portal)",
                    "Day-1 Synthetic Logs (Auth Baseline)",
                ],
            )
        else:
            uploaded_files = st.file_uploader(
                "Upload CSV Security Logs",
                type=["csv"],
                accept_multiple_files=True,
                help="Required columns: timestamp, username, ip_address, event_type, status",
            )

        st.header("2. Detection Settings")
        threshold = st.slider(
            "Failed Login Threshold",
            min_value=2,
            max_value=10,
            value=default_rules.analyzer_config.failed_login_threshold,
        )
        window = st.slider(
            "Correlation Time Window (mins)",
            min_value=5,
            max_value=60,
            value=default_rules.analyzer_config.time_window_minutes,
        )

        st.header("3. AI Investigation Privacy")
        allow_external_ai = st.checkbox(
            "Enable External LLM Analysis (Explicit Consent)",
            value=False,
            help="When unchecked, analysis runs 100% locally via the rule-based fallback engine.",
        )
        redact_ips = st.checkbox("Redact IP Addresses before LLM call", value=True)
        redact_usernames = st.checkbox("Redact Usernames before LLM call", value=False)

        if llm_status["api_key_configured"] and llm_status["sdk_installed"]:
            st.caption(f"LLM API Status: Key configured (model `{llm_status['model']}`)")
        else:
            st.caption("LLM API Status: Not configured — Local Rule-Based Fallback active.")

        analyze_clicked = st.button("Analyze Logs", type="primary", width="stretch")

    if analyze_clicked:
        _run_pipeline(
            source_mode=source_mode,
            sample_choice=sample_choice,
            uploaded_files=uploaded_files,
            threshold=threshold,
            window=window,
            allow_external_ai=allow_external_ai,
            redact_ips=redact_ips,
            redact_usernames=redact_usernames,
        )

    if st.session_state.last_error:
        st.error(st.session_state.last_error)

    result: Day4AnalysisResult | None = st.session_state.analysis_result
    investigation = st.session_state.investigation_report

    if result is None or investigation is None:
        st.info(
            "Select a synthetic sample dataset or upload one or more CSV log files in the sidebar, "
            "then click **Analyze Logs** to launch the SOC investigation."
        )
        return

    if result.total_events_processed == 0:
        st.warning(
            "No valid log events remained after parsing. Please inspect the CSV file format and warnings below."
        )
        if result.warnings:
            st.table(
                [
                    {"File": src, "Row": w.row_number, "Issue": w.issue, "Value": w.raw_value}
                    for src, w in result.warnings
                ]
            )
        return

    # -----------------------------------------------------------------------
    # Sidebar Filters (Applied to Findings Table)
    # -----------------------------------------------------------------------
    with st.sidebar:
        st.header("4. Dashboard Filters")
        available_severities = [
            sev
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            if any(f.severity == sev for f in result.findings)
        ] or ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        selected_severities = st.multiselect(
            "Filter by Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=available_severities,
        )
        all_users_in_findings = sorted({u for f in result.findings for u in f.affected_usernames})
        selected_users = st.multiselect(
            "Filter by Username",
            options=all_users_in_findings,
            default=all_users_in_findings,
        )

    # -----------------------------------------------------------------------
    # Alert Banner & Top KPI Cards
    # -----------------------------------------------------------------------
    if result.overall_risk_level in {"CRITICAL", "HIGH"}:
        st.error(
            f"Overall Risk Posture: **{result.overall_risk_level}** — "
            f"{result.high_risk_alert_count} high/critical finding(s) require analyst verification."
        )
    elif result.suspicious_finding_count > 0:
        st.warning(
            f"Overall Risk Posture: **{result.overall_risk_level}** — "
            f"{result.suspicious_finding_count} suspicious finding(s) detected."
        )
    else:
        st.success(
            f"Overall Risk Posture: **LOW** — No suspicious patterns exceeded thresholds across "
            f"{result.total_events_processed} event(s)."
        )

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Events", result.total_events_processed)
    c2.metric("Successful Logins", result.successful_login_count)
    c3.metric("Failed Logins", result.failed_login_count)
    c4.metric("Suspicious Findings", result.suspicious_finding_count)
    c5.metric("High-Risk Alerts", result.high_risk_alert_count)

    if result.warnings:
        with st.expander(f"Data Quality Warnings ({len(result.warnings)})", expanded=False):
            st.table(
                [
                    {"File": src, "Row": w.row_number, "Issue": w.issue, "Raw Value": w.raw_value}
                    for src, w in result.warnings
                ]
            )

    # -----------------------------------------------------------------------
    # Security Visualizations (Native Vega-Lite Charts)
    # -----------------------------------------------------------------------
    st.subheader("Security Telemetry & Visualizations")
    col_left, col_mid, col_right = st.columns(3)

    with col_left:
        st.markdown("**Successful vs. Failed Logins**")
        status_counter = Counter(e.status for e in result.all_events)
        status_values = [{"Status": k, "Count": v} for k, v in status_counter.items()]
        st.vega_lite_chart(
            {"values": status_values},
            {
                "height": 230,
                "mark": {"type": "bar", "cornerRadiusTopLeft": 4, "cornerRadiusTopRight": 4},
                "encoding": {
                    "x": {"field": "Status", "type": "nominal", "sort": "-y"},
                    "y": {"field": "Count", "type": "quantitative"},
                    "color": {
                        "field": "Status",
                        "type": "nominal",
                        "scale": {"domain": ["SUCCESS", "FAILED"], "range": ["#16a34a", "#dc2626"]},
                        "legend": None,
                    },
                    "tooltip": [{"field": "Status"}, {"field": "Count"}],
                },
            },
            width="stretch",
        )

    with col_mid:
        st.markdown("**Security Event Distribution**")
        event_counter = Counter(e.event_type for e in result.all_events)
        event_values = [{"Event Type": k, "Count": v} for k, v in event_counter.most_common()]
        st.vega_lite_chart(
            {"values": event_values},
            {
                "height": 230,
                "mark": {
                    "type": "bar",
                    "cornerRadiusTopRight": 4,
                    "cornerRadiusBottomRight": 4,
                    "color": "#2563eb",
                },
                "encoding": {
                    "y": {"field": "Event Type", "type": "nominal", "sort": "-x"},
                    "x": {"field": "Count", "type": "quantitative"},
                    "tooltip": [{"field": "Event Type"}, {"field": "Count"}],
                },
            },
            width="stretch",
        )

    with col_right:
        st.markdown("**Risk Severity Distribution**")
        if result.findings:
            sev_counter = Counter(f.severity for f in result.findings)
            sev_values = [
                {"Severity": sev, "Findings": sev_counter.get(sev, 0)}
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            ]
            st.vega_lite_chart(
                {"values": sev_values},
                {
                    "height": 230,
                    "mark": {"type": "bar", "cornerRadiusTopLeft": 4, "cornerRadiusTopRight": 4},
                    "encoding": {
                        "x": {
                            "field": "Severity",
                            "type": "nominal",
                            "sort": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        },
                        "y": {"field": "Findings", "type": "quantitative"},
                        "color": {
                            "field": "Severity",
                            "type": "nominal",
                            "scale": {
                                "domain": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                                "range": ["#dc2626", "#ea580c", "#d97706", "#16a34a"],
                            },
                            "legend": None,
                        },
                        "tooltip": [{"field": "Severity"}, {"field": "Findings"}],
                    },
                },
                width="stretch",
            )
        else:
            st.info("No suspicious findings to chart.")

    st.markdown("**Authentication Event Timeline**")
    bucket_counts: Dict[Tuple[str, str], int] = Counter(
        (_floor_5min(e.timestamp), e.status) for e in result.all_events
    )
    timeline_values = [
        {"TimeBucket": bucket, "Status": status, "Events": count}
        for (bucket, status), count in sorted(bucket_counts.items())
    ]
    st.vega_lite_chart(
        {"values": timeline_values},
        {
            "height": 240,
            "mark": {"type": "line", "point": True},
            "encoding": {
                "x": {"field": "TimeBucket", "type": "temporal", "title": "Timestamp (5-min buckets)"},
                "y": {"field": "Events", "type": "quantitative", "title": "Event Count"},
                "color": {
                    "field": "Status",
                    "type": "nominal",
                    "scale": {"domain": ["SUCCESS", "FAILED"], "range": ["#16a34a", "#dc2626"]},
                },
                "tooltip": [
                    {"field": "TimeBucket", "type": "temporal"},
                    {"field": "Status"},
                    {"field": "Events"},
                ],
            },
        },
        width="stretch",
    )

    col_u, col_ip = st.columns(2)
    with col_u:
        st.markdown("**Suspicious Usernames Summary**")
        if result.affected_usernames:
            user_rows = []
            for uname in result.affected_usernames:
                u_findings = [f for f in result.findings if uname in f.affected_usernames]
                u_events = result.user_timelines.get(uname, [])
                user_rows.append(
                    {
                        "Username": uname,
                        "Flagged Findings": len(u_findings),
                        "Highest Severity": u_findings[0].severity if u_findings else "LOW",
                        "Total Failed": sum(1 for e in u_events if e.status == "FAILED"),
                        "Total Success": sum(1 for e in u_events if e.status == "SUCCESS"),
                    }
                )
            st.table(user_rows)
        else:
            st.info("No suspicious usernames flagged.")

    with col_ip:
        st.markdown("**Source IP Summary**")
        if result.source_ips:
            ip_rows = []
            for ip in result.source_ips:
                ip_findings = [f for f in result.findings if ip in f.source_ips]
                ip_events = result.ip_timelines.get(ip, [])
                ip_rows.append(
                    {
                        "Source IP": ip,
                        "Flagged Findings": len(ip_findings),
                        "Highest Severity": ip_findings[0].severity if ip_findings else "LOW",
                        "Failed Events": sum(1 for e in ip_events if e.status == "FAILED"),
                        "Targeted Users": len({e.username for e in ip_events}),
                    }
                )
            st.table(ip_rows)
        else:
            st.info("No suspicious source IPs flagged.")

    # -----------------------------------------------------------------------
    # Findings Table & Correlated Clusters
    # -----------------------------------------------------------------------
    st.subheader("Security Findings Table")
    filtered_findings = [
        f
        for f in result.findings
        if f.severity in selected_severities
        and (not selected_users or any(u in selected_users for u in f.affected_usernames))
    ]

    if not filtered_findings:
        st.info("No findings match the active severity/username filters.")
    else:
        findings_rows = [
            {
                "Event ID": f.primary_event_id,
                "Finding ID": f.finding_id,
                "Timestamp": f.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                "Username": ", ".join(f.affected_usernames),
                "Source IP": ", ".join(f.source_ips),
                "Event Description": f"{f.rule_id}: {f.rule_name}",
                "Severity": f.severity,
                "Risk Score": f.risk_score,
                "Detection Explanation": f.interpretation,
            }
            for f in filtered_findings
        ]
        st.table(findings_rows)

    if result.incident_clusters:
        with st.expander(
            f"Correlated Incident Clusters ({len(result.incident_clusters)})", expanded=False
        ):
            for cluster in result.incident_clusters:
                st.markdown(
                    f"**[{cluster.severity}] {cluster.cluster_id} — {cluster.title}** "
                    f"(Score: {cluster.risk_score}/100 | Rules: {', '.join(cluster.rule_ids)})"
                )
                st.caption(cluster.correlation_reason)
                st.table([e.to_dict() for e in cluster.timeline_events])

    # -----------------------------------------------------------------------
    # Day-5 AI Investigation Panel & Interactive Security Q&A
    # -----------------------------------------------------------------------
    st.subheader("AI-Assisted Security Investigation Panel")
    st.info(
        f"**Analysis Mode:** {investigation.analysis_mode}  \n"
        f"**Consent:** {investigation.consent_status}"
    )
    if investigation.api_notice:
        st.caption(f"Service Notice: {investigation.api_notice}")

    st.markdown(f"### {investigation.incident_title}")
    st.write(investigation.executive_summary)
    st.markdown(f"**Risk Assessment:** {investigation.risk_assessment}")

    col_facts, col_interp = st.columns(2)
    with col_facts:
        st.markdown("**Observed Facts (Verified Log Evidence)**")
        for fact in investigation.observed_facts:
            st.markdown(f"- {fact}")
    with col_interp:
        st.markdown("**Possible Explanations (Requires Human Verification)**")
        for exp in investigation.possible_explanations:
            st.markdown(f"- {exp}")

    with st.expander("Supporting Evidence, Defensive Recommendations & Limitations", expanded=True):
        st.markdown("**Supporting Evidence**")
        for ev in investigation.supporting_evidence:
            st.markdown(f"- {ev}")
        st.markdown("**Defensive Recommendations**")
        for idx, rec in enumerate(investigation.defensive_recommendations, start=1):
            st.markdown(f"{idx}. {rec}")
        st.markdown("**Investigation Limitations**")
        for lim in investigation.investigation_limitations:
            st.markdown(f"- {lim}")

    st.markdown("#### Ask Security Investigation Questions")
    quick_questions = [
        "What are the most suspicious findings?",
        "Which accounts require further investigation?",
        "Why was this event classified as high risk?",
        "What defensive steps should be considered?",
        "Summarize the authentication activity.",
    ]
    q_cols = st.columns(len(quick_questions))
    selected_quick_q = None
    for idx, q_text in enumerate(quick_questions):
        if q_cols[idx].button(q_text, key=f"quick_q_{idx}", width="stretch"):
            selected_quick_q = q_text

    custom_q = st.text_input(
        "Ask a custom question about the analysed logs:",
        placeholder="e.g., What happened with admin.ops across the correlated log files?",
    )
    ask_clicked = st.button("Ask Security Agent")

    active_question = selected_quick_q or (custom_q if ask_clicked and custom_q.strip() else None)
    if active_question:
        agent = AISecurityInvestigationAgent()
        qa_resp = agent.answer_security_question(
            question=active_question,
            analysis_result=result,
            allow_external_ai=allow_external_ai,
            redact_ips=redact_ips,
            redact_usernames=redact_usernames,
        )
        st.session_state.qa_history.insert(0, qa_resp)

    for qa_item in st.session_state.qa_history:
        with st.container(border=True):
            st.markdown(f"**Q:** {qa_item.question}")
            st.caption(f"Mode: {qa_item.analysis_mode}")
            st.text(qa_item.answer)
            if qa_item.cited_evidence:
                st.caption(f"Cited Evidence: {', '.join(qa_item.cited_evidence)}")
            st.caption(f"Limitation: {qa_item.limitations}")

    # -----------------------------------------------------------------------
    # Report Generation & Downloads
    # -----------------------------------------------------------------------
    st.subheader("Incident Report Export")
    md_report = generate_markdown_report(result, investigation)
    csv_report = generate_findings_csv(result)
    pdf_bytes = generate_pdf_report(result, investigation)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    d1, d2, d3, d4 = st.columns(4)

    d1.download_button(
        label="Download Markdown Report (.md)",
        data=md_report,
        file_name=f"security_incident_report_{stamp}.md",
        mime="text/markdown",
        width="stretch",
    )
    d2.download_button(
        label="Download Findings (.csv)",
        data=csv_report,
        file_name=f"security_findings_{stamp}.csv",
        mime="text/csv",
        width="stretch",
    )
    if pdf_bytes is not None:
        d3.download_button(
            label="Download PDF Report (.pdf)",
            data=pdf_bytes,
            file_name=f"security_incident_report_{stamp}.pdf",
            mime="application/pdf",
            width="stretch",
        )
    else:
        d3.info("PDF export unavailable (install `fpdf2`).")

    if d4.button("Save Reports to reports/ Folder", width="stretch"):
        md_path = save_report_to_reports_dir(f"security_incident_report_{stamp}.md", md_report)
        save_report_to_reports_dir(f"security_findings_{stamp}.csv", csv_report)
        saved_msg = f"Saved Markdown and CSV reports to `{md_path.parent}`"
        if pdf_bytes is not None and is_pdf_supported():
            save_report_to_reports_dir(f"security_incident_report_{stamp}.pdf", pdf_bytes)
            saved_msg += " (including PDF)."
        st.success(saved_msg)


if __name__ == "__main__":
    main()

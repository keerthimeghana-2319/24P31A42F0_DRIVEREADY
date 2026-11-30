"""
Day-3 Module 4: Streamlit SOC Dashboard Sections
Renders the 6 required dashboard sections:
1. Overview
2. Upload Log Files
3. Security Alerts
4. Incident Analysis
5. AI Security Insights
6. Incident Reports
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Dict, List, Tuple

import streamlit as st

from file_handler import (
    DEFAULT_MAX_UPLOAD_MB,
    FullAnalysisResult,
    analyze_log_path,
    analyze_uploaded_bytes,
    get_non_sensitive_groq_status,
    list_sample_log_files,
)
from log_reader import LogFileError
from report_generator import (
    ReportGenerationError,
    generate_alerts_csv,
    generate_json_report,
    generate_pdf_report,
)
from styles import SEVERITY_COLORS, apply_cyber_theme, severity_badge_html


def _init_state() -> None:
    if "day3_result" not in st.session_state:
        st.session_state.day3_result = None
    if "day3_error" not in st.session_state:
        st.session_state.day3_error = None


def _floor_5min_label(dt: datetime) -> str:
    floored_min = (dt.minute // 5) * 5
    return dt.replace(minute=floored_min, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M")


def _render_sidebar_controls() -> Tuple[int, int, int, bool]:
    """Sidebar controls for configurable thresholds, upload limit, and Groq toggle."""
    groq_status = get_non_sensitive_groq_status()
    with st.sidebar:
        st.header("SOC Configuration")
        failed_threshold = st.slider("Repeated Failure Threshold", min_value=2, max_value=10, value=3)
        time_window = st.slider("Time Window (minutes)", min_value=5, max_value=60, value=15)
        max_upload_mb = st.number_input(
            "Max Upload Size (MB)", min_value=1, max_value=25, value=DEFAULT_MAX_UPLOAD_MB
        )

        st.divider()
        st.subheader("Groq AI Integration")
        enable_groq_ai = st.checkbox(
            "Enable Groq AI Explanations (when API key is set)",
            value=True,
            help="Sends only sanitized incident summaries (never raw files or secrets). Falls back safely if offline.",
        )
        if groq_status["key_configured"] == "true":
            st.success(f"GROQ_API_KEY configured (model: `{groq_status['model']}`)")
        else:
            st.info(
                f"GROQ_API_KEY not set in `.env` — Rule-based fallback active (model ready: `{groq_status['model']}`)."
            )

        st.divider()
        st.caption(
            "Defensive Read-Only Mode: This dashboard never executes log contents, "
            "blocks IPs, or disables user accounts."
        )
    return failed_threshold, time_window, int(max_upload_mb), enable_groq_ai


def _render_upload_section(
    failed_threshold: int,
    time_window: int,
    max_upload_mb: int,
    enable_groq_ai: bool,
) -> None:
    st.header("2. Upload Log Files")
    source_mode = st.radio(
        "Choose Log Input Source",
        options=["Use Synthetic Sample Log", "Upload CSV or TXT Log File"],
        horizontal=True,
    )

    samples = list_sample_log_files()
    selected_sample_label = None
    uploaded_file = None

    if source_mode == "Use Synthetic Sample Log":
        if not samples:
            st.warning("No synthetic sample log files were found.")
        else:
            selected_sample_label = st.selectbox(
                "Select a Synthetic Sample Dataset",
                options=list(samples.keys()),
            )
    else:
        uploaded_file = st.file_uploader(
            f"Upload a .csv or .txt security log file (max {max_upload_mb} MB)",
            type=["csv", "txt"],
            accept_multiple_files=False,
        )

    if st.button("Analyze Log File", type="primary"):
        st.session_state.day3_error = None
        try:
            if source_mode == "Use Synthetic Sample Log":
                if not selected_sample_label:
                    raise LogFileError("Please select a sample log file.")
                sample_path = samples[selected_sample_label]
                st.session_state.day3_result = analyze_log_path(
                    file_path=sample_path,
                    failed_threshold=failed_threshold,
                    time_window_minutes=time_window,
                    enable_groq_ai=enable_groq_ai,
                )
            else:
                if uploaded_file is None:
                    raise LogFileError("Please upload a .csv or .txt file before clicking Analyze Log File.")
                st.session_state.day3_result = analyze_uploaded_bytes(
                    filename=uploaded_file.name,
                    raw_bytes=uploaded_file.getvalue(),
                    max_upload_mb=max_upload_mb,
                    failed_threshold=failed_threshold,
                    time_window_minutes=time_window,
                    enable_groq_ai=enable_groq_ai,
                )
        except (LogFileError, ValueError) as exc:
            st.session_state.day3_result = None
            st.session_state.day3_error = str(exc)
        except Exception as exc:
            st.session_state.day3_result = None
            st.session_state.day3_error = f"Unexpected analysis error: {exc}"

    if st.session_state.day3_error:
        st.error(st.session_state.day3_error)

    res: FullAnalysisResult | None = st.session_state.day3_result
    if res is not None:
        info = res.file_info
        st.markdown("**Uploaded / Selected File Information**")
        st.table(
            [
                {
                    "Filename": info.filename,
                    "Format": info.extension,
                    "Size (Bytes)": info.size_bytes,
                    "Total Lines Read": info.total_lines,
                    "Parsed Events": info.parsed_events,
                    "Skipped Lines": info.skipped_lines,
                }
            ]
        )
        if res.parse_report.warnings:
            with st.expander(f"Parsing Warnings ({len(res.parse_report.warnings)})", expanded=False):
                for w in res.parse_report.warnings:
                    st.write(f"- {w}")


def _render_overview_section(res: FullAnalysisResult) -> None:
    st.header("1. Overview")
    sev_counts = Counter(a.severity for a in res.alerts)
    suspicious_events = len({ev.line_number for a in res.alerts for ev in a.evidence_events})

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Log Records Analysed", res.file_info.parsed_events)
    m2.metric("Total Suspicious Events", suspicious_events)
    m3.metric("Total Incidents Identified", len(res.incidents))
    m4.metric("Total Alerts Triggered", len(res.alerts))

    s1, s2, s3, s4 = st.columns(4)
    s1.metric("LOW Alerts", sev_counts.get("LOW", 0))
    s2.metric("MEDIUM Alerts", sev_counts.get("MEDIUM", 0))
    s3.metric("HIGH Alerts", sev_counts.get("HIGH", 0))
    s4.metric("CRITICAL Alerts", sev_counts.get("CRITICAL", 0))

    if res.file_info.parsed_events == 0:
        st.warning("No valid log events were parsed from this file.")
        return

    c_left, c_right = st.columns(2)

    with c_left:
        st.subheader("Security Alerts by Severity")
        if res.alerts:
            sev_values = [
                {"Severity": sev, "Alerts": sev_counts.get(sev, 0)}
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            ]
            st.vega_lite_chart(
                {"values": sev_values},
                {
                    "height": 250,
                    "background": "#0b132b",
                    "mark": {"type": "bar", "cornerRadiusTopLeft": 4, "cornerRadiusTopRight": 4},
                    "encoding": {
                        "x": {
                            "field": "Severity",
                            "type": "nominal",
                            "sort": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        },
                        "y": {"field": "Alerts", "type": "quantitative"},
                        "color": {
                            "field": "Severity",
                            "type": "nominal",
                            "scale": {
                                "domain": list(SEVERITY_COLORS.keys()),
                                "range": list(SEVERITY_COLORS.values()),
                            },
                            "legend": None,
                        },
                        "tooltip": [{"field": "Severity"}, {"field": "Alerts"}],
                    },
                },
                width="stretch",
            )
        else:
            st.info("No suspicious alerts triggered for this dataset.")

    with c_right:
        st.subheader("Security Events by Category")
        if res.alerts:
            cat_counts = Counter(a.event_category for a in res.alerts)
            cat_values = [{"Category": k, "Alerts": v} for k, v in cat_counts.most_common()]
            st.vega_lite_chart(
                {"values": cat_values},
                {
                    "height": 250,
                    "background": "#0b132b",
                    "mark": {
                        "type": "bar",
                        "color": "#38bdf8",
                        "cornerRadiusTopRight": 4,
                        "cornerRadiusBottomRight": 4,
                    },
                    "encoding": {
                        "y": {"field": "Category", "type": "nominal", "sort": "-x"},
                        "x": {"field": "Alerts", "type": "quantitative"},
                        "tooltip": [{"field": "Category"}, {"field": "Alerts"}],
                    },
                },
                width="stretch",
            )
        else:
            st.info("No alert categories triggered.")

    c_bot_left, c_bot_right = st.columns(2)
    with c_bot_left:
        st.subheader("Login Success vs. Login Failure")
        login_events = [
            e for e in res.parse_report.events if e.status in {"SUCCESS", "FAILED", "ACCESS_DENIED"}
        ]
        status_counts = Counter(e.status for e in login_events)
        status_values = [{"Status": k, "Count": v} for k, v in status_counts.items()]
        if status_values:
            st.vega_lite_chart(
                {"values": status_values},
                {
                    "height": 240,
                    "background": "#0b132b",
                    "mark": {"type": "bar", "cornerRadiusTopLeft": 4, "cornerRadiusTopRight": 4},
                    "encoding": {
                        "x": {"field": "Status", "type": "nominal"},
                        "y": {"field": "Count", "type": "quantitative"},
                        "color": {
                            "field": "Status",
                            "type": "nominal",
                            "scale": {
                                "domain": ["SUCCESS", "FAILED", "ACCESS_DENIED"],
                                "range": ["#22c55e", "#ef4444", "#f97316"],
                            },
                            "legend": None,
                        },
                        "tooltip": [{"field": "Status"}, {"field": "Count"}],
                    },
                },
                width="stretch",
            )
        else:
            st.info("No login status counts available.")

    with c_bot_right:
        st.subheader("Suspicious Activity Over Time")
        suspicious_timed = [
            ev
            for a in res.alerts
            for ev in a.evidence_events
            if ev.timestamp is not None
        ]
        # Deduplicate by line_number
        unique_timed = {ev.line_number: ev for ev in suspicious_timed}.values()
        bucket_counts = Counter(_floor_5min_label(ev.timestamp) for ev in unique_timed if ev.timestamp)
        timeline_values = [
            {"Time": ts, "Suspicious Events": cnt}
            for ts, cnt in sorted(bucket_counts.items())
        ]
        if timeline_values:
            st.vega_lite_chart(
                {"values": timeline_values},
                {
                    "height": 240,
                    "background": "#0b132b",
                    "mark": {"type": "line", "point": True, "color": "#f97316"},
                    "encoding": {
                        "x": {"field": "Time", "type": "temporal", "title": "Timestamp (5-min buckets)"},
                        "y": {"field": "Suspicious Events", "type": "quantitative"},
                        "tooltip": [{"field": "Time", "type": "temporal"}, {"field": "Suspicious Events"}],
                    },
                },
                width="stretch",
            )
        else:
            st.info("No timestamped suspicious activity to plot.")


def _render_alerts_section(res: FullAnalysisResult) -> None:
    st.header("3. Security Alerts")
    if not res.alerts:
        st.success("No suspicious alerts were detected. Activity appears within normal baseline thresholds.")
        return

    all_severities = [s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if any(a.severity == s for a in res.alerts)]
    all_categories = sorted({a.event_category for a in res.alerts})
    all_users = sorted({u.strip() for a in res.alerts for u in a.username.split(",") if u.strip()})
    all_ips = sorted({ip.strip() for a in res.alerts for ip in a.source_ip.split(",") if ip.strip()})

    f1, f2, f3, f4 = st.columns(4)
    sel_sev = f1.multiselect("Filter Severity", options=all_severities, default=all_severities)
    sel_cat = f2.multiselect("Filter Category", options=all_categories, default=all_categories)
    sel_user = f3.multiselect("Filter Username", options=all_users, default=all_users)
    sel_ip = f4.multiselect("Filter Source IP", options=all_ips, default=all_ips)

    filtered = [
        a
        for a in res.alerts
        if a.severity in sel_sev
        and a.event_category in sel_cat
        and any(u.strip() in sel_user for u in a.username.split(","))
        and any(ip.strip() in sel_ip for ip in a.source_ip.split(","))
    ]

    if not filtered:
        st.info("No alerts match the selected filter combination.")
        return

    st.table(
        [
            {
                "Alert ID": a.alert_id,
                "Event Category": a.event_category,
                "Username": a.username,
                "Source IP": a.source_ip,
                "Timestamp": a.timestamp,
                "Severity": a.severity,
                "Detection Reason": a.reason,
            }
            for a in filtered
        ]
    )

    for a in filtered:
        with st.expander(f"[{a.severity}] {a.alert_id} - {a.event_category} ({a.username})", expanded=False):
            st.markdown(severity_badge_html(a.severity), unsafe_allow_html=True)
            st.write(f"**Severity Rationale:** {a.severity_reason}")
            st.write(f"**Detection Reason:** {a.reason}")
            st.write("**Supporting Evidence:**")
            for ev in a.supporting_evidence:
                st.code(ev, language="text")


def _render_incidents_section(res: FullAnalysisResult) -> None:
    st.header("4. Incident Analysis")
    if not res.incidents:
        st.info("No security incidents formed because zero alerts were triggered.")
        return

    exp_map: Dict[str, Dict[str, str]] = {
        str(item.get("incident_id", "")): item for item in res.ai_report.incident_explanations
    }
    overall_exp = (
        res.ai_report.incident_explanations[0] if res.ai_report.incident_explanations else {}
    )

    for inc in res.incidents:
        with st.expander(
            f"[{inc.severity}] {inc.incident_id} | {inc.title} (Score: {inc.risk_score}/100)",
            expanded=(inc.incident_id == "INC-001"),
        ):
            st.markdown(severity_badge_html(inc.severity), unsafe_allow_html=True)
            c1, c2, c3 = st.columns(3)
            c1.write(f"**Incident ID:** {inc.incident_id}")
            c2.write(f"**Category:** {', '.join(inc.categories)}")
            c3.write(f"**Related Events:** {inc.total_related_events}")

            c4, c5, c6 = st.columns(3)
            c4.write(f"**Associated Account(s):** {', '.join(inc.affected_usernames)}")
            c5.write(f"**Associated Source IP(s):** {', '.join(inc.source_ips)}")
            c6.write(f"**Time Window:** {inc.time_window}")

            st.write(f"**Correlation Basis:** {inc.grouping_reason}")

            st.markdown("**Timeline of Events & Detection Evidence**")
            timeline_rows = []
            seen_lines = set()
            for alert in inc.alerts:
                for ev in alert.evidence_events:
                    if ev.line_number not in seen_lines:
                        seen_lines.add(ev.line_number)
                        timeline_rows.append(
                            {
                                "Line": ev.line_number,
                                "Timestamp": ev.timestamp_raw,
                                "Username": ev.username,
                                "Source IP": ev.ip_address,
                                "Event Type": ev.event_type,
                                "Status": ev.status,
                            }
                        )
            timeline_rows.sort(key=lambda r: (r["Timestamp"], r["Line"]))
            if timeline_rows:
                st.table(timeline_rows)

            matched_exp = exp_map.get(inc.incident_id, overall_exp)
            if matched_exp:
                st.markdown(f"**Explanation ({res.ai_report.analysis_source}):**")
                st.write(matched_exp.get("plain_language_explanation", ""))
                st.write(f"**Why Investigation Is Needed:** {matched_exp.get('why_investigation_needed', '')}")

            st.markdown("**Recommended Defensive Actions:**")
            for rec in res.ai_report.defensive_recommendations:
                st.write(f"- {rec}")


def _render_ai_insights_section(res: FullAnalysisResult) -> None:
    st.header("5. AI Security Insights")
    ai = res.ai_report
    is_live_groq = ai.analysis_source.startswith("Groq AI")

    if is_live_groq:
        st.success(f"**Explanation Source:** {ai.analysis_source} | {ai.status_notice}")
    else:
        st.info(f"**Explanation Source:** {ai.analysis_source} | {ai.status_notice}")

    st.subheader("Incident Summary")
    st.write(ai.incident_summary)

    st.subheader("Suspicious Activity Explanations & Implications")
    if not ai.incident_explanations:
        st.write("No suspicious incidents required explanation.")
    else:
        for exp in ai.incident_explanations:
            with st.container(border=True):
                st.markdown(f"**Incident Scope:** `{exp.get('incident_id', 'Incident')}`")
                st.write(f"**What Happened (Plain Language):** {exp.get('plain_language_explanation', '')}")
                st.write(
                    f"**Why It Was Flagged & Potential Implications:** "
                    f"{exp.get('why_investigation_needed', '')}"
                )

    st.subheader("Defensive Recommendations")
    for idx, rec in enumerate(ai.defensive_recommendations, start=1):
        st.write(f"{idx}. {rec}")

    st.caption(
        "Note: Rule-based findings come from Day-2 deterministic thresholds, while narrative summaries come from "
        f"'{ai.analysis_source}'. Suspicious indicators require human analyst confirmation."
    )


def _render_reports_section(res: FullAnalysisResult) -> None:
    st.header("6. Incident Reports")
    st.write(
        "Download structured reports containing only the analysis results, evidence, "
        "explanations, recommendations, and limitations for the current log file."
    )

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    c1, c2, c3 = st.columns(3)

    try:
        pdf_bytes = generate_pdf_report(res)
        c1.download_button(
            label="Download PDF Incident Report (.pdf)",
            data=pdf_bytes,
            file_name=f"security_incident_report_{stamp}.pdf",
            mime="application/pdf",
            width="stretch",
        )
    except ReportGenerationError as exc:
        c1.error(str(exc))

    try:
        json_text = generate_json_report(res)
        c2.download_button(
            label="Download JSON Incident Report (.json)",
            data=json_text,
            file_name=f"security_incident_report_{stamp}.json",
            mime="application/json",
            width="stretch",
        )
    except ReportGenerationError as exc:
        c2.error(str(exc))

    try:
        csv_text = generate_alerts_csv(res)
        c3.download_button(
            label="Download Alert Records (.csv)",
            data=csv_text,
            file_name=f"security_alerts_{stamp}.csv",
            mime="text/csv",
            width="stretch",
        )
    except ReportGenerationError as exc:
        c3.error(str(exc))


def render_dashboard() -> None:
    """Main Day-3 dashboard controller coordinating all 6 SOC sections."""
    _init_state()
    apply_cyber_theme()

    st.markdown(
        """
        <div class="soc-banner">
            <h1 style="margin:0;">AI SECURITY LOG ANALYZER AGENT</h1>
            <p style="margin:6px 0 0 0; color:#cbd5e1;">
                Aditya University &ndash; 3-Day Drive Ready AI Agents | OPC Initiative 2026 &bull;
                Integrated Log Parsing, Behavioral Detection, Risk Classification, Groq AI Insights &amp; Incident Reporting
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    failed_threshold, time_window, max_upload_mb, enable_groq_ai = _render_sidebar_controls()
    _render_upload_section(failed_threshold, time_window, max_upload_mb, enable_groq_ai)

    res: FullAnalysisResult | None = st.session_state.day3_result
    if res is None:
        st.info("Select a synthetic sample log or upload a `.csv`/`.txt` log file above, then click **Analyze Log File**.")
        return

    st.divider()
    _render_overview_section(res)
    st.divider()
    _render_alerts_section(res)
    st.divider()
    _render_incidents_section(res)
    st.divider()
    _render_ai_insights_section(res)
    st.divider()
    _render_reports_section(res)

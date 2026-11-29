"""
Day-6 Incident Report Generator (Markdown, CSV, PDF)
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026
"""

from __future__ import annotations

import csv
import io
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

DAY6_DIR = Path(__file__).resolve().parent
DAY5_DIR = DAY6_DIR.parent / "Day-5"
DAY4_DIR = DAY6_DIR.parent / "Day-4"
for _p in (str(DAY6_DIR), str(DAY5_DIR), str(DAY4_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ai_analyzer import AIInvestigationReport  # noqa: E402
from event_correlator import Day4AnalysisResult  # noqa: E402

try:
    from fpdf import FPDF
except ImportError:  # pragma: no cover - optional PDF dependency
    FPDF = None


def is_pdf_supported() -> bool:
    """Return True if fpdf2 is installed and available for PDF generation."""
    return FPDF is not None


def generate_markdown_report(
    analysis: Day4AnalysisResult,
    investigation: AIInvestigationReport,
) -> str:
    """Build a complete, readable Markdown incident report."""
    lines = [
        f"# {investigation.incident_title}",
        "",
        f"**Generated At:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Source Log File(s):** {', '.join(analysis.source_files) if analysis.source_files else 'None'}  ",
        f"**Rules Configuration:** `{Path(analysis.rules_source).name}`  ",
        f"**Investigation Mode:** {investigation.analysis_mode}  ",
        f"**Privacy / Consent Status:** {investigation.consent_status}",
        "",
        "---",
        "",
        "## 1. Analysis Summary",
        "",
        investigation.executive_summary,
        "",
        "## 2. Event Statistics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total Events Processed | {analysis.total_events_processed} |",
        f"| Total Rows Read | {analysis.total_rows_read} |",
        f"| Skipped / Invalid Rows | {analysis.skipped_rows} |",
        f"| Successful Logins | {analysis.successful_login_count} |",
        f"| Failed Logins | {analysis.failed_login_count} |",
        f"| Isolated Normal Failures | {analysis.isolated_failed_login_count} |",
        f"| Correlated Events | {analysis.correlated_event_count} |",
        f"| Suspicious Findings | {analysis.suspicious_finding_count} |",
        f"| High / Critical Alerts | {analysis.high_risk_alert_count} |",
        f"| Overall Risk Level | **{analysis.overall_risk_level}** |",
        "",
        f"**Affected Usernames:** {', '.join(analysis.affected_usernames) if analysis.affected_usernames else 'None'}  ",
        f"**Relevant Source IPs:** {', '.join(analysis.source_ips) if analysis.source_ips else 'None'}",
        "",
        "## 3. Suspicious Findings & Severity Classifications",
        "",
    ]

    if not analysis.findings:
        lines.append("No suspicious findings exceeded the configured detection thresholds.")
    else:
        lines.extend(
            [
                "| Finding ID | Event ID | Timestamp Window | Username(s) | Source IP(s) | Rule | Severity | Score |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for f in analysis.findings:
            ts_win = (
                f"{f.window_start.strftime('%Y-%m-%d %H:%M:%S')} -> "
                f"{f.window_end.strftime('%Y-%m-%d %H:%M:%S')}"
            )
            lines.append(
                f"| {f.finding_id} | {f.primary_event_id} | {ts_win} | "
                f"{', '.join(f.affected_usernames)} | {', '.join(f.source_ips)} | "
                f"{f.rule_id}: {f.rule_name} | **{f.severity}** | {f.risk_score}/100 |"
            )

        lines.append("")
        lines.append("### Detailed Evidence & Risk Rationales")
        lines.append("")
        for f in analysis.findings:
            lines.extend(
                [
                    f"#### [{f.severity}] {f.finding_id} — {f.rule_name} (Score: {f.risk_score}/100)",
                    f"- **Observed Evidence:** {f.observed_evidence}",
                    f"- **Severity Rationale:** {f.severity_rationale}",
                    f"- **Detection Explanation:** {f.interpretation}",
                    "",
                ]
            )

    lines.extend(
        [
            "## 4. Investigation Findings (Facts vs. Interpretations)",
            "",
            f"> **Mode Notice:** {investigation.analysis_mode}",
            "",
            "### Observed Facts",
        ]
    )
    for item in investigation.observed_facts or ["None recorded."]:
        lines.append(f"- {item}")

    lines.append("")
    lines.append("### Possible Explanations")
    for item in investigation.possible_explanations or ["None recorded."]:
        lines.append(f"- {item}")

    lines.extend(["", "### Supporting Evidence"])
    for item in investigation.supporting_evidence or ["None recorded."]:
        lines.append(f"- {item}")

    lines.extend(
        [
            "",
            "### Risk Assessment",
            investigation.risk_assessment,
            "",
            "## 5. Defensive Recommendations",
            "",
        ]
    )
    for idx, rec in enumerate(investigation.defensive_recommendations, start=1):
        lines.append(f"{idx}. {rec}")

    lines.extend(["", "## 6. Limitations", ""])
    for lim in investigation.investigation_limitations:
        lines.append(f"- {lim}")

    return "\n".join(lines) + "\n"


def generate_findings_csv(analysis: Day4AnalysisResult) -> str:
    """Export correlated findings to a clean CSV string."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Finding ID",
            "Event ID",
            "Timestamp",
            "Username",
            "Source IP",
            "Rule ID",
            "Event Description",
            "Severity",
            "Risk Score",
            "Detection Explanation",
            "Source Files",
        ]
    )
    for f in analysis.findings:
        writer.writerow(
            [
                f.finding_id,
                f.primary_event_id,
                f.window_end.strftime("%Y-%m-%d %H:%M:%S"),
                ", ".join(f.affected_usernames),
                ", ".join(f.source_ips),
                f.rule_id,
                f.rule_name,
                f.severity,
                f.risk_score,
                f.interpretation,
                ", ".join(f.source_files),
            ]
        )
    return output.getvalue()


def _latin1_safe(text: str) -> str:
    """Convert Unicode text safely for built-in PDF Helvetica font."""
    normalized = (
        text.replace("->", "->")
        .replace("→", "->")
        .replace("—", "-")
        .replace("–", "-")
        .replace("’", "'")
        .replace("“", '"')
        .replace("”", '"')
    )
    return normalized.encode("latin-1", errors="replace").decode("latin-1")


def generate_pdf_report(
    analysis: Day4AnalysisResult,
    investigation: AIInvestigationReport,
) -> Optional[bytes]:
    """Generate a downloadable PDF incident report using fpdf2, if available."""
    if FPDF is None:
        return None

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def write_heading(title: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.ln(3)
        pdf.cell(0, 8, _latin1_safe(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)

    def write_para(text: str) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, 5.5, _latin1_safe(text))

    pdf.set_font("Helvetica", "B", 15)
    write_para("AI Security Log Analyzer Agent - Security Incident Report")
    pdf.set_font("Helvetica", "", 10)
    write_para(f"Incident Title: {investigation.incident_title}")
    write_para(f"Generated At: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    write_para(f"Source Files: {', '.join(analysis.source_files)}")
    write_para(f"Analysis Mode: {investigation.analysis_mode}")
    write_para(f"Consent Status: {investigation.consent_status}")

    write_heading("1. Executive Summary & Statistics")
    write_para(investigation.executive_summary)
    write_para(
        f"Total Events: {analysis.total_events_processed} | "
        f"Successful: {analysis.successful_login_count} | "
        f"Failed: {analysis.failed_login_count} | "
        f"Correlated: {analysis.correlated_event_count} | "
        f"Suspicious Findings: {analysis.suspicious_finding_count} | "
        f"High/Critical: {analysis.high_risk_alert_count} | "
        f"Overall Risk: {analysis.overall_risk_level}"
    )

    write_heading("2. Suspicious Findings")
    if not analysis.findings:
        write_para("No suspicious findings exceeded the configured thresholds.")
    else:
        for f in analysis.findings:
            write_para(
                f"[{f.severity}] {f.finding_id} ({f.primary_event_id}) | {f.rule_id}: {f.rule_name} "
                f"(Score: {f.risk_score}/100)\n"
                f"Users: {', '.join(f.affected_usernames)} | IPs: {', '.join(f.source_ips)}\n"
                f"Evidence: {f.observed_evidence}\n"
                f"Explanation: {f.interpretation}"
            )
            pdf.ln(1)

    write_heading("3. Observed Facts vs Possible Explanations")
    for fact in investigation.observed_facts:
        write_para(f"- [Fact] {fact}")
    for exp in investigation.possible_explanations:
        write_para(f"- [Possible Explanation] {exp}")

    write_heading("4. Defensive Recommendations")
    for idx, rec in enumerate(investigation.defensive_recommendations, start=1):
        write_para(f"{idx}. {rec}")

    write_heading("5. Investigation Limitations")
    for lim in investigation.investigation_limitations:
        write_para(f"- {lim}")

    return bytes(pdf.output())


def save_report_to_reports_dir(filename: str, content: Union[str, bytes]) -> Path:
    """Save a generated report into the project-level reports/ directory."""
    reports_dir = DAY6_DIR.parent / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name
    target = reports_dir / safe_name
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target

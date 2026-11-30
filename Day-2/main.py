"""
Day-2 Main Application (CLI)
Integrates:
1. Log input & parsing from Day-1 (log_reader, log_parser)
2. Advanced 8-rule detection engine (detection_engine)
3. Evidence-based risk classification (risk_classifier)
4. Incident correlation & grouping (incident_grouper)
5. Groq AI analysis agent with safe offline fallback (ai_analyzer)
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from ai_analyzer import AIAnalysisReport, GroqSecurityAnalyzer
from detection_engine import AdvancedDetectionEngine, SecurityAlert
from incident_grouper import IncidentGrouper, SecurityIncident
from risk_classifier import RiskClassifier
from utils import (
    LogFileError,
    extract_account_statuses,
    load_groq_settings,
    parse_logs,
)


def get_default_day2_sample() -> Path:
    return Path(__file__).resolve().parent / "sample_logs_day2.csv"


def run_day2_pipeline(file_path: Path) -> Dict[str, object]:
    """Run the full Day-2 detection, classification, grouping, and Groq AI pipeline."""
    parse_report = parse_logs(file_path)
    acct_statuses = extract_account_statuses(file_path)

    engine = AdvancedDetectionEngine()
    alerts = engine.detect_all(parse_report.events, account_statuses=acct_statuses)

    classifier = RiskClassifier()
    classified_alerts = classifier.classify_all(alerts)

    grouper = IncidentGrouper()
    incidents = grouper.group_alerts(classified_alerts)

    ai_agent = GroqSecurityAnalyzer()
    ai_report = ai_agent.analyze_incidents(
        incidents=incidents,
        total_events=len(parse_report.events),
    )

    return {
        "parse_report": parse_report,
        "alerts": classified_alerts,
        "incidents": incidents,
        "ai_report": ai_report,
    }


def display_day2_report(results: Dict[str, object]) -> None:
    """Print structured Day-2 security analysis output cleanly in Windows CMD."""
    parse_report = results["parse_report"]
    alerts: List[SecurityAlert] = results["alerts"]  # type: ignore[assignment]
    incidents: List[SecurityIncident] = results["incidents"]  # type: ignore[assignment]
    ai_report: AIAnalysisReport = results["ai_report"]  # type: ignore[assignment]

    divider = "=" * 78
    sub = "-" * 78

    suspicious_lines = {ev.line_number for a in alerts for ev in a.evidence_events}
    sev_counts = Counter(a.severity for a in alerts)
    sev_summary = ", ".join(
        f"{sev}: {sev_counts.get(sev, 0)}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    print("\n" + divider)
    print("AI SECURITY LOG ANALYZER AGENT - DAY 2 SECURITY ANALYSIS REPORT")
    print(divider)
    print(f"Log File Analysed       : {parse_report.source_file}")
    print(f"Total Events Analysed   : {len(parse_report.events)} (skipped: {parse_report.skipped_lines})")
    print(f"Suspicious Events       : {len(suspicious_lines)} event(s) across {len(alerts)} alert(s)")
    print(f"Total Incidents         : {len(incidents)}")
    print(f"Severity Distribution   : {sev_summary}")
    print(f"Analysis Engine Mode    : {ai_report.analysis_source}")
    print(f"Status Notice           : {ai_report.status_notice}")

    if parse_report.warnings:
        print("\nPARSING WARNINGS")
        print(sub)
        for w in parse_report.warnings[:10]:
            print(f"  - {w}")

    print("\nGROUPED SECURITY INCIDENTS & EVIDENCE")
    print(sub)
    if not incidents:
        print("No suspicious security incidents detected.")
    else:
        for inc in incidents:
            print(f"[{inc.severity}] {inc.incident_id} | {inc.title} (Score: {inc.risk_score}/100)")
            print(f"  Affected User(s) : {', '.join(inc.affected_usernames)}")
            print(f"  Source IP(s)     : {', '.join(inc.source_ips)}")
            print(f"  Categories       : {', '.join(inc.categories)}")
            print(f"  Relevant Events  : {inc.total_related_events}")
            print(f"  Time Window      : {inc.time_window}")
            print(f"  Grouping Reason  : {inc.grouping_reason}")
            print("  Rule Risk Rationale:")
            for alert in inc.alerts:
                print(f"    * {alert.alert_id}: {alert.severity_reason}")
            print("  Supporting Evidence:")
            for ev_line in inc.supporting_evidence:
                print(f"    - {ev_line}")
            print(sub)

    print("\nAI INCIDENT SUMMARY & EXPLANATIONS")
    print(sub)
    print(f"Summary: {ai_report.incident_summary}")
    for exp in ai_report.incident_explanations:
        print(f"\n[{exp.get('incident_id', 'Incident')}]")
        print(f"  Plain-Language Explanation : {exp.get('plain_language_explanation', '')}")
        print(f"  Why Investigation Needed   : {exp.get('why_investigation_needed', '')}")

    print("\nDEFENSIVE RECOMMENDATIONS")
    print(sub)
    for idx, rec in enumerate(ai_report.defensive_recommendations, start=1):
        print(f"  {idx}. {rec}")

    print(divider)


def interactive_cli() -> int:
    day2_sample = get_default_day2_sample()
    day1_sample = Path(__file__).resolve().parent.parent / "Day-1" / "sample_logs.csv"

    while True:
        settings = load_groq_settings()
        key_state = "Configured" if settings["key_configured"] == "true" else "Not Set (Offline Fallback)"
        print("\n" + "=" * 64)
        print("  AI Security Log Analyzer Agent - Day 2 CLI")
        print("  Aditya University | Drive Ready OPC Initiative 2026")
        print("=" * 64)
        print(f"Groq Model: {settings['model']} | API Key Status: {key_state}")
        print("1. Analyse Day-2 synthetic logs (sample_logs_day2.csv)")
        print("2. Analyse Day-1 synthetic logs (../Day-1/sample_logs.csv)")
        print("3. Enter custom .csv or .txt log file path")
        print("4. Exit")

        choice = input("\nSelect option (1-4): ").strip()
        target: Optional[Path] = None
        if choice == "1":
            target = day2_sample
        elif choice == "2":
            target = day1_sample
        elif choice == "3":
            raw = input("Enter path to .csv or .txt file: ").strip().strip('"')
            if raw:
                target = Path(raw)
            else:
                print("[WARN] No path entered.")
                continue
        elif choice == "4":
            print("Exiting Day-2 Security Analysis Agent.")
            return 0
        else:
            print("[WARN] Please enter 1, 2, 3, or 4.")
            continue

        try:
            results = run_day2_pipeline(target)
            display_day2_report(results)
        except (LogFileError, ValueError) as exc:
            print(f"\n[ERROR] {exc}")
        except Exception as exc:
            print(f"\n[ERROR] Unexpected failure: {exc}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Day-2 AI Security Log Analyzer Agent (Detection, Grouping, Risk & Groq AI)"
    )
    parser.add_argument("--file", "-f", type=Path, help="Path to .csv or .txt log file to analyse.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.file is not None:
        try:
            results = run_day2_pipeline(args.file)
            display_day2_report(results)
            return 0
        except (LogFileError, ValueError) as exc:
            print(f"[ERROR] {exc}")
            return 1
        except Exception as exc:
            print(f"[ERROR] Unexpected error: {exc}")
            return 1

    return interactive_cli()


if __name__ == "__main__":
    sys.exit(main())

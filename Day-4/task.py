"""
Day 4 CLI - Advanced Log Analysis and Event Correlation
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from event_correlator import (
    Day4AnalysisResult,
    LogFileValidationError,
    analyze_log_files,
    get_default_rules_path,
)


def format_day4_report(result: Day4AnalysisResult) -> str:
    """Format Day-4 multi-log correlation analysis into a Windows CMD-safe report."""
    lines: List[str] = []
    divider = "=" * 78
    sub = "-" * 78

    lines.append(divider)
    lines.append("AI SECURITY LOG ANALYZER AGENT - DAY 4 EVENT CORRELATION REPORT")
    lines.append(divider)
    lines.append(f"Generated At            : {result.generated_at}")
    lines.append(f"Rules Configuration     : {result.rules_source}")
    lines.append(f"Log Files Combined      : {', '.join(result.source_files)}")
    lines.append("")
    lines.append("CORRELATION & SUMMARY METRICS")
    lines.append(sub)
    lines.append(
        f"Total Events Processed  : {result.total_events_processed} "
        f"(rows read: {result.total_rows_read}, skipped: {result.skipped_rows})"
    )
    lines.append(f"Successful Logins       : {result.successful_login_count}")
    lines.append(f"Failed Logins           : {result.failed_login_count}")
    lines.append(f"Isolated/Normal Fails   : {result.isolated_failed_login_count}")
    lines.append(f"Correlated Events       : {result.correlated_event_count}")
    lines.append(f"Suspicious Findings     : {result.suspicious_finding_count}")
    lines.append(f"High/Critical Alerts    : {result.high_risk_alert_count}")
    lines.append(f"Incident Clusters       : {len(result.incident_clusters)}")
    lines.append(f"Overall Risk Level      : [{result.overall_risk_level}]")
    lines.append(
        "Affected Usernames      : "
        + (", ".join(result.affected_usernames) if result.affected_usernames else "None")
    )
    lines.append(
        "Source IP Addresses     : "
        + (", ".join(result.source_ips) if result.source_ips else "None")
    )

    if result.all_events:
        first_ts = result.all_events[0].timestamp.strftime("%Y-%m-%d %H:%M:%S")
        last_ts = result.all_events[-1].timestamp.strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"Event Timestamps Span   : {first_ts} to {last_ts}")

    if result.warnings:
        lines.append("")
        lines.append(f"DATA QUALITY WARNINGS ({len(result.warnings)})")
        lines.append(sub)
        for src, warn in result.warnings[:10]:
            detail = f" ({warn.raw_value})" if warn.raw_value else ""
            lines.append(f"  - [{src} row {warn.row_number}] {warn.issue}{detail}")
        if len(result.warnings) > 10:
            lines.append(f"  ... and {len(result.warnings) - 10} more warning(s).")

    lines.append("")
    lines.append(f"CORRELATED INCIDENT CLUSTERS ({len(result.incident_clusters)})")
    lines.append(sub)
    if not result.incident_clusters:
        lines.append("No correlated incident clusters formed.")
    else:
        for cluster in result.incident_clusters:
            lines.append(
                f"[{cluster.severity}] {cluster.cluster_id} | {cluster.title} "
                f"(Score: {cluster.risk_score}/100)"
            )
            lines.append(f"  Rules Linked       : {', '.join(cluster.rule_ids)}")
            lines.append(f"  Findings Linked    : {', '.join(cluster.finding_ids)}")
            lines.append(f"  Affected Users     : {', '.join(cluster.affected_usernames)}")
            lines.append(f"  Source IPs         : {', '.join(cluster.source_ips)}")
            lines.append(f"  Source Files       : {', '.join(cluster.source_files)}")
            lines.append(
                f"  Timeline Window    : {cluster.window_start.strftime('%Y-%m-%d %H:%M:%S')} "
                f"-> {cluster.window_end.strftime('%Y-%m-%d %H:%M:%S')}"
            )
            lines.append(f"  Correlation Reason : {cluster.correlation_reason}")
            lines.append(f"  Explanation        : {cluster.explanation}")
            lines.append("  Correlated Event Timeline:")
            for ev in cluster.timeline_events:
                lines.append(
                    f"    - {ev.event_id} | {ev.timestamp.strftime('%Y-%m-%d %H:%M:%S')} | "
                    f"{ev.source_file}:{ev.row_number} | user={ev.username} | "
                    f"ip={ev.ip_address} | {ev.event_type} [{ev.status}]"
                )
            lines.append(sub)

    lines.append("")
    lines.append(f"INDIVIDUAL DETECTION FINDINGS ({len(result.findings)})")
    lines.append(sub)
    if not result.findings:
        lines.append("No suspicious findings detected.")
    else:
        for f in result.findings:
            lines.append(
                f"[{f.severity}] {f.finding_id} ({f.primary_event_id}) | {f.rule_id}: "
                f"{f.rule_name} (Score: {f.risk_score}/100)"
            )
            lines.append(f"  Users        : {', '.join(f.affected_usernames)}")
            lines.append(f"  Source IPs   : {', '.join(f.source_ips)}")
            lines.append(
                f"  Timestamps   : {f.window_start.strftime('%Y-%m-%d %H:%M:%S')} -> "
                f"{f.window_end.strftime('%Y-%m-%d %H:%M:%S')}"
            )
            lines.append(f"  Evidence     : {f.observed_evidence}")
            lines.append(f"  Severity Why : {f.severity_rationale}")
            lines.append(f"  Explanation  : {f.interpretation}")
            lines.append(sub)

    lines.append(divider)
    return "\n".join(lines)


def result_to_json(result: Day4AnalysisResult) -> str:
    payload = {
        "generated_at": result.generated_at,
        "rules_source": result.rules_source,
        "source_files": result.source_files,
        "metrics": {
            "total_rows_read": result.total_rows_read,
            "total_events_processed": result.total_events_processed,
            "skipped_rows": result.skipped_rows,
            "successful_login_count": result.successful_login_count,
            "failed_login_count": result.failed_login_count,
            "isolated_failed_login_count": result.isolated_failed_login_count,
            "correlated_event_count": result.correlated_event_count,
            "suspicious_finding_count": result.suspicious_finding_count,
            "high_risk_alert_count": result.high_risk_alert_count,
            "overall_risk_level": result.overall_risk_level,
            "affected_usernames": result.affected_usernames,
            "source_ips": result.source_ips,
        },
        "incident_clusters": [c.to_dict() for c in result.incident_clusters],
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2)


def run_cli_analysis(
    files: Sequence[Path],
    rules_path: Optional[Path] = None,
    threshold: Optional[int] = None,
    window: Optional[int] = None,
    json_out: Optional[Path] = None,
) -> int:
    try:
        result = analyze_log_files(
            file_paths=files,
            rules_path=rules_path,
            threshold_override=threshold,
            window_override=window,
        )
    except (LogFileValidationError, FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"\n[ERROR] {exc}")
        return 1
    except Exception as exc:
        print(f"\n[ERROR] Unexpected error during Day-4 correlation: {exc}")
        return 1

    print(format_day4_report(result))
    if json_out is not None:
        json_out.write_text(result_to_json(result), encoding="utf-8")
        print(f"\n[INFO] JSON correlation report saved to: {json_out}")
    return 0


def interactive_menu(rules_path: Optional[Path], threshold: Optional[int], window: Optional[int]) -> int:
    day4_dir = Path(__file__).resolve().parent
    day4_sample = day4_dir / "sample_logs.csv"
    day1_sample = day4_dir.parent / "Day-1" / "sample_logs.csv"

    while True:
        print("\n" + "=" * 66)
        print("  AI Security Log Analyzer Agent - Day 4 Event Correlator")
        print("  Drive Ready AI Agents | OPC Initiative 2026")
        print("=" * 66)
        print("1. Analyse Day-4 synthetic dataset (Day-4/sample_logs.csv)")
        print("2. Correlate BOTH Day-1 and Day-4 datasets together")
        print("3. Enter one or more custom CSV log file paths (comma-separated)")
        print("4. Exit")

        choice = input("\nSelect an option (1-4): ").strip()
        if choice == "1":
            run_cli_analysis([day4_sample], rules_path, threshold, window)
        elif choice == "2":
            files = [p for p in (day1_sample, day4_sample) if p.exists()]
            run_cli_analysis(files, rules_path, threshold, window)
        elif choice == "3":
            raw = input("Enter CSV file path(s) separated by commas: ").strip()
            if not raw:
                print("[WARN] No paths provided.")
                continue
            paths = [Path(p.strip().strip('"')) for p in raw.split(",") if p.strip()]
            run_cli_analysis(paths, rules_path, threshold, window)
        elif choice == "4":
            print("Exiting Day-4 Event Correlator.")
            return 0
        else:
            print("[WARN] Please enter 1, 2, 3, or 4.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI Security Log Analyzer Agent (Day-4) - Multi-Log Event Correlation"
    )
    parser.add_argument(
        "--files",
        "-f",
        nargs="+",
        type=Path,
        help="One or more CSV log files to correlate.",
    )
    parser.add_argument(
        "--rules",
        "-r",
        type=Path,
        default=get_default_rules_path(),
        help="Path to detection_rules.json configuration.",
    )
    parser.add_argument("--threshold", "-t", type=int, default=None, help="Override failed login threshold.")
    parser.add_argument("--window", "-w", type=int, default=None, help="Override detection time window (minutes).")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.files:
        return run_cli_analysis(
            files=args.files,
            rules_path=args.rules,
            threshold=args.threshold,
            window=args.window,
            json_out=args.json_out,
        )
    return interactive_menu(args.rules, args.threshold, args.window)


if __name__ == "__main__":
    sys.exit(main())

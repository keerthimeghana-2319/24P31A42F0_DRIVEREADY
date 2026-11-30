"""
Day-1 Entry Point (CLI)
Runs the Day-1 log reading, parsing, and repeated failed-login detection pipeline
and displays parsed logs, summary statistics, and evidence-backed alerts.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from detector import DetectionAlert, FailedLoginDetector
from log_parser import ParseReport, parse_logs
from log_reader import LogFileError


def get_default_sample_path() -> Path:
    """Return path to Day-1/sample_logs.csv relative to this file."""
    return Path(__file__).resolve().parent / "sample_logs.csv"


def display_results(report: ParseReport, alerts: Sequence[DetectionAlert], show_logs: bool = True) -> None:
    """Print parsed logs, summary metrics, and detected alerts in Windows CMD-safe ASCII."""
    divider = "=" * 76
    sub = "-" * 76

    print("\n" + divider)
    print("AI SECURITY LOG ANALYZER AGENT - DAY 1 REPORT")
    print(divider)
    print(f"Log File Analysed       : {report.source_file}")
    print(f"Total Records Read      : {report.total_lines}")
    print(f"Parsed Log Events       : {len(report.events)}")
    print(f"Skipped Blank/Bad Lines : {report.skipped_lines}")

    success_count = sum(1 for e in report.events if e.status == "SUCCESS")
    failed_count = sum(1 for e in report.events if e.status == "FAILED")
    print(f"Successful Logins       : {success_count}")
    print(f"Failed Logins           : {failed_count}")
    print(f"Repeated Failure Alerts : {len(alerts)}")

    if report.warnings:
        print("\nPARSING WARNINGS")
        print(sub)
        for warning in report.warnings:
            print(f"  - {warning}")

    if show_logs and report.events:
        print("\nPARSED SECURITY LOGS")
        print(sub)
        print(
            f"{'Line':<5} {'Timestamp':<20} {'Username':<16} {'IP Address':<16} {'Event Type':<14} {'Status'}"
        )
        print(sub)
        for ev in report.events:
            print(
                f"{ev.line_number:<5} {ev.timestamp_raw:<20} {ev.username:<16} "
                f"{ev.ip_address:<16} {ev.event_type:<14} {ev.status}"
            )

    print("\nDETECTED REPEATED FAILED LOGIN ALERTS")
    print(sub)
    if not alerts:
        print("No repeated failed login bursts exceeded the threshold.")
    else:
        for alert in alerts:
            print(f"[{alert.alert_id}] {alert.rule_name}")
            print(f"  Username       : {alert.username}")
            print(f"  Source IP      : {alert.ip_address}")
            print(f"  Failure Count  : {alert.failure_count} (within {alert.window_minutes} min window)")
            print(f"  Time Span      : {alert.first_seen} -> {alert.last_seen}")
            print(f"  Evidence Lines : {', '.join(str(n) for n in alert.evidence_lines)}")
            print(f"  Explanation    : {alert.explanation}")
            print(sub)

    print(divider)


def run_pipeline(file_path: Path, threshold: int, window: int, hide_logs: bool = False) -> int:
    """Execute Day-1 log analysis pipeline and handle errors cleanly."""
    try:
        report = parse_logs(file_path)
        detector = FailedLoginDetector(threshold=threshold, window_minutes=window)
        alerts = detector.detect_repeated_failures(report.events)
        display_results(report, alerts, show_logs=not hide_logs)
        return 0
    except (LogFileError, ValueError) as exc:
        print(f"\n[ERROR] {exc}")
        return 1
    except Exception as exc:
        print(f"\n[ERROR] Unexpected error: {exc}")
        return 1


def interactive_cli(threshold: int, window: int) -> int:
    """Beginner-friendly CLI menu for Day-1 log analysis."""
    sample_path = get_default_sample_path()
    while True:
        print("\n" + "=" * 60)
        print("  AI Security Log Analyzer Agent - Day 1 CLI")
        print("  Aditya University | Drive Ready OPC Initiative 2026")
        print("=" * 60)
        print(f"Settings: threshold={threshold} failed logins, window={window} mins")
        print("1. Analyse default sample log file (sample_logs.csv)")
        print("2. Enter a custom .csv or .txt log file path")
        print("3. Change threshold and time window")
        print("4. Exit")

        choice = input("\nSelect option (1-4): ").strip()
        if choice == "1":
            run_pipeline(sample_path, threshold, window)
        elif choice == "2":
            user_input = input("Enter path to .csv or .txt log file: ").strip().strip('"')
            if not user_input:
                print("[WARN] No file path entered.")
                continue
            run_pipeline(Path(user_input), threshold, window)
        elif choice == "3":
            try:
                t_raw = input(f"New threshold (>= 2, current={threshold}): ").strip()
                w_raw = input(f"New window in minutes (> 0, current={window}): ").strip()
                new_t = int(t_raw) if t_raw else threshold
                new_w = int(w_raw) if w_raw else window
                FailedLoginDetector(threshold=new_t, window_minutes=new_w)
                threshold, window = new_t, new_w
                print("[INFO] Settings updated.")
            except ValueError as exc:
                print(f"[ERROR] Invalid setting: {exc}")
        elif choice == "4":
            print("Goodbye! Day-1 analysis complete.")
            return 0
        else:
            print("[WARN] Please enter 1, 2, 3, or 4.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Day-1 AI Security Log Analyzer Agent - Basic Log Parsing & Failed Login Detection"
    )
    parser.add_argument("--file", "-f", type=Path, help="Path to .csv or .txt log file.")
    parser.add_argument("--threshold", "-t", type=int, default=3, help="Failed login threshold (default: 3).")
    parser.add_argument("--window", "-w", type=int, default=15, help="Time window in minutes (default: 15).")
    parser.add_argument("--hide-logs", action="store_true", help="Hide full parsed log table.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        FailedLoginDetector(threshold=args.threshold, window_minutes=args.window)
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return 1

    if args.file is not None:
        return run_pipeline(args.file, args.threshold, args.window, hide_logs=args.hide_logs)
    return interactive_cli(args.threshold, args.window)


if __name__ == "__main__":
    sys.exit(main())

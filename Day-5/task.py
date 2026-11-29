"""
Day 5 CLI - AI-Powered Security Investigation Agent
AI Security Log Analyzer Agent | Aditya University - Drive Ready OPC 2026
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

DAY5_DIR = Path(__file__).resolve().parent
DAY4_DIR = DAY5_DIR.parent / "Day-4"
for _p in (str(DAY5_DIR), str(DAY4_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ai_analyzer import (  # noqa: E402
    AIInvestigationReport,
    AISecurityInvestigationAgent,
    get_llm_status,
)
from event_correlator import (  # noqa: E402
    Day4AnalysisResult,
    LogFileValidationError,
    analyze_log_files,
)


def format_investigation_report(report: AIInvestigationReport) -> str:
    divider = "=" * 78
    sub = "-" * 78
    lines: List[str] = [
        divider,
        "AI SECURITY LOG ANALYZER AGENT - DAY 5 INVESTIGATION REPORT",
        divider,
        f"Incident Title  : {report.incident_title}",
        f"Analysis Mode   : {report.analysis_mode}",
        f"Privacy/Consent : {report.consent_status}",
    ]
    if report.api_notice:
        lines.append(f"Service Notice  : {report.api_notice}")

    lines.extend(["", "EXECUTIVE SUMMARY", sub, report.executive_summary])

    lines.extend(["", "OBSERVED FACTS", sub])
    for item in report.observed_facts or ["None recorded."]:
        lines.append(f"  * {item}")

    lines.extend(["", "SUPPORTING EVIDENCE", sub])
    for item in report.supporting_evidence or ["None recorded."]:
        lines.append(f"  - {item}")

    lines.extend(["", "POSSIBLE EXPLANATIONS (ANALYTICAL INTERPRETATION)", sub])
    for item in report.possible_explanations or ["None recorded."]:
        lines.append(f"  ? {item}")

    lines.extend(["", "RISK ASSESSMENT", sub, report.risk_assessment])

    lines.extend(["", "DEFENSIVE RECOMMENDATIONS", sub])
    for idx, rec in enumerate(report.defensive_recommendations, start=1):
        lines.append(f"  {idx}. {rec}")

    lines.extend(["", "INVESTIGATION LIMITATIONS", sub])
    for lim in report.investigation_limitations:
        lines.append(f"  ! {lim}")

    lines.append(divider)
    return "\n".join(lines)


def interactive_qa_loop(
    agent: AISecurityInvestigationAgent,
    analysis_result: Day4AnalysisResult,
    allow_external_ai: bool,
) -> None:
    print("\nInteractive Security Q&A (type 'exit' or press Enter on blank line to finish)")
    print("Suggested questions:")
    print("  - What are the most suspicious findings?")
    print("  - Which accounts require further investigation?")
    print("  - Why was this event classified as high risk?")
    print("  - What defensive steps should be considered?")
    print("  - Summarize the authentication activity.")

    while True:
        question = input("\nAsk a security question: ").strip()
        if not question or question.lower() in {"exit", "quit", "q"}:
            break
        qa = agent.answer_security_question(
            question=question,
            analysis_result=analysis_result,
            allow_external_ai=allow_external_ai,
        )
        print("\n" + "-" * 78)
        print(f"Mode : {qa.analysis_mode}")
        print(qa.answer)
        if qa.cited_evidence:
            print(f"Cited Evidence : {', '.join(qa.cited_evidence)}")
        print(f"Limitation     : {qa.limitations}")
        print("-" * 78)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AI Security Log Analyzer Agent (Day-5) - Investigation & Q&A CLI"
    )
    parser.add_argument(
        "--files",
        "-f",
        nargs="+",
        type=Path,
        default=[DAY4_DIR / "sample_logs.csv"],
        help="CSV log file(s) to investigate (default: Day-4/sample_logs.csv).",
    )
    parser.add_argument(
        "--consent-ai",
        action="store_true",
        help="Explicitly consent to send redacted finding summaries to configured LLM API.",
    )
    parser.add_argument(
        "--question",
        "-q",
        type=str,
        default=None,
        help="Ask a single security question non-interactively and exit.",
    )
    parser.add_argument(
        "--interactive",
        "-i",
        action="store_true",
        help="Start interactive security Q&A session after printing the report.",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    llm_status = get_llm_status()
    print(
        f"[INFO] LLM Config Status: key_configured={llm_status['api_key_configured']}, "
        f"sdk_installed={llm_status['sdk_installed']}, consent_granted={args.consent_ai}"
    )

    try:
        analysis_result = analyze_log_files(args.files)
    except (LogFileValidationError, FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}")
        return 1

    agent = AISecurityInvestigationAgent()
    report = agent.investigate(
        analysis_result,
        allow_external_ai=args.consent_ai,
        redact_ips=True,
        redact_usernames=False,
    )
    print(format_investigation_report(report))

    if args.json_out is not None:
        args.json_out.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        print(f"\n[INFO] Investigation JSON saved to: {args.json_out}")

    if args.question:
        qa = agent.answer_security_question(
            args.question,
            analysis_result,
            allow_external_ai=args.consent_ai,
        )
        print("\nQ&A RESPONSE")
        print("-" * 78)
        print(f"Question : {qa.question}")
        print(f"Mode     : {qa.analysis_mode}")
        print(qa.answer)
        if qa.cited_evidence:
            print(f"Cited    : {', '.join(qa.cited_evidence)}")
        print(f"Notes    : {qa.limitations}")

    if args.interactive:
        interactive_qa_loop(agent, analysis_result, allow_external_ai=args.consent_ai)

    return 0


if __name__ == "__main__":
    sys.exit(main())

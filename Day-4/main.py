"""
Day-4 Main Application: Interactive Tool-Calling SOC Agent CLI
Loads and analyses a log file using Day-1 and Day-2 modules, then starts an
interactive chat session with the LangChain + Groq tool-calling agent.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from agent import SecurityToolCallingAgent, print_agent_trace
from tools import load_and_analyze_log_file

DAY4_DIR = Path(__file__).resolve().parent
DEFAULT_SAMPLE_LOG = DAY4_DIR.parent / "Day-3" / "sample_logs" / "sample_auth_events.csv"


def run_interactive_chat(agent: SecurityToolCallingAgent, show_trace: bool) -> int:
    print("\nInteractive SOC Agent Chat")
    print("Example prompts:")
    print("  - What CRITICAL alerts do we have?")
    print("  - Check activity for user admin")
    print("  - Check IP 198.51.100.77")
    print("  - Log the most severe incident to the sheet.")
    print("Commands: 'trace' to print last tool trace or toggle trace mode, 'exit' to quit.\n")

    last_messages = []
    while True:
        try:
            user_input = input("You> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting Day-4 Agent.")
            return 0

        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit", "q"}:
            print("Goodbye! Day-4 session ended.")
            return 0
        if user_input.lower() == "trace":
            if last_messages:
                print_agent_trace(last_messages)
            show_trace = not show_trace
            print(f"[INFO] Auto-trace mode is now: {'ON' if show_trace else 'OFF'}")
            continue

        result = agent.ask(user_input)
        last_messages = result.messages
        print(f"\nAgent> {result.answer}\n")
        if show_trace and result.messages:
            print_agent_trace(result.messages)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Day-4 AI Security Log Analyzer Agent (LangChain Tool-Calling + Sheets)"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=Path,
        default=DEFAULT_SAMPLE_LOG,
        help="Path to .csv or .txt log file to analyse (default: Day-3/sample_logs/sample_auth_events.csv).",
    )
    parser.add_argument(
        "--query",
        "-q",
        type=str,
        default=None,
        help="Ask a single question non-interactively and exit.",
    )
    parser.add_argument(
        "--trace",
        action="store_true",
        help="Display full LangChain message and tool-call trace (m.pretty_print()).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        ctx = load_and_analyze_log_file(args.file)
    except Exception as exc:
        print(f"[ERROR] Could not load/analyse log file '{args.file}': {exc}")
        return 1

    print("=" * 72)
    print("AI SECURITY LOG ANALYZER AGENT - DAY 4 TOOL-CALLING AGENT")
    print("=" * 72)
    print(
        f"Loaded '{ctx.source_file}': {ctx.total_events} events, "
        f"{len(ctx.alerts)} alerts, {len(ctx.incidents)} correlated incidents."
    )

    agent = SecurityToolCallingAgent()

    if args.query:
        res = agent.ask(args.query)
        print(f"\nAgent> {res.answer}\n")
        if args.trace and res.messages:
            print_agent_trace(res.messages)
        return 0

    return run_interactive_chat(agent, show_trace=args.trace)


if __name__ == "__main__":
    sys.exit(main())

"""
Day-6 Main Application: Visualize, Stream Updates, and Interactive SOC Router CLI
- Loads Day-3 synthetic logs so Day-4 tools have live data
- Initializes Day-5 ChromaDB SOC playbook
- Saves Day-6/workflow_graph.png via draw_mermaid_png() (with draw_mermaid() fallback)
- Runs the 4-branch streaming test suite and launches interactive CLI chat
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence, Tuple

DAY6_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY6_DIR.parent
DAY5_DIR = PROJECT_ROOT / "Day-5"
DAY4_DIR = PROJECT_ROOT / "Day-4"

for _p in (str(DAY6_DIR), str(DAY5_DIR), str(DAY4_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from knowledge_base import get_playbook_collection  # noqa: E402
from tools import load_and_analyze_log_file  # noqa: E402
from workflow import graph  # noqa: E402

SAMPLE_LOG_PATH = PROJECT_ROOT / "Day-3" / "sample_logs" / "sample_auth_events.csv"
GRAPH_IMAGE_PATH = DAY6_DIR / "workflow_graph.png"

FOUR_BRANCH_TESTS: Tuple[Tuple[str, str], ...] = (
    ("What CRITICAL alerts do we have?", "log_query"),
    ("What is our SLA for HIGH alerts?", "policy_faq"),
    ("Log INC-001 as a CRITICAL brute-force incident.", "incident_log"),
    ("Good morning!", "other"),
)


def save_workflow_diagram(output_path: Path = GRAPH_IMAGE_PATH) -> None:
    """Save Mermaid PNG diagram of the compiled LangGraph workflow, with text fallback."""
    graph_drawable = graph.get_graph()
    try:
        png_bytes = graph_drawable.draw_mermaid_png()
        output_path.write_bytes(png_bytes)
        print(f"[INFO] Saved LangGraph workflow diagram to: {output_path.name}")
    except Exception as exc:
        print(f"[WARN] Could not render Mermaid PNG ({type(exc).__name__}); printing Mermaid text:")
        print(graph_drawable.draw_mermaid())


def stream_query(message: str) -> Tuple[str, str]:
    """Stream graph updates step-by-step and return (classified_intent, final_reply)."""
    classified_intent = ""
    final_reply = ""
    for update in graph.stream({"message": message}, stream_mode="updates"):
        for node_name, node_data in update.items():
            if "intent" in node_data:
                classified_intent = node_data["intent"]
                print(f"  [Node: {node_name}] -> intent='{classified_intent}'")
            if "reply" in node_data:
                final_reply = node_data["reply"]
                preview = final_reply.replace("\n", " ")[:120]
                print(f"  [Node: {node_name}] -> reply='{preview}...'")
    return classified_intent, final_reply


def run_built_in_branch_tests() -> bool:
    """Execute and verify all 4 LangGraph routing branches."""
    print("\n" + "=" * 72)
    print("RUNNING 4-BRANCH LANGGRAPH ROUTER TEST SUITE")
    print("=" * 72)
    passed = 0
    for idx, (msg, expected_intent) in enumerate(FOUR_BRANCH_TESTS, start=1):
        print(f"\nTest {idx}/4: \"{msg}\" (Expected route: {expected_intent})")
        actual_intent, reply = stream_query(msg)
        ok = actual_intent == expected_intent
        if ok:
            passed += 1
        print(f"  Result: {'PASS' if ok else 'FAIL'} (Routed to: {actual_intent})")
        print(f"  Final Reply:\n{reply}")
    print("\n" + "-" * 72)
    print(f"4-BRANCH SUITE RESULT: {passed}/{len(FOUR_BRANCH_TESTS)} Passed")
    print("=" * 72)
    return passed == len(FOUR_BRANCH_TESTS)


def interactive_cli() -> int:
    print("\nInteractive LangGraph SOC Router CLI (type 'exit' to quit)")
    while True:
        try:
            user_input = input("\nYou> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting Day-6 Router.")
            return 0
        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit", "q"}:
            print("Goodbye! Day-6 session complete.")
            return 0

        _, reply = stream_query(user_input)
        print(f"\nAgent> {reply}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Day-6 AI Security Log Analyzer Agent (LangGraph Router + Specialist Agents)"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=Path,
        default=SAMPLE_LOG_PATH,
        help="CSV/TXT log file to load for live log tools.",
    )
    parser.add_argument(
        "--tests-only",
        action="store_true",
        help="Save diagram, run the 4-branch streaming test suite, and exit.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    ctx = load_and_analyze_log_file(args.file)
    col = get_playbook_collection()

    print("=" * 72)
    print("AI SECURITY LOG ANALYZER AGENT - DAY 6 LANGGRAPH ROUTER")
    print("=" * 72)
    print(f"Loaded Logs       : {ctx.source_file} ({ctx.total_events} events, {len(ctx.alerts)} alerts)")
    print(f"Playbook Chunks   : {col.count()}")
    save_workflow_diagram()

    all_ok = run_built_in_branch_tests()
    if args.tests_only:
        return 0 if all_ok else 1

    return interactive_cli()


if __name__ == "__main__":
    sys.exit(main())

"""
Day-5 Main Application: Interactive Multi-Thread SOC Agent CLI
Demonstrates two isolated analyst threads (`analyst_1` and `analyst_2`),
ChromaDB playbook RAG, and interactive thread switching (`/thread <id>`).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from agent import chat, load_default_sample_logs
from knowledge_base import get_embedding_mode, get_playbook_collection
from tools import load_and_analyze_log_file


def run_multi_thread_demo() -> None:
    """Demonstrate isolated conversation memory across two analyst threads."""
    print("\n" + "=" * 72)
    print("MULTI-THREAD MEMORY DEMONSTRATION (analyst_1 vs analyst_2)")
    print("=" * 72)

    print("\n[Thread: analyst_1] User: Hi, I am Priya investigating user admin.ops.")
    print(f"[Thread: analyst_1] Agent: {chat('analyst_1', 'Hi, I am Priya investigating user admin.ops.')}")

    print("\n[Thread: analyst_2] User: Check activity for user kiran.rao.")
    print(f"[Thread: analyst_2] Agent: {chat('analyst_2', 'Check activity for user kiran.rao.')}")

    print("\n[Thread: analyst_1] User: Which user was I investigating, and what is the SLA for CRITICAL alerts?")
    print(
        f"[Thread: analyst_1] Agent: "
        f"{chat('analyst_1', 'Which user was I investigating, and what is the SLA for CRITICAL alerts?')}"
    )

    print("\n[Thread: analyst_2] User: What is my name and which user was I checking?")
    print(
        f"[Thread: analyst_2] Agent: "
        f"{chat('analyst_2', 'What is my name and which user was I checking?')}"
    )
    print("=" * 72)


def interactive_loop(initial_thread: str = "analyst_1") -> int:
    current_thread = initial_thread
    print("\nInteractive SOC Agent Chat (with Thread Memory & Playbook RAG)")
    print("Commands:")
    print("  /thread <name>  -> switch conversation thread (e.g., /thread analyst_2)")
    print("  /demo           -> run the 2-thread isolation demo")
    print("  exit            -> quit\n")

    while True:
        try:
            user_input = input(f"[{current_thread}] You> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting Day-5 Agent.")
            return 0

        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit", "q"}:
            print("Goodbye! Day-5 session ended.")
            return 0
        if user_input.startswith("/thread"):
            parts = user_input.split(maxsplit=1)
            if len(parts) < 2 or not parts[1].strip():
                print("[WARN] Usage: /thread <thread_id>")
                continue
            current_thread = parts[1].strip()
            print(f"[INFO] Switched to thread '{current_thread}'.")
            continue
        if user_input.lower() == "/demo":
            run_multi_thread_demo()
            continue

        reply = chat(current_thread, user_input)
        print(f"\n[{current_thread}] Agent> {reply}\n")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Day-5 AI Security Log Analyzer Agent (Thread Memory + ChromaDB RAG)"
    )
    parser.add_argument(
        "--file",
        "-f",
        type=Path,
        default=None,
        help="Optional CSV/TXT log file to analyse (defaults to Day-3/sample_logs/sample_auth_events.csv).",
    )
    parser.add_argument(
        "--thread",
        "-t",
        type=str,
        default="analyst_1",
        help="Initial conversation thread ID (default: analyst_1).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the automated multi-thread isolation demo and exit.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.file is not None:
        load_and_analyze_log_file(args.file)
    else:
        load_default_sample_logs()

    col = get_playbook_collection()
    print("=" * 72)
    print("AI SECURITY LOG ANALYZER AGENT - DAY 5 (THREAD MEMORY + RAG)")
    print("=" * 72)
    print(f"ChromaDB Playbook Chunks : {col.count()} ({get_embedding_mode()})")

    if args.demo:
        run_multi_thread_demo()
        return 0

    return interactive_loop(initial_thread=args.thread)


if __name__ == "__main__":
    sys.exit(main())

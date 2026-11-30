"""
Day-5 Automated Sign-Off Evaluation Runner
Loads Day-5/tests.csv and runs each question on a fresh `thread_id`
so test cases remain independent. Prints PASS/FAIL and overall pass rate.
"""

from __future__ import annotations

import csv
import sys
import time
import uuid
from pathlib import Path

from agent import chat, load_default_sample_logs
from knowledge_base import get_embedding_mode, get_playbook_collection

DAY5_DIR = Path(__file__).resolve().parent
TESTS_CSV = DAY5_DIR / "tests.csv"


def matches_requirement(reply: str, must_include: str) -> bool:
    """Check whether reply matches at least one `|`-separated expected token (case-insensitive)."""
    lowered_reply = (reply or "").lower()
    alternatives = [alt.strip().lower() for alt in must_include.split("|") if alt.strip()]
    return any(token in lowered_reply for token in alternatives)


def run_evaluation(tests_path: Path = TESTS_CSV) -> int:
    if not tests_path.exists():
        print(f"[ERROR] Evaluation file not found: {tests_path}")
        return 1

    sample_path = load_default_sample_logs()
    col = get_playbook_collection()
    print("=" * 72)
    print("DAY-5 AUTOMATED SIGN-OFF EVALUATION")
    print("=" * 72)
    print(f"Loaded Sample Logs : {sample_path.name}")
    print(f"Playbook Chunks    : {col.count()} ({get_embedding_mode()})")
    print("-" * 72)

    with tests_path.open("r", encoding="utf-8", newline="") as handle:
        cases = list(csv.DictReader(handle))

    passed = 0
    total = len(cases)

    for idx, row in enumerate(cases, start=1):
        question = (row.get("question") or "").strip()
        expected = (row.get("must_include") or "").strip()
        fresh_thread = f"eval_{idx}_{uuid.uuid4().hex[:6]}"

        reply = chat(fresh_thread, question)
        ok = matches_requirement(reply, expected)
        if ok:
            passed += 1
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] Test {idx:02d}/{total:02d}: {question}")
        if not ok:
            print(f"         Expected one of: {expected}")
            print(f"         Actual reply   : {reply}")
        else:
            preview = reply.replace("\n", " ")[:120]
            print(f"         Reply preview  : {preview}...")
        time.sleep(0.3)

    rate = (passed / total * 100.0) if total else 0.0
    print("-" * 72)
    print(f"FINAL RESULT: {passed}/{total} Passed ({rate:.1f}%)")
    print("=" * 72)
    return 0 if rate >= 80.0 else 1


if __name__ == "__main__":
    sys.exit(run_evaluation())

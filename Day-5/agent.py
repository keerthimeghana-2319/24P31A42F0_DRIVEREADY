"""
Day-5 Module 3: Single SOC Agent with Thread Memory (InMemorySaver) + RAG + Day-4 Tools
Combines:
- Day-4 tools: check_ip_activity, check_user_activity, get_severity_summary, log_incident
- Day-5 RAG tool: search_security_playbook (ChromaDB)
- LangGraph checkpointer: InMemorySaver() for isolated per-thread conversation memory
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, List, Optional

import groq
from langchain.agents import create_agent
from langchain_groq import ChatGroq
from langgraph.checkpoint.memory import InMemorySaver

DAY5_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY5_DIR.parent
DAY4_DIR = PROJECT_ROOT / "Day-4"
DAY2_DIR = PROJECT_ROOT / "Day-2"

for _path in (str(DAY5_DIR), str(DAY4_DIR), str(DAY2_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from rag_tool import search_security_playbook  # noqa: E402
from tools import (  # noqa: E402
    check_ip_activity,
    check_user_activity,
    get_severity_summary,
    load_and_analyze_log_file,
    log_incident,
)
from utils import load_groq_settings  # noqa: E402

SYSTEM = """You are a defensive Cybersecurity Operations (SOC) AI Agent with conversation memory and access to both live log tools and the SOC security playbook.

STRICT OPERATING RULES:
1. For any question about analysed alerts, usernames, IPs, severities, or logging incidents, ALWAYS use your log tools (`check_ip_activity`, `check_user_activity`, `get_severity_summary`, `log_incident`). Never guess counts or alert details.
2. For any question about SOC policies, escalation SLAs, incident response procedures, data privacy, or retention rules, ALWAYS call `search_security_playbook` and answer ONLY from what it returns.
3. If a policy or procedural question is NOT covered in the retrieved playbook results (for example: HR policies, office hours, hardware budgets, or unrelated topics), respond clearly with:
   "That is not covered in our security playbook; please check with the SOC lead."
   Do NOT invent or extrapolate policies.
4. Keep replies concise, grounded in tool output, and strictly read-only (never claim to block IPs, disable accounts, or modify real systems)."""

ALL_DAY5_TOOLS = [
    check_ip_activity,
    check_user_activity,
    get_severity_summary,
    log_incident,
    search_security_playbook,
]

_CHECKPOINTER = InMemorySaver()
_AGENT: Optional[Any] = None
_ACTIVE_MODEL: str = ""


def load_default_sample_logs() -> Path:
    """Ensure Day-3 synthetic logs are loaded so Day-4 tools have real analysed data."""
    sample_path = PROJECT_ROOT / "Day-3" / "sample_logs" / "sample_auth_events.csv"
    load_and_analyze_log_file(sample_path)
    return sample_path


def get_agent():
    """Build or return the singleton Day-5 agent backed by InMemorySaver."""
    global _AGENT, _ACTIVE_MODEL
    settings = load_groq_settings()
    if settings["key_configured"] != "true":
        raise RuntimeError(
            "GROQ_API_KEY is missing or still set to a placeholder in .env."
        )

    if _AGENT is None or _ACTIVE_MODEL != settings["model"]:
        llm = ChatGroq(
            model=settings["model"],
            api_key=settings["api_key"],
            temperature=0.2,
            max_retries=3,
        )
        _AGENT = create_agent(
            model=llm,
            tools=ALL_DAY5_TOOLS,
            system_prompt=SYSTEM,
            checkpointer=_CHECKPOINTER,
        )
        _ACTIVE_MODEL = settings["model"]
    return _AGENT


def chat(thread_id: str, text: str) -> str:
    """
    Send a user message on a specific `thread_id` so conversation memory is
    preserved per analyst thread and isolated across different thread IDs.
    """
    cleaned = (text or "").strip()
    if not cleaned:
        return "Please enter a non-empty message."

    tid = (thread_id or "default").strip() or "default"
    try:
        agent = get_agent()
        result = agent.invoke(
            {"messages": [{"role": "user", "content": cleaned}]},
            config={"configurable": {"thread_id": tid}},
        )
        messages: List[Any] = result.get("messages", [])
        if not messages:
            return "Agent returned no response."
        last = messages[-1]
        content = getattr(last, "content", "")
        if isinstance(content, list):
            return "\n".join(
                part.get("text", str(part)) if isinstance(part, dict) else str(part)
                for part in content
            ).strip()
        return str(content).strip()
    except RuntimeError as exc:
        return f"[Configuration Notice] {exc}"
    except groq.RateLimitError:
        return "Groq API rate limit (429) reached after retries. Please wait a moment and try again."
    except groq.AuthenticationError:
        return "Groq API authentication failed. Please verify GROQ_API_KEY in .env."
    except (groq.APIConnectionError, groq.APITimeoutError) as exc:
        return f"Network or timeout error reaching Groq API ({type(exc).__name__})."
    except Exception as exc:
        return f"Agent error ({type(exc).__name__}): {exc}"

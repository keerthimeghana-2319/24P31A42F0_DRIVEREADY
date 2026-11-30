"""
Day-6 Module 2: Focused Specialist Agents
Builds three small, single-responsibility agents using LangChain's create_agent
and ChatGroq (temperature=0.2, max_retries=3):
1. log_agent      -> [check_ip_activity, check_user_activity, get_severity_summary]
2. policy_agent   -> [search_security_playbook]
3. incident_agent -> [get_severity_summary, log_incident]
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

from langchain.agents import create_agent
from langchain_groq import ChatGroq

DAY6_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DAY6_DIR.parent
DAY5_DIR = PROJECT_ROOT / "Day-5"
DAY4_DIR = PROJECT_ROOT / "Day-4"
DAY2_DIR = PROJECT_ROOT / "Day-2"

for _path in (str(DAY6_DIR), str(DAY5_DIR), str(DAY4_DIR), str(DAY2_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from rag_tool import search_security_playbook  # noqa: E402
from tools import (  # noqa: E402
    check_ip_activity,
    check_user_activity,
    get_severity_summary,
    log_incident,
)
from utils import load_groq_settings  # noqa: E402

LOG_AGENT_PROMPT = """You are a focused Log Investigation Specialist Agent.
- Use ONLY `check_ip_activity`, `check_user_activity`, and `get_severity_summary` to inspect analysed log alerts and incidents.
- NEVER guess counts, IPs, usernames, or alert IDs.
- You cannot log incidents or modify trackers.
- Present findings concisely as potentially suspicious indicators requiring human verification."""

POLICY_AGENT_PROMPT = """You are a focused SOC Policy & Playbook Specialist Agent.
- ALWAYS call `search_security_playbook` to answer questions about SOC policies, escalation SLAs, or incident response procedures.
- Answer ONLY from the retrieved playbook facts.
- If the answer is not covered in the retrieved playbook text, clearly state:
  "That is not covered in our security playbook; please check with the SOC lead."
- Never invent policies or SLA numbers."""

INCIDENT_AGENT_PROMPT = """You are a focused Incident Logging Specialist Agent.
- When the user asks to log an incident (e.g., "Log INC-001...") without providing every field, ALWAYS call `get_severity_summary` FIRST to look up the real username, source_ip, category, severity, and event_count from the analysed logs.
- Once all 8 fields (`incident_id`, `category`, `severity`, `username`, `source_ip`, `event_count`, `summary`, `recommended_action`) are known, immediately call `log_incident` with a strictly defensive `recommended_action` (e.g., verify with account owner, check change tickets, review MFA; never recommend auto-blocking IPs without human approval).
- After calling `log_incident`, confirm the saved incident ID, severity, user/IP, and storage destination (Google Sheets or local CSV fallback) back to the analyst.
- Stay strictly read-only on systems; never claim to block IPs or disable accounts."""


def get_groq_llm(temperature: float = 0.2, max_retries: int = 3) -> ChatGroq:
    """Create a ChatGroq instance from project root .env settings."""
    settings = load_groq_settings()
    if settings["key_configured"] != "true":
        raise RuntimeError(
            "GROQ_API_KEY is missing or set to a placeholder in .env."
        )
    return ChatGroq(
        model=settings["model"],
        api_key=settings["api_key"],
        temperature=temperature,
        max_retries=max_retries,
    )


def build_log_agent(llm: ChatGroq | None = None):
    model = llm or get_groq_llm()
    return create_agent(
        model=model,
        tools=[check_ip_activity, check_user_activity, get_severity_summary],
        system_prompt=LOG_AGENT_PROMPT,
    )


def build_policy_agent(llm: ChatGroq | None = None):
    model = llm or get_groq_llm()
    return create_agent(
        model=model,
        tools=[search_security_playbook],
        system_prompt=POLICY_AGENT_PROMPT,
    )


def build_incident_agent(llm: ChatGroq | None = None):
    model = llm or get_groq_llm()
    return create_agent(
        model=model,
        tools=[get_severity_summary, log_incident],
        system_prompt=INCIDENT_AGENT_PROMPT,
    )


def extract_agent_reply(response: Dict[str, Any]) -> str:
    """Safely extract the final text reply from a LangChain agent response dict."""
    messages = response.get("messages", [])
    if not messages:
        return "Specialist agent returned no output."
    last = messages[-1]
    content = getattr(last, "content", "")
    if isinstance(content, list):
        return "\n".join(
            part.get("text", str(part)) if isinstance(part, dict) else str(part)
            for part in content
        ).strip()
    return str(content).strip()

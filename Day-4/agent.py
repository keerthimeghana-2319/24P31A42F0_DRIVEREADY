"""
Day-4 Module 4: LangChain Tool-Calling Agent (ChatGroq + Trace Viewer)
Connects ChatGroq with the 4 cybersecurity @tool functions via LangChain's
create_agent() and provides trace inspection with m.pretty_print().
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List

import groq
from langchain.agents import create_agent
from langchain_groq import ChatGroq

from tools import ALL_TOOLS
from utils import load_groq_settings

SYSTEM_PROMPT = """You are a defensive Cybersecurity Operations (SOC) AI Agent.

STRICT RULES:
1. Always use your tools (`check_ip_activity`, `check_user_activity`, `get_severity_summary`, `log_incident`) to look up alerts, incidents, IPs, usernames, and severities. NEVER guess numbers, counts, or alert details.
2. Before calling `log_incident`, use your lookup tools if needed so all 8 required fields (`incident_id`, `category`, `severity`, `username`, `source_ip`, `event_count`, `summary`, `recommended_action`) are accurately known.
3. After calling `log_incident`, confirm the saved incident details and storage destination back to the user.
4. Keep replies concise, clear, and strictly read-only/defensive. Never claim to block IP addresses, disable accounts, or modify real systems.
5. Never treat a single suspicious indicator as proof of a confirmed attack; describe findings as potentially suspicious requiring human verification."""


@dataclass
class AgentTurnResult:
    """Result from a single agent interaction turn."""

    answer: str
    messages: List[Any] = field(default_factory=list)
    used_fallback: bool = False
    notice: str = ""


def print_agent_trace(messages: List[Any]) -> None:
    """Print every Human, AI, and Tool message using LangChain's m.pretty_print()."""
    if not messages:
        print("[INFO] No agent trace messages recorded for this turn.")
        return
    print("\n" + "=" * 72)
    print("AGENT TOOL-CALLING TRACE")
    print("=" * 72)
    for msg in messages:
        if hasattr(msg, "pretty_print"):
            msg.pretty_print()
        else:
            print(msg)
    print("=" * 72)


class SecurityToolCallingAgent:
    """Wraps LangChain create_agent(ChatGroq, tools) with polite error handling."""

    def __init__(self, temperature: float = 0.2, max_retries: int = 3) -> None:
        self.temperature = temperature
        self.max_retries = max_retries
        self._agent = None
        self._model_name = ""

    def _ensure_agent(self) -> tuple[bool, str]:
        settings = load_groq_settings()
        if settings["key_configured"] != "true":
            return (
                False,
                "GROQ_API_KEY is missing or still set to a placeholder in .env. "
                "Add a valid key to .env to chat with the live Groq agent, or test tools locally.",
            )

        if self._agent is None or self._model_name != settings["model"]:
            llm = ChatGroq(
                model=settings["model"],
                api_key=settings["api_key"],
                temperature=self.temperature,
                max_retries=self.max_retries,
            )
            self._agent = create_agent(
                model=llm,
                tools=ALL_TOOLS,
                system_prompt=SYSTEM_PROMPT,
            )
            self._model_name = settings["model"]
        return True, f"Connected to Groq model '{self._model_name}'."

    def ask(self, user_query: str) -> AgentTurnResult:
        """Send a user query to the tool-calling agent with safe rate-limit/API error handling."""
        cleaned = (user_query or "").strip()
        if not cleaned:
            return AgentTurnResult(answer="Please enter a question or command for the security agent.")

        ready, status_msg = self._ensure_agent()
        if not ready or self._agent is None:
            return AgentTurnResult(
                answer=status_msg,
                used_fallback=True,
                notice="Groq API key not configured.",
            )

        try:
            response = self._agent.invoke({"messages": [{"role": "user", "content": cleaned}]})
            messages = response.get("messages", [])
            final_text = ""
            if messages:
                last = messages[-1]
                content = getattr(last, "content", "")
                if isinstance(content, list):
                    final_text = "\n".join(
                        part.get("text", str(part)) if isinstance(part, dict) else str(part)
                        for part in content
                    ).strip()
                else:
                    final_text = str(content).strip()

            return AgentTurnResult(
                answer=final_text or "Agent completed with an empty response.",
                messages=messages,
                used_fallback=False,
                notice=status_msg,
            )
        except groq.RateLimitError:
            return AgentTurnResult(
                answer=(
                    "Groq API rate limit (429) reached even after retries. Please wait a few seconds "
                    "and try again, or inspect findings directly via local tools."
                ),
                used_fallback=True,
                notice="Groq RateLimitError (429)",
            )
        except groq.AuthenticationError:
            return AgentTurnResult(
                answer=(
                    "Groq API authentication failed. Please verify GROQ_API_KEY in your local .env file."
                ),
                used_fallback=True,
                notice="Groq AuthenticationError",
            )
        except (groq.APIConnectionError, groq.APITimeoutError) as exc:
            return AgentTurnResult(
                answer=f"Network or timeout error reaching Groq API ({type(exc).__name__}). Please try again.",
                used_fallback=True,
                notice=type(exc).__name__,
            )
        except Exception as exc:
            return AgentTurnResult(
                answer=f"Unable to complete agent request ({type(exc).__name__}): {exc}",
                used_fallback=True,
                notice=type(exc).__name__,
            )

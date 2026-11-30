"""
Day-6 Module 1: Graph State & Structured Intent Classifier Schema
Defines SOCState (TypedDict) shared across LangGraph nodes and Intent (Pydantic)
for structured routing decisions.
"""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import BaseModel, Field


class SOCState(TypedDict):
    """Shared state passed between nodes in the Day-6 LangGraph workflow."""

    message: str
    intent: str
    reply: str


class Intent(BaseModel):
    """Structured classification schema used by the router's classify node."""

    intent: Literal["log_query", "policy_faq", "incident_log", "other"] = Field(
        ...,
        description=(
            "Route the analyst's message to exactly one category: "
            "'log_query' when asking about alerts, IPs, usernames, or severity counts from analysed logs; "
            "'policy_faq' when asking about SOC policies, SLAs, escalation rules, or response playbooks; "
            "'incident_log' when asking to save or log an incident to the tracker or Google Sheet; "
            "'other' for greetings or anything unrelated to security operations."
        ),
    )

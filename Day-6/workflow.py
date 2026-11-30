"""
Day-6 Module 3: LangGraph Intent Router Workflow
Defines StateGraph(SOCState) with:
- classify node using llm.with_structured_output(Intent)
- conditional routing to log_query, policy_faq, incident_log, or other
- compiled `graph` exported for streaming and visualization
"""

from __future__ import annotations

from typing import Dict

import groq
from langgraph.graph import END, START, StateGraph

from specialists import (
    build_incident_agent,
    build_log_agent,
    build_policy_agent,
    extract_agent_reply,
    get_groq_llm,
)
from state import Intent, SOCState

CLASSIFY_PROMPT = (
    "Classify the following user message into one SOC intent and return JSON with key 'intent': "
    "'log_query' (alerts, IPs, users, severity counts), "
    "'policy_faq' (SOC policies, SLAs, playbooks, procedures), "
    "'incident_log' (log or save an incident to Google Sheets/tracker), or "
    "'other' (greetings or unrelated messages).\n\n"
    "User message: {message}"
)


def classify(state: SOCState) -> Dict[str, str]:
    """Classify user message into one of four intents using structured LLM output."""
    msg = (state.get("message") or "").strip()
    if not msg:
        return {"intent": "other"}

    try:
        llm = get_groq_llm(temperature=0.0, max_retries=3)
        classifier = llm.with_structured_output(Intent, method="json_schema")
        result = classifier.invoke(CLASSIFY_PROMPT.format(message=msg))
        return {"intent": result.intent}
    except Exception as exc:
        # Safe fallback to 'other' with clear notice if API is unavailable
        return {
            "intent": "other",
            "reply": f"[Router Fallback Notice] Unable to classify via Groq ({type(exc).__name__}).",
        }


def route(state: SOCState) -> str:
    """Conditional edge router returning the classified intent key."""
    return state["intent"]


def log_query_node(state: SOCState) -> Dict[str, str]:
    """Handle log_query intent using the focused log_agent."""
    try:
        agent = build_log_agent()
        res = agent.invoke({"messages": [{"role": "user", "content": state["message"]}]})
        return {"reply": extract_agent_reply(res)}
    except groq.RateLimitError:
        return {"reply": "Groq rate limit (429) reached while querying logs. Please retry shortly."}
    except Exception as exc:
        return {"reply": f"Unable to run log_agent ({type(exc).__name__}): {exc}"}


def policy_faq_node(state: SOCState) -> Dict[str, str]:
    """Handle policy_faq intent using the focused policy_agent."""
    try:
        agent = build_policy_agent()
        res = agent.invoke({"messages": [{"role": "user", "content": state["message"]}]})
        return {"reply": extract_agent_reply(res)}
    except groq.RateLimitError:
        return {"reply": "Groq rate limit (429) reached while searching playbook. Please retry shortly."}
    except Exception as exc:
        return {"reply": f"Unable to run policy_agent ({type(exc).__name__}): {exc}"}


def incident_log_node(state: SOCState) -> Dict[str, str]:
    """Handle incident_log intent using the focused incident_agent."""
    try:
        agent = build_incident_agent()
        res = agent.invoke({"messages": [{"role": "user", "content": state["message"]}]})
        return {"reply": extract_agent_reply(res)}
    except groq.RateLimitError:
        return {"reply": "Groq rate limit (429) reached while logging incident. Please retry shortly."}
    except Exception as exc:
        return {"reply": f"Unable to run incident_agent ({type(exc).__name__}): {exc}"}


def other_node(state: SOCState) -> Dict[str, str]:
    """Fixed polite response for greetings/unrelated messages without calling an agent."""
    existing_notice = state.get("reply", "")
    if existing_notice.startswith("[Router Fallback Notice]"):
        return {"reply": existing_notice}
    return {
        "reply": (
            "Hello! I am the AI Security Log Analyzer Agent. I can help you inspect "
            "analysed security logs, look up SOC policies/SLAs, or log validated incidents."
        )
    }


def build_workflow_graph():
    """Construct and compile the Day-6 StateGraph."""
    builder = StateGraph(SOCState)
    builder.add_node("classify", classify)
    builder.add_node("log_query", log_query_node)
    builder.add_node("policy_faq", policy_faq_node)
    builder.add_node("incident_log", incident_log_node)
    builder.add_node("other", other_node)

    builder.add_edge(START, "classify")
    builder.add_conditional_edges(
        "classify",
        route,
        {
            "log_query": "log_query",
            "policy_faq": "policy_faq",
            "incident_log": "incident_log",
            "other": "other",
        },
    )
    builder.add_edge("log_query", END)
    builder.add_edge("policy_faq", END)
    builder.add_edge("incident_log", END)
    builder.add_edge("other", END)

    return builder.compile()


graph = build_workflow_graph()

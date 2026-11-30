"""
Day-5 Module 2: RAG Search Tool
Exposes ChromaDB SOC playbook retrieval as a LangChain @tool.
"""

from __future__ import annotations

from langchain.tools import tool

from knowledge_base import query_playbooks


@tool
def search_security_playbook(question: str) -> str:
    """
    Search SOC policies, incident response playbooks, escalation SLAs, and security rules.
    Use for any question about procedures or policies, not for querying live log alerts or saving incidents.
    """
    cleaned = (question or "").strip()
    if not cleaned:
        return "Please provide a specific SOC policy or procedure question to search the playbook."

    matches = query_playbooks(cleaned, n_results=3)
    if not matches:
        return "No matching entries were found in the SOC security playbook."

    formatted = ["Top matching SOC playbook policies:"]
    for idx, doc in enumerate(matches, start=1):
        formatted.append(f"{idx}. {doc}")
    return "\n".join(formatted)

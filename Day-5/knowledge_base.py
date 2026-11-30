"""
Day-5 Module 1: ChromaDB SOC Security Knowledge Base
Stores SOC policies, escalation SLAs, and incident response playbooks
in ChromaDB ('soc_security_playbooks') with a clean text-chunking helper.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any, List, Optional

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings


def chunk_text(text: str, size: int = 300, overlap: int = 50) -> List[str]:
    """Split longer policy text into overlapping character chunks."""
    if size <= 0:
        raise ValueError("Chunk size must be positive.")
    if overlap < 0 or overlap >= size:
        raise ValueError("Overlap must be >= 0 and smaller than chunk size.")

    cleaned = " ".join((text or "").split())
    if not cleaned:
        return []
    if len(cleaned) <= size:
        return [cleaned]

    chunks: List[str] = []
    start = 0
    step = size - overlap
    while start < len(cleaned):
        end = min(start + size, len(cleaned))
        chunks.append(cleaned[start:end].strip())
        if end >= len(cleaned):
            break
        start += step
    return chunks


class OfflineHashEmbeddingFunction(EmbeddingFunction[Documents]):
    """
    Deterministic pure-Python fallback embedding used only when the default
    ONNX model cache is unreachable (for example, inside offline sandboxes).
    """

    def __init__(self, dims: int = 256) -> None:
        self.dims = dims

    def __call__(self, input: Documents) -> Embeddings:
        vectors: Embeddings = []
        for doc in input:
            vec = [0.0] * self.dims
            tokens = re.findall(r"[a-z0-9_]+", doc.lower())
            features = list(tokens) + [
                f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)
            ]
            for feat in features:
                digest = hashlib.sha256(feat.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:4], "big") % self.dims
                sign = 1.0 if (digest[4] % 2 == 0) else -1.0
                vec[idx] += sign
            norm = math.sqrt(sum(v * v for v in vec)) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


SOC_POLICY_FACTS: List[str] = [
    "Brute-Force Policy: When repeated failed login attempts reach 3 or more within 15 minutes for a user and IP, treat it as potentially suspicious, verify with the account owner, and inspect source IP activity.",
    "Isolated Typo Rule: A single failed login attempt followed by a normal success should not be escalated as an attack; count it for telemetry without raising an incident alert.",
    "LOW Severity SLA: LOW-severity alerts must be reviewed within 24 hours and logged for baseline trend monitoring; no immediate escalation is required.",
    "MEDIUM Severity SLA: MEDIUM-severity alerts must be triaged within 4 hours by a Tier-1 SOC analyst, including contacting the affected user to confirm legitimate activity.",
    "HIGH Severity SLA: HIGH-severity alerts must be investigated within 1 hour and escalated to a Tier-2 SOC analyst to review authentication and firewall logs.",
    "CRITICAL Severity SLA: CRITICAL-severity alerts require immediate triage within 15 minutes and escalation to the SOC Lead or Incident Commander.",
    "Privileged Account Procedure: Any suspicious activity or sensitive action (such as PRIVILEGE_ESCALATION, MFA_DISABLED, or ROLE_CHANGE) on admin, root, svc, or secops accounts requires mandatory change-ticket verification.",
    "Privileged Escalation Guardrail: If a privileged account experiences repeated failed logins followed by a sensitive action without an approved change ticket, classify as CRITICAL and escalate immediately to the SOC Lead.",
    "Failed-Then-Successful Login Procedure: When a successful login follows multiple failed login attempts, verify the login out-of-band with the account owner and review session IP, geolocation, and post-login events.",
    "Unauthorized Session Containment: Only after a human analyst confirms unauthorized access on a compromised account may IT reset the password and revoke active sessions.",
    "Suspicious External IP Verification: When one source IP targets 3 or more distinct accounts (password spraying) or produces repeated failures with zero successes, check threat intelligence and VPN/gateway logs.",
    "Inactive Account Policy: Any login attempt or successful authentication on an account marked INACTIVE or DISABLED must be escalated as CRITICAL and verified immediately with HR and IAM administrators.",
    "Access-Denied & Burst Policy: Three or more ACCESS_DENIED events or an abnormal frequency burst (8 or more events within 5 minutes) must be checked for permission misconfigurations, automated scripts, or probing.",
    "Data Privacy & Redaction Policy: Never send complete raw log files, passwords, bearer tokens, or API keys (such as GROQ_API_KEY) to external LLMs; transmit only sanitized event summaries.",
    "Read-Only Defensive Analysis Policy: The AI Security Log Analyzer Agent is strictly read-only; it must never execute AI-generated commands, automatically block IP addresses, or disable accounts without human approval.",
    "Incident Logging Policy: Confirmed or high-priority incidents must be validated with Pydantic (IncidentRecord) and logged to the 'AI Security Incident Log' Google Sheet or the local_incident_log.csv fallback.",
    "Audit Retention Policy: All security incident logs and generated reports must be retained for at least 90 days to support compliance reviews and post-incident audits.",
    "Evidence-First AI Rule: AI assistants must cite observed tool evidence and distinguish factual log records from possible interpretations; never treat a single suspicious indicator as proof of a breach.",
]

_CLIENT: Optional[Any] = None
_COLLECTION: Optional[Any] = None
_EMBEDDING_MODE: str = "unknown"


def get_playbook_collection(force_rebuild: bool = False):
    """Initialize and return the ChromaDB 'soc_security_playbooks' collection."""
    global _CLIENT, _COLLECTION, _EMBEDDING_MODE
    if _COLLECTION is not None and not force_rebuild:
        return _COLLECTION

    _CLIENT = chromadb.Client()

    # Build chunked documents from SOC_POLICY_FACTS
    ids: List[str] = []
    docs: List[str] = []
    idx = 1
    for fact in SOC_POLICY_FACTS:
        for chunk in chunk_text(fact, size=300, overlap=50):
            ids.append(f"soc-policy-{idx:03d}")
            docs.append(chunk)
            idx += 1

    # Prefer ChromaDB's default semantic embedding; fall back cleanly if offline/cache-blocked
    try:
        col = _CLIENT.get_or_create_collection(name="soc_security_playbooks")
        col.upsert(ids=ids, documents=docs)
        _EMBEDDING_MODE = "ChromaDB Default (ONNX all-MiniLM-L6-v2)"
    except Exception:
        try:
            _CLIENT.delete_collection(name="soc_security_playbooks")
        except Exception:
            pass
        col = _CLIENT.get_or_create_collection(
            name="soc_security_playbooks",
            embedding_function=OfflineHashEmbeddingFunction(),
        )
        col.upsert(ids=ids, documents=docs)
        _EMBEDDING_MODE = "Offline Hash Embedding Fallback"

    _COLLECTION = col
    return _COLLECTION


def query_playbooks(question: str, n_results: int = 3) -> List[str]:
    """Query the SOC playbook vector collection and return top matching policy chunks."""
    col = get_playbook_collection()
    count = col.count()
    if count == 0:
        return []
    k = min(max(1, n_results), count)
    results = col.query(query_texts=[question.strip()], n_results=k)
    docs_nested = results.get("documents") or []
    return list(docs_nested[0]) if docs_nested else []


def get_embedding_mode() -> str:
    """Return active ChromaDB embedding mode label."""
    get_playbook_collection()
    return _EMBEDDING_MODE


if __name__ == "__main__":
    collection = get_playbook_collection()
    print(f"Stored SOC policy chunks: {collection.count()} (mode: {get_embedding_mode()})")
    sample_query = "What is the SLA for CRITICAL alerts?"
    matches = query_playbooks(sample_query, n_results=3)
    print(f"\nTest Query: {sample_query}")
    for i, m in enumerate(matches, start=1):
        print(f"  {i}. {m}")

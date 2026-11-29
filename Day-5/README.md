# AI Security Log Analyzer Agent – Day 5: AI-Powered Security Investigation Agent

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026

---

## 1. Project Title
**AI Security Log Analyzer Agent — Day 5: AI Investigation & Interactive Q&A Agent**

---

## 2. Day's Objective
Transform the Day-4 deterministic correlation engine into an **AI-Assisted Security Investigation Agent** capable of generating structured, evidence-grounded incident explanations and answering interactive analyst questions—with strict user consent controls and a transparent local fallback when no LLM API is configured or available.

---

## 3. Problem Statement
Rule engines surface *what* triggered (`RULE-002`, `RULE-005`), but junior analysts often need clear narrative triage:
- Summarizing multi-event clusters without losing traceability to exact `Event ID`s and timestamps.
- Preventing generative AI from hallucinating IP addresses, usernames, or unsupported compromise claims.
- Protecting sensitive logs when external LLM APIs are unconfigured, unavailable, or not consented to by the user.

---

## 4. Features Implemented
- **Structured Prompt Engineering (`prompts.py`):** Enforces JSON schema outputs, requires distinguishing **Observed Facts** from **Possible Explanations**, forbids fabricating evidence, and supports IP/username pseudonymization (`build_sanitized_evidence_payload`).
- **AI Investigation Agent (`ai_analyzer.py`):** Consumes `Day4AnalysisResult`, optionally calls an OpenAI-compatible Chat Completions endpoint (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL`), and automatically switches to a transparently labeled **Local Rule-Based Fallback** whenever consent is not granted, the key is missing, or the API fails.
- **Structured Investigation Output (`AIInvestigationReport`):** Returns `incident_title`, `executive_summary`, `supporting_evidence`, `observed_facts`, `possible_explanations`, `risk_assessment`, `defensive_recommendations`, `investigation_limitations`, and explicit `analysis_mode`.
- **Interactive Security Q&A:** Answers questions such as *"What are the most suspicious findings?"*, *"Which accounts require further investigation?"*, *"Why was this event classified as high risk?"*, *"What defensive steps should be considered?"*, and *"Summarize the authentication activity."*
- **Credential Hygiene:** Keys are loaded strictly from environment variables / `.env` (`.env.example` provided; `.env` ignored by `.gitignore`).

---

## 5. Technologies Used
- **Language:** Python 3.11+
- **Libraries:** `python-dotenv`, `openai` (optional live LLM client), `json`, `os`, `dataclasses`, `unittest`
- **Upstream Integration:** Consumes `Day4AnalysisResult` from [`../Day-4/event_correlator.py`](../Day-4/event_correlator.py).

---

## 6. Implementation Methodology
1. **Ingest Day-4 Findings:** Calls `analyze_log_files()` to gather correlated events, findings, and incident clusters.
2. **Consent & Readiness Gate:** Checks `allow_external_ai`, `OPENAI_API_KEY`, and SDK availability via `get_llm_status()`.
3. **Sanitize & Prompt (If Consented):** Masks IPs/usernames if requested and invokes the LLM with strict anti-hallucination system prompts.
4. **Honest Fallback (Offline / Error):** When offline or if an API call raises an exception, `AISecurityInvestigationAgent` runs `_local_fallback_investigation()` / `_local_qa_fallback()` and labels `analysis_mode` as `Local Rule-Based Fallback (No External AI API Used)`.

---

## 7. File Descriptions

| File | Description |
|---|---|
| [`task.py`](task.py) | Day-5 CLI supporting `--files`, `--consent-ai`, `--question`, `--interactive`, and `--json-out` |
| [`ai_analyzer.py`](ai_analyzer.py) | `AISecurityInvestigationAgent`, `AIInvestigationReport`, `SecurityQAResponse`, and local fallback engine |
| [`prompts.py`](prompts.py) | Evidence-grounded system/user prompts and privacy-preserving payload redaction |
| [`.env.example`](.env.example) | Safe environment variable template (never stores real keys) |
| [`test_day5_day6.py`](test_day5_day6.py) | Integration tests for fallback mode, Q&A, redaction, and Day-6 report exports |
| [`requirements.txt`](requirements.txt) | `python-dotenv` and `openai` |
| [`README.md`](README.md) | Day-5 technical documentation |

---

## 8. Installation Instructions

```cmd
cd 24P31A42F0_DRIVEREADY\Day-5
pip install -r requirements.txt
```
*(Optional for live LLM mode: copy `.env.example` to `.env` and add your `OPENAI_API_KEY`.)*

---

## 9. Execution Commands

- **Run offline investigation on Day-1 + Day-4 logs:**
  ```cmd
  python task.py --files ..\Day-1\sample_logs.csv ..\Day-4\sample_logs.csv
  ```
- **Ask a security question non-interactively:**
  ```cmd
  python task.py --files ..\Day-1\sample_logs.csv ..\Day-4\sample_logs.csv -q "What are the most suspicious findings?"
  ```
- **Launch interactive Q&A session:**
  ```cmd
  python task.py --files ..\Day-4\sample_logs.csv --interactive
  ```
- **Enable external LLM (only with explicit consent and configured `.env`):**
  ```cmd
  python task.py --files ..\Day-4\sample_logs.csv --consent-ai --interactive
  ```
- **Run unit tests:**
  ```cmd
  python -m unittest test_day5_day6.py -v
  ```

---

## 10. Sample Input

Uses structured `Day4AnalysisResult` generated from [`../Day-4/sample_logs.csv`](../Day-4/sample_logs.csv) (or combined Day-1 + Day-4 logs).

---

## 11. Expected Output

Verified output excerpt (local fallback mode):

```text
[INFO] LLM Config Status: key_configured=False, sdk_installed=True, consent_granted=False
==============================================================================
AI SECURITY LOG ANALYZER AGENT - DAY 5 INVESTIGATION REPORT
==============================================================================
Incident Title  : [CRITICAL] Correlated Multi-Rule Activity: admin.ops
Analysis Mode   : Local Rule-Based Fallback (No External AI API Used)
Privacy/Consent : External AI upload NOT enabled (user kept analysis local).
Service Notice  : Running in offline mode because external AI consent was not enabled.
...
Q&A RESPONSE
------------------------------------------------------------------------------
Question : What are the most suspicious findings?
Mode     : Local Rule-Based Fallback (No External AI API Used)
Observed Fact - Top suspicious findings ranked by risk score:
- FND-001 [CRITICAL, 92/100]: Successful Login Following Repeated Failures involving admin.ops from 198.51.100.77, 203.0.113.210.
```

---

## 12. Testing Scenarios

Verified in [`test_day5_day6.py`](test_day5_day6.py):
1. Offline fallback when user consent is not granted (`Local Rule-Based Fallback`).
2. Graceful fallback when `OPENAI_API_KEY` is missing or API service is unavailable.
3. All 5 interactive security question types grounded in evidence.
4. Zero-finding benign dataset summary.
5. IP and username redaction (`IP_01`, `USER_01`) prior to external LLM payload creation.

---

## 13. Limitations
- Without a configured LLM API key and explicit user consent, narratives come from deterministic templates rather than generative reasoning.
- Local Q&A uses keyword-guided evidence retrieval over structured findings rather than free-form semantic search.

---

## 14. Future Improvements
- Add local vector retrieval (RAG) over organizational incident response playbooks.
- Support streaming responses and multi-turn Q&A memory inside the SOC dashboard.

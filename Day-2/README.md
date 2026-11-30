# AI Security Log Analyzer Agent – Day 2: AI Agent & Security Analysis

**Program:** Aditya University – 3-Day Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Status:** Completed (Waiting for approval before starting Day 3)

---

## 1. Day-2 Objectives
- Expand the Day-1 detection engine to detect 8 security patterns (repeated failures, post-failure success, suspicious IPs, unusual logins, inactive account activity when status metadata exists, privileged activity, repeated access-denied events, and abnormal event frequency).
- Implement evidence-based risk classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with guardrails against unsupported `CRITICAL` alerts.
- Group related alerts by username, source IP, event type, and time window into structured incidents.
- Integrate the **Groq API** (`groq` Python SDK) using `.env` configuration to explain grouped incidents in plain language with defensive recommendations and a safe offline fallback.

---

## 2. New Modules and Their Purposes

| File | Purpose |
|---|---|
| [`utils.py`](utils.py) | Bridges Day-1 modules (`log_reader`, `log_parser`, `detector`), loads `.env` securely via `python-dotenv`, extracts optional `account_status` metadata, and redacts passwords/tokens/keys before AI calls. |
| [`detection_engine.py`](detection_engine.py) | Implements `AdvancedDetectionEngine` with 8 deterministic rules and returns structured `SecurityAlert` objects with evidence lines and reasons. |
| [`risk_classifier.py`](risk_classifier.py) | Implements `RiskClassifier` to score and classify alerts into `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` with clear rationale and strict `CRITICAL` evidence checks. |
| [`incident_grouper.py`](incident_grouper.py) | Implements `IncidentGrouper` to correlate alerts sharing usernames, source IPs, and time proximity into `SecurityIncident` objects (`INC-001`, ...). |
| [`ai_analyzer.py`](ai_analyzer.py) | Implements `GroqSecurityAnalyzer` using the official Groq SDK (`openai/gpt-oss-20b` default), strict JSON validation, prompt-injection safeguards, and automatic rule-based fallback. |
| [`main.py`](main.py) | Day-2 CLI integrating Day-1 parsing + Day-2 detection, classification, grouping, and Groq AI analysis. |
| [`sample_logs_day2.csv`](sample_logs_day2.csv) | Synthetic 26-event dataset exercising normal logins, isolated typos, and all 8 detection rules. |
| [`test_day2.py`](test_day2.py) | 10 unit tests covering detection rules, classification guardrails, secret redaction, and mocked Groq errors/fallbacks. |

---

## 3. Groq API Integration Explanation
- `GroqSecurityAnalyzer` connects to Groq via `from groq import Groq` using `GROQ_API_KEY` and `GROQ_MODEL` (defaulting to `openai/gpt-oss-20b`).
- **Rule Engine Independence:** All detection, scoring, and incident grouping run deterministically in Python first. Groq receives only sanitized, minimal incident summaries inside `<evidence_json>` tags and explains those findings—it never invents alerts or sees full raw log files.
- **Structured Output & Safe Fallback:** Requests JSON output (`response_format={"type": "json_object"}`), validates every expected key, and automatically switches to deterministic rule-based explanations if the API key is missing/placeholder, invalid (`AuthenticationError`), rate-limited (`RateLimitError`), or unreachable (`APIConnectionError`).

---

## 4. Installation Instructions (Windows CMD)

From the project root `AI-Security-Log-Analyzer-Agent`:

```cmd
.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 5. Environment Configuration Instructions

1. Open the `.env` file in the project root (`AI-Security-Log-Analyzer-Agent\.env`) — never commit `.env` to GitHub (it is listed in `.gitignore`), and `.env.example` is provided as a template.
2. Replace `paste_your_groq_api_key_here` with your real Groq API key:
   ```ini
   GROQ_API_KEY=your_actual_groq_key
   GROQ_MODEL=openai/gpt-oss-20b
   ```
3. Save `.env` locally. Do **not** paste your API key into chat or Python source files.

*(If you keep the placeholder key, Day 2 still runs completely using the rule-based fallback mode!)*

---

## 6. How to Run Using Windows CMD

```cmd
cd AI-Security-Log-Analyzer-Agent
.venv\Scripts\activate
cd Day-2
python main.py --file sample_logs_day2.csv
```

Or launch the interactive menu:
```cmd
python main.py
```

---

## 7. Example Output (Verified Offline Fallback Run)

```text
==============================================================================
AI SECURITY LOG ANALYZER AGENT - DAY 2 SECURITY ANALYSIS REPORT
==============================================================================
Log File Analysed       : sample_logs_day2.csv
Total Events Analysed   : 26 (skipped: 0)
Suspicious Events       : 23 event(s) across 12 alert(s)
Total Incidents         : 6
Severity Distribution   : CRITICAL: 3, HIGH: 4, MEDIUM: 5, LOW: 0
Analysis Engine Mode    : Rule-Based Fallback (Groq API Not Active)
Status Notice           : GROQ_API_KEY is not configured in .env (placeholder detected). Displaying rule-based analysis.
```

Each incident prints its severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), affected users, source IPs, categories, rule risk rationales, supporting log lines, plain-language explanation, why investigation is needed, and defensive recommendations.

---

## 8. Testing Instructions (Windows CMD)

Run Day-2 unit tests (runs cleanly even without a Groq API key):

```cmd
cd AI-Security-Log-Analyzer-Agent\Day-2
python -m unittest test_day2.py -v
```

Run Day-1 tests to confirm Day-1 remains intact:

```cmd
cd ..\Day-1
python -m unittest test_day1.py -v
```

---

## 9. Security Precautions
- `.env` is ignored via `.gitignore` so API keys are never uploaded to GitHub.
- `utils.py` never prints `GROQ_API_KEY` and redacts passwords, bearer tokens, and `gsk_...` secrets before sending incident summaries.
- Untrusted log strings are wrapped in `<evidence_json>` and the system prompt instructs the model to treat them strictly as data.
- This is a strictly defensive analysis tool—it never executes AI output, blocks IP addresses, or disables user accounts automatically.

# AI Security Log Analyzer Agent

**Program:** Aditya University – 3-Day Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Category:** Artificial Intelligence / Cybersecurity / Security Operations  
**Programming Language:** Python 3  
**LLM Provider:** Groq API (`openai/gpt-oss-20b` configurable via `.env`)  
**Frontend:** Streamlit

---

## 1. Project Description

The **AI Security Log Analyzer Agent** is an educational, defensive cybersecurity platform that ingests system and application logs (`.csv` and `.txt`), extracts structured authentication events, detects suspicious activity across 8 behavioral rules, classifies severity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), correlates related alerts into incidents, explains findings via the **Groq API** (with automatic rule-based fallback), and presents everything in an interactive **Streamlit SOC Dashboard** with downloadable **PDF**, **JSON**, and **CSV** incident reports.

---

## 2. Problem Statement

Junior SOC analysts and developers reviewing raw security logs face three practical hurdles:
1. **Alert Fatigue:** Naive checks treat every single mistyped password as a breach.
2. **Fragmented Context:** Individual failed logins, post-failure successes, access-denied bursts, and privileged escalations are hard to correlate manually across raw log lines.
3. **Lack of Safe AI Triage:** Sending raw logs directly to external LLMs risks leaking credentials or hallucinating events without deterministic evidence backing.

---

## 3. Objectives

- Build a clean, modular log ingestion and parsing layer (`Day 1`).
- Implement an 8-rule deterministic detection engine, evidence-based risk classifier, incident grouper, and safe Groq AI explanation agent (`Day 2`).
- Integrate all modules into a dark-themed Streamlit SOC dashboard with automated PDF, JSON, and CSV incident report downloads (`Day 3`).

---

## 4. Architecture

```mermaid
flowchart TB
    A["Day 1: Log Reader & Parser\n(Day-1/log_reader.py, log_parser.py)"] --> B["Day 2: 8-Rule Detection Engine\n(Day-2/detection_engine.py)"]
    B --> C["Day 2: Evidence-Based Risk Classifier\n(Day-2/risk_classifier.py)"]
    C --> D["Day 2: Incident Grouper\n(Day-2/incident_grouper.py)"]
    D --> E["Day 2: Groq AI Agent + Fallback\n(Day-2/ai_analyzer.py)"]
    E --> F["Day 3: Streamlit SOC Dashboard & Report Exports\n(Day-3/app.py, dashboard.py, report_generator.py)"]
```

---

## 5. Technologies Used

- **Language:** Python 3.11+
- **AI / LLM:** Groq Python SDK (`groq`), `python-dotenv`
- **Dashboard & Charts:** Streamlit, native Vega-Lite (`st.vega_lite_chart`)
- **Reporting:** `fpdf2` (PDF), `json`, `csv`
- **Testing:** Python `unittest`, `unittest.mock`, `streamlit.testing.v1.AppTest`

---

## 6. Core Features

1. CSV & TXT log upload, validation, and sanitization
2. Structured field extraction (`timestamp`, `username`, `ip_address`, `event_type`, `status`, optional `account_status`)
3. Repeated failed login detection (ignoring single isolated typos)
4. Successful login following repeated failed attempts
5. Suspicious source IP activity (password spraying & high failure volume)
6. Unusual login activity (multi-IP switches & off-hours logins)
7. Inactive account activity detection (when `account_status` metadata exists)
8. Privileged account & sensitive action detection
9. Repeated `ACCESS_DENIED` event detection
10. Abnormal event frequency burst detection
11. Evidence-based risk classification (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
12. Correlated incident grouping (`INC-001`, ...)
13. Groq AI incident explanations & defensive recommendations (with offline fallback)
14. Dark-navy Streamlit SOC dashboard with interactive filters & charts
15. Automated downloadable PDF, JSON, and CSV incident reports

---

## 7. Three-Day Implementation Summary

| Day | Folder | Key Deliverables | Status |
|---|---|---|---|
| **Day 1** | [`Day-1/`](Day-1/README.md) | `log_reader.py`, `log_parser.py`, `detector.py`, `main.py`, `sample_logs.csv`, `test_day1.py` | **Completed** |
| **Day 2** | [`Day-2/`](Day-2/README.md) | `utils.py`, `detection_engine.py`, `risk_classifier.py`, `incident_grouper.py`, `ai_analyzer.py`, `main.py`, `sample_logs_day2.csv`, `test_day2.py` | **Completed** |
| **Day 3** | [`Day-3/`](Day-3/README.md) | `app.py`, `dashboard.py`, `file_handler.py`, `report_generator.py`, `styles.py`, `sample_logs/`, `test_day3.py` | **Completed** |
| **Day 4** | [`Day-4/`](Day-4/README.md) | `models.py`, `sheets_logger.py`, `tools.py`, `agent.py`, `main.py`, `test_day4.py` | **Completed** |
| **Day 5** | [`Day-5/`](Day-5/README.md) | `knowledge_base.py`, `rag_tool.py`, `agent.py`, `main.py`, `tests.csv`, `evaluate.py` | **Completed** |
| **Day 6** | [`Day-6/`](Day-6/README.md) | `state.py`, `specialists.py`, `workflow.py`, `main.py`, `test_day6.py`, `workflow_graph.png` | **Completed** |

---

## 8. Installation & Usage Instructions (Windows CMD)

### Install Dependencies
```cmd
cd "c:\Users\keerthi meghana\Downloads\agentai\AI-Security-Log-Analyzer-Agent"
.venv\Scripts\activate
pip install -r requirements.txt
```

### Configure Optional Groq API Key
Open `.env` locally (never commit `.env` to GitHub) and set:
```ini
GROQ_API_KEY=your_actual_groq_api_key
GROQ_MODEL=openai/gpt-oss-20b
```
*(Without a real key, the application still runs cleanly using its deterministic rule-based fallback.)*

### Run Day-1 CLI, Day-2 CLI, or Day-3 Dashboard
```cmd
:: Day 1 CLI
python Day-1\main.py --file Day-1\sample_logs.csv

:: Day 2 CLI
python Day-2\main.py --file Day-2\sample_logs_day2.csv

:: Day 3 Streamlit SOC Dashboard (Recommended Full Integration)
streamlit run Day-3/app.py

:: Day 4 LangChain Tool-Calling Agent & Google Sheets / CSV Logger
python Day-4\main.py --trace

:: Day 5 LangGraph Thread Memory + ChromaDB Playbook RAG
python Day-5\main.py --demo
python Day-5\evaluate.py

:: Day 6 LangGraph StateGraph Router + Specialist Agents
python Day-6\main.py --tests-only
```

### Run All Tests
```cmd
python -m unittest discover -s Day-1 -p "test_*.py" -v
python -m unittest discover -s Day-2 -p "test_*.py" -v
python -m unittest discover -s Day-3 -p "test_*.py" -v
python -m unittest discover -s Day-4 -p "test_*.py" -v
```

---

## 9. Screenshots Section

Launch `streamlit run Day-3/app.py` to view the dark-navy SOC dashboard featuring:
- **Overview Metrics & Telemetry Charts** (Severity Bar Chart, Category Breakdown, Login Success vs. Failure, Suspicious Activity Timeline)
- **Filterable Security Alerts & Incident Analysis Timelines**
- **AI Security Insights & PDF/JSON/CSV Report Downloads**

*(You can add captured PNG screenshots of your live dashboard run under a `screenshots/` folder and embed them here for final evaluation.)*

---

## 10. Limitations & Future Enhancements

### Current Limitations
- Supports structured `.csv` and key-value/comma-separated `.txt` logs rather than binary Windows `.evtx` files.
- Session state resets on browser refresh (no persistent database storage).
- Strictly defensive and read-only: alerts represent risk indicators requiring human review, not confirmed compromises.

### Future Enhancements
- Add GeoIP enrichment and threat-intelligence lookup feeds.
- Persist historical incident trends in SQLite for multi-day SOC tracking.
- Add role-based analyst sign-off notes directly into exported PDF reports.

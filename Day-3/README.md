# AI Security Log Analyzer Agent – Day 3: Dashboard, Full System Integration & Incident Reporting

**Program:** Aditya University – 3-Day Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Frontend:** Streamlit (Dark Navy Cybersecurity Theme)

---

## 1. Day-3 Objectives
- Integrate **Day-1** (`log_reader`, `log_parser`) and **Day-2** (`detection_engine`, `risk_classifier`, `incident_grouper`, `ai_analyzer`) into one unified web application.
- Build a modern, dark-themed **Streamlit SOC Dashboard** (`AI SECURITY LOG ANALYZER AGENT`).
- Support safe `.csv` and `.txt` log file uploads with size, extension, encoding, and filename validation.
- Visualize severity distributions, event categories, login success vs. failure counts, and suspicious activity timelines.
- Provide downloadable incident reports in **PDF**, **JSON**, and **CSV** formats scoped strictly to the analysed log file.

---

## 2. Dashboard Features (6 Sections)
1. **Overview:** Displays KPI metrics (Total Log Records Analysed, Suspicious Events, Incidents Identified, and LOW/MEDIUM/HIGH/CRITICAL alert counts) plus 4 interactive Vega-Lite charts.
2. **Upload Log Files:** Upload `.csv` or `.txt` logs (default 5 MB configurable limit) or select synthetic datasets from `Day-3/sample_logs/`, `Day-2/`, or `Day-1/`, with file metadata and parsing warnings.
3. **Security Alerts:** Interactive filters for Severity, Event Category, Username, and Source IP, with expandable supporting evidence lines and risk rationale.
4. **Incident Analysis:** Detailed cards per `SecurityIncident` (`INC-001`, ...) showing categories, affected users/IPs, chronological event timelines, evidence, explanation, and defensive recommendations.
5. **AI Security Insights:** Integrates Day-2's `GroqSecurityAnalyzer` (`GROQ_API_KEY`), clearly labeling live Groq AI output vs. local rule-based fallback.
6. **Incident Reports:** One-click downloads for **PDF (`.pdf`)**, **JSON (`.json`)**, and **CSV Alert Records (`.csv`)**.

---

## 3. Project Architecture

```mermaid
flowchart LR
    U["CSV / TXT Upload or Sample Log"] --> FH["Day-3/file_handler.py\n(Validate & Stage Safely)"]
    FH --> D1["Day-1: log_parser.py\n(Extract LogEvent Records)"]
    D1 --> D2["Day-2: detection_engine + risk_classifier + incident_grouper"]
    D2 --> AI["Day-2: ai_analyzer.py\n(Groq API or Rule-Based Fallback)"]
    AI --> UI["Day-3/dashboard.py & styles.py\n(Streamlit SOC Interface)"]
    AI --> RPT["Day-3/report_generator.py\n(PDF, JSON & CSV Downloads)"]
```

---

## 4. Module Explanations

| File | Purpose |
|---|---|
| [`app.py`](app.py) | Streamlit entry point (`streamlit run Day-3/app.py`) setting page configuration and rendering the dashboard. |
| [`dashboard.py`](dashboard.py) | Renders the 6 SOC sections (Overview, Upload, Security Alerts, Incident Analysis, AI Security Insights, Incident Reports) and sidebar controls. |
| [`file_handler.py`](file_handler.py) | Sanitizes filenames, enforces `.csv`/`.txt` extensions and size limits, stages uploads temporarily, and invokes Day-1 + Day-2 modules without duplicating logic. |
| [`report_generator.py`](report_generator.py) | Builds downloadable PDF (`fpdf2`), JSON, and CSV incident reports containing summary metrics, severity distribution, evidence, explanations, recommendations, and limitations. |
| [`styles.py`](styles.py) | Injects the dark navy SOC CSS theme and color-coded severity badges (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`). |
| [`sample_logs/`](sample_logs/) | Synthetic test logs: `sample_auth_events.csv`, `sample_sys_events.txt`, and `normal_activity.csv`. |
| [`test_day3.py`](test_day3.py) | End-to-end automated test suite covering all 10 required test cases + Streamlit `AppTest` UI verification. |

---

## 5. Installation Instructions (Windows CMD)

From the project root `AI-Security-Log-Analyzer-Agent`:

```cmd
.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 6. How to Run Streamlit (Windows CMD)

From the **project root** (`AI-Security-Log-Analyzer-Agent`):

```cmd
.venv\Scripts\activate
streamlit run Day-3/app.py
```

Open the local URL shown in your terminal (typically `http://localhost:8501`).

---

## 7. How to Upload Log Files & Generate Reports

1. In Section **2. Upload Log Files**, select either **Use Synthetic Sample Log** (e.g., `Day-3 Sample: sample_auth_events.csv` or `sample_sys_events.txt`) or **Upload CSV or TXT Log File**.
2. Adjust thresholds or Groq AI toggle in the left sidebar if needed.
3. Click **Analyze Log File**.
4. Review the **Overview**, **Security Alerts**, **Incident Analysis**, and **AI Security Insights** sections.
5. Scroll to Section **6. Incident Reports** and click **Download PDF Incident Report (.pdf)**, **Download JSON Incident Report (.json)**, or **Download Alert Records (.csv)**.

---

## 8. Example Screenshots (Dashboard Sections)

When running `streamlit run Day-3/app.py`, capture screenshots of the following views for your evaluation submission (and optionally store them locally or link them in your GitHub repo):
- **Dark-Navy SOC Header & Overview Metrics** (`Total Log Records Analysed`, `Suspicious Events`, `Incidents`, `LOW/MEDIUM/HIGH/CRITICAL` cards, and 4 charts)
- **Filtered Security Alerts & Incident Timeline** (`INC-001` timeline and supporting evidence)
- **AI Security Insights & Incident Reports Export Buttons** (`.pdf`, `.json`, `.csv`)

---

## 9. Testing Instructions (Windows CMD)

Run all Day-3 tests (including Streamlit `AppTest`):

```cmd
cd AI-Security-Log-Analyzer-Agent\Day-3
python -m unittest test_day3.py -v
```

Run Day-1 and Day-2 tests as well:

```cmd
cd ..\Day-1 && python -m unittest test_day1.py -v
cd ..\Day-2 && python -m unittest test_day2.py -v
```

---

## 10. Security Precautions
- Uploaded files are validated by extension (`.csv`/`.txt`), byte size, UTF-8 encoding, and sanitized filenames—they are **never executed**.
- `.env` is excluded by `.gitignore`, and `GROQ_API_KEY` is never displayed in the UI or saved into exported reports.
- Complete raw log files are never sent to Groq; only sanitized summaries are transmitted when a valid key is configured.
- All analysis is strictly **read-only** and **defensive** (no automatic IP blocking or account disabling).

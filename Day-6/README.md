# AI Security Log Analyzer Agent – Day 6: Interactive SOC Dashboard & Report Generation

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026

---

## 1. Project Title
**AI Security Log Analyzer Agent — Day 6: Interactive Streamlit SOC Dashboard**

---

## 2. Day's Objective
Unify Day-1 detection, Day-4 multi-log event correlation, and Day-5 AI-assisted investigation into an interactive **Security Operations Center (SOC) Dashboard** built with Streamlit, complete with charts, filterable findings tables, interactive Q&A, and downloadable Markdown, CSV, and PDF incident reports.

---

## 3. Problem Statement
Command-line outputs are great for automation, but SOC analysts need visual telemetry to quickly spot login spikes, compare event distributions, filter by affected users or severity, ask follow-up investigation questions, and export stakeholder-ready incident reports.

---

## 4. Features Implemented
- **Dashboard Interface (`app.py`):**
  - Upload one or more `.csv` log files or choose built-in synthetic datasets (`Day-1`, `Day-4`, or `Combined Day-1 + Day-4`).
  - Adjustable detection threshold and correlation time-window sliders plus **Analyze Logs** trigger.
  - Five KPI cards: **Total Events**, **Successful Logins**, **Failed Logins**, **Suspicious Findings**, and **High-Risk Alerts**.
- **Security Visualizations (Vega-Lite):**
  - Successful vs. Failed Logins chart
  - Security Event Distribution (`event_type`)
  - Risk Severity Distribution (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
  - Authentication Event Timeline (5-minute buckets)
  - Suspicious Usernames and Source IP summary tables
- **Interactive Findings Table & Filters:** Filter by severity and username; inspect `Event ID`, `Finding ID`, `Timestamp`, `Username`, `Source IP`, `Event Description`, `Severity`, `Risk Score`, `Detection Explanation`, and correlated incident clusters.
- **AI Investigation & Q&A Panel:** Displays Observed Facts vs. Possible Explanations, consent/mode status, quick-prompt Q&A buttons, and custom question input.
- **Report Generator (`report_generator.py`):** Exports downloadable **Markdown (`.md`)**, **CSV Findings (`.csv`)**, and **PDF (`.pdf`)** reports (via `fpdf2`), plus one-click saving to `../reports/`.

---

## 5. Technologies Used
- **UI Framework:** Streamlit
- **Data & Visualization:** Built-in Vega-Lite charts (`st.vega_lite_chart`) & Python standard aggregations
- **PDF Generation:** `fpdf2`
- **Integrated Modules:** [`../Day-1/task.py`](../Day-1/task.py), [`../Day-4/event_correlator.py`](../Day-4/event_correlator.py), [`../Day-5/ai_analyzer.py`](../Day-5/ai_analyzer.py)

---

## 6. Implementation Methodology
1. Sidebar controls capture dataset selection, rule overrides, and explicit AI privacy consent.
2. Clicking **Analyze Logs** invokes Day-4's `analyze_log_files` or `analyze_uploaded_streams`, then passes `Day4AnalysisResult` to Day-5's `AISecurityInvestigationAgent`.
3. Results are stored in `st.session_state` so severity/username filters, interactive Q&A, and report downloads work smoothly without losing analysis state.
4. `report_generator.py` renders Markdown, CSV, and PDF artifacts from the unified result objects.

---

## 7. File Descriptions

| File | Description |
|---|---|
| [`app.py`](app.py) | Streamlit SOC dashboard integrating Day-1, Day-4, Day-5, and Day-6 |
| [`report_generator.py`](report_generator.py) | Markdown, CSV, and PDF incident report generator + `reports/` saver |
| [`requirements.txt`](requirements.txt) | `streamlit`, `pandas`, `altair`, `fpdf2`, `python-dotenv`, `openai` |
| [`README.md`](README.md) | Day-6 technical documentation |

---

## 8. Installation Instructions

```cmd
cd 24P31A42F0_DRIVEREADY\Day-6
pip install -r requirements.txt
```

---

## 9. Execution Commands

Launch the interactive SOC dashboard from Windows CMD or VS Code terminal:

```cmd
cd 24P31A42F0_DRIVEREADY\Day-6
streamlit run app.py
```

Then open the local URL printed by Streamlit (typically `http://localhost:8501`).

---

## 10. Sample Input

- Built-in options: `Combined Day-1 + Day-4 Synthetic Logs`, `Day-4 Synthetic Logs`, or `Day-1 Synthetic Logs`.
- Custom uploads: Any `.csv` file with columns `timestamp,username,ip_address,event_type,status`.

---

## 11. Expected Output

Verified via `streamlit.testing.v1.AppTest` clicking **Analyze Logs** on the combined dataset:
- **KPI Metrics:** `Total Events: 54`, `Successful Logins: 19`, `Failed Logins: 35`, `Suspicious Findings: 14`, `High-Risk Alerts: 7`.
- **Charts & Tables:** All telemetry charts, suspicious user/IP tables, and filterable findings table render without exceptions.
- **Downloads:** Generates valid `.md`, `.csv`, and `%PDF` binary reports.

---

## 12. Testing Scenarios

- End-to-end Streamlit UI execution via `AppTest` (default combined dataset, button click, KPI cards, dataframes, and 3 download buttons verified).
- Empty upload / malformed CSV validation (displays clear error banner without crashing).
- Report generation unit tests in [`../Day-5/test_day5_day6.py`](../Day-5/test_day5_day6.py).

---

## 13. Limitations
- Dashboard state lives in browser session memory (`st.session_state`) and is not backed by a persistent database.
- Designed for educational SOC analysis on synthetic or authorized CSV logs rather than high-throughput streaming SIEM ingestion.

---

## 14. Future Improvements
- Persist historical investigations in SQLite for trend comparison across days.
- Add role-based analyst sign-off notes directly into exported PDF/Markdown reports.

# AI Security Log Analyzer Agent – Day 4: Tool-Calling Agent, Pydantic Output & Google Sheets Logging

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Framework:** LangChain (`create_agent`) + Groq (`langchain-groq`) + Pydantic + Google Sheets (`gspread`)

---

## 1. Day-4 Objectives
- Define a strict **Pydantic `IncidentRecord`** schema (`models.py`) to validate security incidents before storage.
- Implement **Google Sheets incident logging** via `gspread` (`sheets_logger.py`) with automatic **local CSV fallback** (`Day-4/local_incident_log.csv`) when credentials are missing or unavailable.
- Build 4 LangChain `@tool` functions (`tools.py`) connected to real Day-1/Day-2 analysed alerts and incidents.
- Create a **LangChain Tool-Calling Agent** (`agent.py`) powered by `ChatGroq` (`temperature=0.2`, `max_retries=3`) with full `m.pretty_print()` trace inspection.
- Provide an interactive terminal CLI (`main.py`) to query alerts, investigate IPs/users, and log validated incidents.

---

## 2. Module Explanations

| File | Purpose |
|---|---|
| [`models.py`](models.py) | Defines Pydantic `IncidentRecord` (`incident_id`, `category`, `severity`, `username`, `source_ip`, `event_count >= 1`, `summary`, `recommended_action`). |
| [`sheets_logger.py`](sheets_logger.py) | Connects to Google Sheet `"AI Security Incident Log"` via `GOOGLE_SHEETS_CREDENTIALS_FILE` in `.env`, writes headers if empty, and falls back to `local_incident_log.csv` on missing/unavailable credentials. |
| [`tools.py`](tools.py) | Reuses Day-1 `parse_logs` + Day-2 detection, classification, and grouping, exposing `@tool` functions: `check_ip_activity`, `check_user_activity`, `get_severity_summary`, and `log_incident`. |
| [`agent.py`](agent.py) | Builds `create_agent(model=ChatGroq(...), tools=..., system_prompt=...)`, handles 429/auth/network errors politely, and prints traces with `m.pretty_print()`. |
| [`main.py`](main.py) | Interactive CLI chat loop supporting `--file`, `--query`, `--trace`, and runtime `trace` command. |
| [`test_day4.py`](test_day4.py) | 10 unit/integration tests covering Pydantic errors, CSV fallback, mocked `gspread`, all 4 tools, 429 handling, and trace output. |

---

## 3. Installation Instructions (Windows CMD)

From the project root `AI-Security-Log-Analyzer-Agent`:

```cmd
.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 4. Optional Google Sheets Service Account Setup

Day 4 works immediately **without** Google Sheets credentials by saving validated incidents to `Day-4/local_incident_log.csv`.  
If you want to log directly to Google Sheets:

1. In Google Cloud Console, create a **Service Account**, enable the **Google Sheets API** and **Google Drive API**, and download the JSON key file locally (store it safely; `*.json` is ignored by `.gitignore`).
2. Create a Google Sheet named **`AI Security Incident Log`** and share it (**Editor** access) with your service account's `client_email`.
3. Open `.env` in the project root and set:
   ```ini
   GOOGLE_SHEETS_CREDENTIALS_FILE=C:\path\to\your-service-account.json
   ```

---

## 5. How to Run Day-4 in Windows CMD

```cmd
cd "c:\Users\keerthi meghana\Downloads\agentai\AI-Security-Log-Analyzer-Agent"
.venv\Scripts\activate
cd Day-4
python main.py
```

### Run With Auto-Trace Enabled
```cmd
python main.py --trace
```

### Run a Single Query Non-Interactively With Trace
```cmd
python main.py --query "What CRITICAL alerts do we have? Check user admin and log the most severe incident to the sheet." --trace
```

### Analyse a Different Log File
```cmd
python main.py --file ..\Day-2\sample_logs_day2.csv --trace
```

---

## 6. Example Verified Trace Output

```text
Loaded 'sample_auth_events.csv': 26 events, 12 alerts, 6 correlated incidents.

================================ Human Message =================================
What CRITICAL alerts do we have? Check user admin and log the most severe incident to the sheet.
================================== Ai Message ==================================
Tool Calls:
  get_severity_summary (...)
  Args: { severity: CRITICAL }
================================= Tool Message =================================
Name: get_severity_summary
Alert Counts -> CRITICAL: 3, HIGH: 4, MEDIUM: 5, LOW: 0 ...
================================== Ai Message ==================================
Tool Calls:
  check_user_activity (...)
  Args: { username: admin }
================================= Tool Message =================================
Name: check_user_activity
Matching Incidents (1): INC-001 [CRITICAL, score 99/100] ...
================================== Ai Message ==================================
Tool Calls:
  log_incident (...)
================================= Tool Message =================================
Name: log_incident
Google Sheets credentials not configured in .env; saved incident 'INC-001' to local fallback CSV: local_incident_log.csv.
```

---

## 7. Testing Instructions (Windows CMD)

```cmd
cd Day-4
python -m unittest test_day4.py -v
```

# AI Security Log Analyzer Agent – Day 1: Foundation and Basic Log Analysis

**Program:** Aditya University – 3-Day Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Status:** Completed (Waiting for approval before starting Day 2)

---

## 1. Day-1 Objectives
- Understand the overall 3-day project architecture and AI agent foundation (deterministic perception and rule-based detection before Day-2 LLM reasoning).
- Set up the clean Python project structure and dependencies.
- Create a synthetic security log dataset (`sample_logs.csv`).
- Implement safe log file reading and validation (`log_reader.py`).
- Build a structured log parser extracting `timestamp`, `username`, `ip_address`, `event_type`, and `status` where available (`log_parser.py`).
- Implement rule-based detection for repeated failed login attempts without mislabeling single typos (`detector.py`).
- Display parsed logs and evidence-backed alerts in a beginner-friendly CLI (`main.py`).

---

## 2. Architecture & Module Explanations

```mermaid
flowchart LR
    A["sample_logs.csv / .txt"] --> B["log_reader.py\n(Validate & Read)"]
    B --> C["log_parser.py\n(Extract & Normalize LogEvent)"]
    C --> D["detector.py\n(FailedLoginDetector)"]
    D --> E["main.py\n(CLI Display & Alerts)"]
```

| Module | Why It Is Needed | What It Does |
|---|---|---|
| [`log_reader.py`](log_reader.py) | Prevents crashes from bad paths, empty files, or unsupported file types. | Validates `.csv`/`.txt` files and reads UTF-8 text safely (`LogFileError`). |
| [`log_parser.py`](log_parser.py) | Raw logs vary in formatting and may contain missing fields. | Parses CSV headers/aliases and TXT key=value lines into structured `LogEvent` dataclasses while logging non-fatal warnings for missing timestamps, IPs, or usernames. |
| [`detector.py`](detector.py) | Separates security rule logic from file I/O and UI display. | Groups `FAILED` events by `(username, ip_address)` and detects bursts meeting `threshold` (default `3`) within `window_minutes` (default `15`). Single typos are ignored. |
| [`main.py`](main.py) | Provides an easy interface to run and explain the pipeline. | Offers both interactive menu mode and `--file` CLI flags, printing parsed records, counts, and supporting line evidence. |
| [`sample_logs.csv`](sample_logs.csv) | Enables safe offline testing without real credentials or PII. | Contains 16 synthetic records covering normal logins, 1 isolated typo (`bob.smith`), and repeated failure bursts (`david.kumar`, `admin.ops`). |
| [`test_day1.py`](test_day1.py) | Verifies correctness and edge cases automatically. | Tests missing files, empty files, missing timestamps, TXT parsing, isolated typos, and end-to-end sample analysis. |

---

## 3. Setup Instructions (Windows CMD)

From the project root `AI-Security-Log-Analyzer-Agent`:

```cmd
.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 4. Execution Commands (Windows CMD)

Navigate to `Day-1`:

```cmd
cd Day-1
```

### Run Interactive Menu
```cmd
python main.py
```

### Run Directly on Sample Logs
```cmd
python main.py --file sample_logs.csv
```

### Customize Threshold and Time Window
```cmd
python main.py --file sample_logs.csv --threshold 4 --window 10
```

### Run Unit Tests
```cmd
python -m unittest test_day1.py -v
```

---

## 5. Sample Input Format (`sample_logs.csv`)

```csv
timestamp,username,ip_address,event_type,status
2026-01-15 08:15:10,alice.johnson,10.10.1.24,LOGIN,SUCCESS
2026-01-15 08:30:05,bob.smith,10.10.2.15,LOGIN,FAILED
2026-01-15 08:30:38,bob.smith,10.10.2.15,LOGIN,SUCCESS
2026-01-15 09:10:02,david.kumar,203.0.113.45,LOGIN,FAILED
```

---

## 6. Verified Output Excerpt

```text
Log File Analysed       : sample_logs.csv
Total Records Read      : 16
Parsed Log Events       : 16
Skipped Blank/Bad Lines : 0
Successful Logins       : 6
Failed Logins           : 10
Repeated Failure Alerts : 2

[ALERT-001] Repeated Failed Login Attempts
  Username       : admin.ops
  Source IP      : 198.51.100.77
  Failure Count  : 4 (within 15 min window)
  Time Span      : 2026-01-15 11:02:10 -> 2026-01-15 11:03:42
  Evidence Lines : 13, 14, 15, 16

[ALERT-002] Repeated Failed Login Attempts
  Username       : david.kumar
  Source IP      : 203.0.113.45
  Failure Count  : 5 (within 15 min window)
  Time Span      : 2026-01-15 09:10:02 -> 2026-01-15 09:12:48
  Evidence Lines : 7, 8, 9, 10, 11
```

Notice `bob.smith` (line 4 `FAILED`, line 5 `SUCCESS`) is counted in `Failed Logins: 10` but **not** flagged as an alert because 1 failed attempt is below the threshold.

---

## 7. Limitations (Day 1 Scope)
- Detects repeated failed logins by `(username, ip_address)` only; cross-user password spraying, risk classification, and AI explanations will be added in **Day 2**.
- Interactive web dashboard and downloadable incident reports will be added in **Day 3**.

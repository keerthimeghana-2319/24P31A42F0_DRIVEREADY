# AI Security Log Analyzer Agent – Day 1: Log Ingestion, Threat Detection & Evidence-Based Reporting

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026

---

## 1. Project Title
**AI Security Log Analyzer Agent (Day-1 Foundation)**

---

## 2. Introduction
Modern applications and enterprise servers generate thousands of authentication events daily. Distinguishing harmless user mistakes (such as a mistyped password) from genuine security threats (such as brute-force guessing, password spraying, or suspicious post-failure privilege changes) requires structured correlation across timestamps, usernames, source IP addresses, and event types.

Day 1 establishes the core defensive engine of the **AI Security Log Analyzer Agent**: a modular Python 3 command-line application that validates CSV security logs, applies configurable time-window detection rules, assigns transparent evidence-based risk scores, and presents clear defensive reports while preparing an extensible interface for future LLM-powered analysis.

---

## 3. Problem Statement
Security analysts and beginners reviewing raw authentication logs face three common challenges:
1. **Alert Fatigue:** Naive scripts treat every failed login as an attack, flooding analysts with false positives from normal typos.
2. **Lack of Context & Evidence:** Raw log lines rarely highlight multi-event sequences such as repeated failures followed by a successful login or privilege escalation.
3. **Opaque Risk Decisions:** Without transparent scoring and separation between raw facts and interpretation, responders cannot tell *why* an alert was marked `CRITICAL` versus `LOW`, or safely prepare logs for future AI assistance.

---

## 4. Project Objectives
- Parse and validate CSV security log files while handling missing or malformed fields gracefully without crashing.
- Detect repeated failed login attempts grouped by username and source IP within a configurable sliding time window.
- Identify high-risk sequences such as successful logins or sensitive actions occurring shortly after repeated failures.
- Avoid false-positive escalation for isolated 1–2 failed login typos.
- Classify every finding as `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` using configurable, transparent, evidence-based scoring.
- Separate deterministic detection logic from explanation and reporting logic to enable future, user-consented AI/LLM integration.
- Deliver an intuitive, Windows-friendly CLI backed by automated unit tests and a realistic synthetic dataset.

---

## 5. Features
- **Robust CSV Validation (`LogParser`):**
  - Verifies file existence, `.csv` extension, non-empty size, UTF-8/BOM encoding, and required columns (`timestamp`, `username`, `ip_address`, `event_type`, `status`, plus common header aliases).
  - Validates IPv4/IPv6 addresses via Python's `ipaddress` module and parses multiple timestamp formats.
  - Recovers missing non-critical fields (e.g., `<unknown>` username) and skips corrupt rows cleanly with line-numbered data-quality warnings.
- **Multi-Rule Suspicious Activity Detection (`DetectionEngine`):**
  - `RULE-001`: Repeated Failed Logins (Same Username & Source IP within time window).
  - `RULE-002`: Successful Login Following Repeated Failures (tracks whether the success IP matched or changed).
  - `RULE-003`: Password Spraying Pattern (single IP targeting multiple distinct usernames).
  - `RULE-004`: Distributed Failed Attempts (single username targeted from multiple distinct IPs).
  - `RULE-005`: Suspicious Sensitive Action After Failed Logins (e.g., `PRIVILEGE_ESCALATION`, `MFA_DISABLED`, `ROLE_CHANGE`, `PASSWORD_RESET` after recent failures).
- **Evidence-Based Risk Classification:**
  - Transparent 0–100 scoring breakdown combining rule base points, failure volume, velocity, account privilege indicators, and IP changes.
  - Configurable severity cutoffs (`LOW` < 30, `MEDIUM` 30–54, `HIGH` 55–79, `CRITICAL` >= 80).
- **AI-Ready Agent Architecture:**
  - `BaseExplainer` interface decouples detection from narrative explanation.
  - `RuleBasedExplainer` runs 100% offline in Day-1, clearly distinguishing `[Observed Evidence]` from `[Interpretation]`.
  - `FutureLLMExplainer` placeholder documents Day-2/Day-3 opt-in consent and redaction safeguards without making fake API calls.
- **Interactive & Flag-Based CLI:**
  - Interactive menu for selecting `sample_logs.csv`, browsing/entering custom CSVs, and adjusting thresholds.
  - Direct CLI flags (`--file`, `--threshold`, `--window`, `--json-out`) for automation and scripting.

---

## 6. Technologies Used
- **Language:** Python 3.11+ (compatible with Python 3.9+)
- **Standard Library Modules:** `csv`, `datetime`, `ipaddress`, `pathlib`, `argparse`, `dataclasses`, `collections`, `json`, `abc`, `unittest`
- **External Dependencies:** None required for Day-1 (zero third-party installation friction on Windows CMD / VS Code).

---

## 7. System Architecture

The agent follows a clean 4-stage pipeline where deterministic detection is strictly isolated from explanation and presentation:

```mermaid
flowchart LR
    A["CSV Log File"] --> B["LogParser\n(Validate & Normalize)"]
    B --> C["DetectionEngine\n(Sliding-Window Rules & Risk Scoring)"]
    C --> D["BaseExplainer\n(Day-1: RuleBasedExplainer\nFuture: FutureLLMExplainer)"]
    D --> E["SecurityReportFormatter\n(CLI Report & JSON Export)"]
```

### Component Responsibilities
1. **`LogParser`**: Reads CSV rows, validates headers/timestamps/IPs, emits `LogRecord` objects sorted chronologically plus `ParseWarning` diagnostics.
2. **`DetectionEngine`**: Evaluates `RULE-001` through `RULE-005` using `AnalyzerConfig` thresholds and builds `SecurityFinding` objects with `ScoreContribution` breakdowns.
3. **`BaseExplainer` / `RuleBasedExplainer`**: Enriches each finding with factual `[Observed Evidence]`, cautious `[Interpretation]`, `[Risk Rationale]`, and non-destructive `[Defensive Recommendations]`.
4. **`SecurityLogAnalyzerAgent` & `SecurityReportFormatter`**: Coordinates the pipeline and formats ASCII-safe reports for Windows CMD, VS Code, or JSON export.

---

## 8. Working Methodology
1. **Ingest & Validate:** The user selects a log file via the CLI menu or `--file`. `LogParser` validates the CSV structure and normalizes timestamps, IP addresses, and statuses (`SUCCESS`, `FAILED`).
2. **Chronological Ordering:** Records are sorted by timestamp so sliding time windows remain accurate even if log rows arrive slightly out of order.
3. **Pattern Correlation:** `DetectionEngine` groups events by `(username, ip_address)`, `username`, and `ip_address` within configurable windows (`threshold=3`, `window=15 mins` by default). Isolated failures (1–2 attempts) are counted separately as normal user errors rather than flagged as attacks.
4. **Evidence-Based Scoring:** Each triggered rule calculates a score from documented factors and maps it to `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
5. **Explanation & Reporting:** `RuleBasedExplainer` generates human-readable explanations and defensive guidance, and `SecurityReportFormatter` prints the final report.

---

## 9. Project Folder Structure

```text
AI-Security-Log-Analyzer-Agent/
├── Day-1/
│   ├── task.py             # Main application, detection engine, explainer, and CLI
│   ├── sample_logs.csv     # Synthetic test dataset (28 realistic log events)
│   ├── test_task.py        # 14 automated unit tests covering parsing, rules, and edge cases
│   ├── requirements.txt    # Python dependency notes (stdlib-only for Day-1)
│   └── README.md           # This documentation file
├── Day-2/
│   ├── task.py             # Future task placeholder
│   └── README.md
├── Day-3/
│   ├── task.py             # Future task placeholder
│   └── README.md
├── .gitignore
└── README.md
```

---

## 10. Installation Instructions

1. Ensure **Python 3.9 or higher** is installed (tested on Python 3.11.9 on Windows):
   ```cmd
   python --version
   ```
2. Clone the repository (if not already local) and navigate to the `Day-1` directory:
   ```cmd
   git clone https://github.com/keerthimeghana-2319/24P31A42F0_DRIVEREADY.git
   cd 24P31A42F0_DRIVEREADY\Day-1
   ```
3. *(Optional)* Create and activate a virtual environment and verify `requirements.txt`:
   ```cmd
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```
   *(Day-1 uses Python standard library modules only, so `task.py` also runs directly without installing extra packages.)*

---

## 11. Execution Instructions

### Option A: Interactive Menu (Recommended for Beginners)
```cmd
cd Day-1
python task.py
```
Choose option `1` to analyse `sample_logs.csv`, option `2` to choose a custom CSV file, or option `3` to adjust the failure threshold and time window.

### Option B: Direct CLI Command
```cmd
python task.py --file sample_logs.csv
```

### Option C: Custom Thresholds & JSON Export
```cmd
python task.py --file sample_logs.csv --threshold 3 --window 15 --json-out report.json
```

### Option D: Run Automated Unit Tests
```cmd
python -m unittest test_task.py -v
```

---

## 12. Sample Input Format

Input files must be CSV files containing the following 5 columns:

| Column | Description | Example |
|---|---|---|
| `timestamp` | Event date/time (`YYYY-MM-DD HH:MM:SS` or ISO-8601) | `2026-01-15 11:02:10` |
| `username` | Account identifier (synthetic/fictional) | `admin.ops` |
| `ip_address` | Valid IPv4 or IPv6 source address | `198.51.100.77` |
| `event_type` | Event category (`LOGIN`, `SSO_LOGIN`, `LOGOUT`, `PRIVILEGE_ESCALATION`, etc.) | `LOGIN` |
| `status` | Authentication outcome (`SUCCESS`, `FAILED`, etc.) | `FAILED` |

Example rows from [`sample_logs.csv`](sample_logs.csv):
```csv
timestamp,username,ip_address,event_type,status
2026-01-15 08:15:10,alice.johnson,10.10.1.24,LOGIN,SUCCESS
2026-01-15 08:30:05,bob.smith,10.10.2.15,LOGIN,FAILED
2026-01-15 08:30:38,bob.smith,10.10.2.15,LOGIN,SUCCESS
2026-01-15 09:10:02,david.kumar,203.0.113.45,LOGIN,FAILED
```

---

## 13. Expected Output

Running `python task.py --file sample_logs.csv` produces a structured report like the verified output below:

```text
============================================================================
AI SECURITY LOG ANALYZER AGENT - DAY 1 SECURITY REPORT
============================================================================
Generated At            : 2026-11-29 21:33:44
Log File Analysed       : sample_logs.csv
Analyzer Mode           : Deterministic Rule Engine + Structured Evidence Explainer (Day-1 Offline)
Detection Config        : threshold=3 failures, window=15 mins

SUMMARY METRICS
----------------------------------------------------------------------------
Total Log Records Analysed   : 28 (rows read: 28, skipped: 0)
Successful Login Count       : 9
Failed Login Count           : 19
Isolated/Normal Failures     : 2
Suspicious Activity Count    : 6
Overall Risk Classification  : [CRITICAL]
Affected Usernames           : admin.ops, alice.johnson, bob.smith, charlie.patel, david.kumar, elena.ross, svc.backup
Relevant Source IP Addresses : 192.0.2.150, 192.0.2.99, 198.51.100.151, 198.51.100.77, 203.0.113.152, 203.0.113.45
Detection Rules Triggered    : RULE-001 (Repeated Failed Logins (Same User & Source IP)), RULE-002 (Successful Login Following Repeated Failures), RULE-003 (Password Spraying Pattern (Multiple Users from One IP)), RULE-004 (Distributed Failed Attempts (Multiple IPs on One Account)), RULE-005 (Suspicious Sensitive Action After Failed Logins)

EXECUTIVE SUMMARY
----------------------------------------------------------------------------
Analysed 28 log record(s) (9 successful, 19 failed). Detected 6 suspicious finding(s) [CRITICAL: 2, HIGH: 1, MEDIUM: 3]. 2 isolated failed login(s) fell below suspicious thresholds and were not flagged as attacks. Note: Findings reflect risk indicators requiring analyst verification, not confirmed compromises.
```

Each finding prints its severity (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`), risk score breakdown, `[Observed Evidence]`, `[Interpretation]`, exact CSV row timeline, and `[Defensive Recommendations]`.

---

## 14. Testing Scenarios

Both [`sample_logs.csv`](sample_logs.csv) and [`test_task.py`](test_task.py) verify the following scenarios:

| Scenario | Test Coverage | Expected Outcome |
|---|---|---|
| Normal logins & single typo | `bob.smith` / `elena.ross` 1 `FAILED` followed by `SUCCESS` | Counted in failed logins; **not** flagged as suspicious |
| Repeated failures from one IP | `david.kumar` 6 `FAILED` logins in 3.38 mins (`203.0.113.45`) | `RULE-001` triggered (`HIGH`, score 56/100) |
| Post-failure success & escalation | `admin.ops` 4 `FAILED` logins then `SUCCESS` + `PRIVILEGE_ESCALATION` | `RULE-002` (`CRITICAL`, 85/100), `RULE-005` (`CRITICAL`, 84/100), `RULE-001` (`MEDIUM`, 54/100) |
| Password spraying | `192.0.2.99` failing against 4 users in 3 mins | `RULE-003` triggered (`MEDIUM`, 53/100) |
| Distributed account targeting | `svc.backup` failing from 3 distinct IPs in 3 mins | `RULE-004` triggered (`MEDIUM`, 50/100) |
| Time-window boundary | 3 failures spaced 1 hour apart (window=15 mins) | No false cluster detected |
| Borderline low-risk burst | 3 failures over 8 mins for non-privileged user | `RULE-001` triggered (`LOW`, 25/100) |
| Malformed / missing CSV data | Bad timestamp, invalid IP, missing username, blank row | Graceful warnings & row skipping without crashing |

---

## 15. Limitations
- **Offline Rule Engine Only (Day-1):** `FutureLLMExplainer` is an architectural stub; no live LLM API is connected in Day-1.
- **CSV Schema Scope:** Day-1 expects structured CSV logs with the 5 core fields rather than raw unstructured syslog or Windows Event Log (`.evtx`) binaries.
- **No Automated Remediation:** By ethical design, the agent does not block IPs or disable accounts automatically; human analyst verification is required.
- **Indicator vs. Proof:** Detected anomalies represent risk signals, not definitive proof of compromise (e.g., a legitimate user forgetting a password before succeeding can trigger `RULE-002`).

---

## 16. Future Enhancements
- **Day-2:** Multi-format log parsers (JSON, Apache/SSH auth logs) and optional, user-consented LLM explanation via `FutureLLMExplainer` with automated PII/IP redaction.
- **Day-3:** Agentic multi-step triage, historical baseline comparison, and Markdown/HTML incident report export.

# AI Security Log Analyzer Agent – Day 4: Advanced Log Analysis & Event Correlation

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026

---

## 1. Project Title
**AI Security Log Analyzer Agent — Day 4: Multi-Log Event Correlation & Configurable Rules**

---

## 2. Day's Objective
Upgrade the Day-1 single-file detection engine into a multi-file **Event Correlation Engine** backed by externalized JSON detection rules (`detection_rules.json`), entity grouping (username and source IP), unified chronological timelines, and cross-rule incident clustering.

---

## 3. Problem Statement
In real environments, suspicious activity rarely lives inside a single isolated log file or triggers just one rule:
- An attacker may fail logins on a gateway log and succeed or disable MFA on an application portal log.
- Hardcoding thresholds inside Python scripts makes tuning difficult for SOC teams.
- Merging multiple CSV files naively causes row-number collisions and obscures which log source recorded each event.

---

## 4. Features Implemented
- **Multi-Log File Ingestion (`MultiLogProcessor`):** Combines one or more CSV log files (or uploaded streams) using Day-1's validation and normalization pipeline while preserving `source_file`, `row_number`, and globally unique `Event ID`s (`EVT-0001`, ...).
- **Entity Grouping & Timelines:** Builds per-username and per-source-IP event timelines across combined datasets.
- **Externalized Detection Rules (`detection_rules.json`):** Separates rule thresholds, correlation windows, severity cutoffs, privileged account prefixes, and sensitive event types from Python code.
- **Cross-Rule Incident Clustering (`EventCorrelator`):** Connects related findings sharing a username or source IP within `correlation_window_minutes` (45 minutes by default) into unified `IncidentCluster` timelines (`INC-001`, ...).
- **Evidence-Based Risk Classification:** Explains every severity assignment with transparent score breakdowns while avoiding claims that suspicious indicators prove compromise.

---

## 5. Technologies Used
- **Language:** Python 3.11+
- **Modules:** `json`, `csv`, `datetime`, `ipaddress`, `pathlib`, `argparse`, `dataclasses`, `importlib.util`, `unittest`
- **Shared Integration:** Reuses `LogParser`, `DetectionEngine`, `AnalyzerConfig`, `RuleBasedExplainer`, and `SEVERITY_ORDER` directly from [`../Day-1/task.py`](../Day-1/task.py).

---

## 6. Implementation Methodology
1. **Load External Rules:** `load_detection_rules()` reads `detection_rules.json` and constructs an `AnalyzerConfig` plus correlation parameters.
2. **Ingest & Normalize Multiple CSVs:** `MultiLogProcessor` validates each file via Day-1's `LogParser`, handles missing/malformed rows gracefully with warnings, disambiguates duplicate filenames (e.g., `Day-1/sample_logs.csv` vs `Day-4/sample_logs.csv`), and sorts all events chronologically.
3. **Collision-Safe Detection:** `EventCorrelator` maps each `CorrelatedEvent` to a unique sequential index before invoking Day-1's `DetectionEngine`, ensuring multi-file row numbers never collide.
4. **Incident Clustering:** Connected findings sharing usernames or source IPs within the correlation window are grouped via BFS into `IncidentCluster` objects with unified timelines.

---

## 7. File Descriptions

| File | Description |
|---|---|
| [`task.py`](task.py) | Day-4 CLI supporting `--files`, `--rules`, `--threshold`, `--window`, `--json-out`, and interactive menu |
| [`event_correlator.py`](event_correlator.py) | `MultiLogProcessor`, `EventCorrelator`, `load_detection_rules`, and Day-1 integration bridge |
| [`detection_rules.json`](detection_rules.json) | Externalized thresholds, severity cutoffs, sensitive event types, and rule definitions |
| [`sample_logs.csv`](sample_logs.csv) | Synthetic 26-event dataset (`2026-01-16`) covering VPN, SSO, API auth, spraying, and MFA disablement |
| [`test_day4.py`](test_day4.py) | Unit tests for JSON rules, malformed/empty files, multi-file reproducibility, and clustering |
| [`requirements.txt`](requirements.txt) | Dependency notes (Python 3 standard library only) |
| [`README.md`](README.md) | Day-4 technical documentation |

---

## 8. Installation Instructions

```cmd
cd 24P31A42F0_DRIVEREADY\Day-4
pip install -r requirements.txt
```
*(Uses Python 3 standard library modules only; no external packages are required for Day-4.)*

---

## 9. Execution Commands

- **Interactive CLI:**
  ```cmd
  python task.py
  ```
- **Correlate Day-1 and Day-4 sample datasets together:**
  ```cmd
  python task.py --files ..\Day-1\sample_logs.csv sample_logs.csv
  ```
- **Export correlation JSON:**
  ```cmd
  python task.py --files sample_logs.csv --json-out day4_report.json
  ```
- **Run unit tests:**
  ```cmd
  python -m unittest test_day4.py -v
  ```

---

## 10. Sample Input

Excerpt from [`sample_logs.csv`](sample_logs.csv):
```csv
timestamp,username,ip_address,event_type,status
2026-01-16 08:10:15,neha.verma,10.20.1.14,VPN_LOGIN,SUCCESS
2026-01-16 10:12:05,admin.ops,203.0.113.210,LOGIN,FAILED
2026-01-16 10:15:20,admin.ops,198.51.100.77,LOGIN,SUCCESS
2026-01-16 10:16:05,admin.ops,198.51.100.77,MFA_DISABLED,SUCCESS
```

---

## 11. Expected Output

Verified summary when correlating `..\Day-1\sample_logs.csv` and `sample_logs.csv`:

```text
CORRELATION & SUMMARY METRICS
------------------------------------------------------------------------------
Total Events Processed  : 54 (rows read: 54, skipped: 0)
Successful Logins       : 19
Failed Logins           : 35
Isolated/Normal Fails   : 4
Correlated Events       : 36
Suspicious Findings     : 14
High/Critical Alerts    : 7
Incident Clusters       : 8
Overall Risk Level      : [CRITICAL]
Event Timestamps Span   : 2026-01-15 08:15:10 to 2026-01-16 13:08:50
```

---

## 12. Testing Scenarios

Verified in [`test_day4.py`](test_day4.py) (6/6 passing):
1. Loading and validating `detection_rules.json`.
2. Normal successful logins + single isolated typo (0 suspicious findings).
3. Missing timestamps, invalid IP addresses, and blank rows (handled with warnings, zero crashes).
4. Empty log file (`LogFileValidationError` raised cleanly).
5. Multi-file correlation reproducibility across `Day-1/sample_logs.csv` + `Day-4/sample_logs.csv` (54 events).
6. Cross-file correlation linking `RULE-001`, `RULE-002`, and `RULE-005` into a single `CRITICAL` cluster.

---

## 13. Limitations
- Expects CSV files conforming to the 5 canonical authentication columns (`timestamp`, `username`, `ip_address`, `event_type`, `status`).
- Correlation currently groups by shared username/IP within a time window; it does not include GeoIP or threat-intelligence feed lookups.

---

## 14. Future Improvements
- Support JSON Lines (`.jsonl`) and syslog ingestion alongside CSV.
- Add configurable IP allowlists for known internal scanners or health-check hosts.

# AI Security Log Analyzer Agent

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Domain:** Defensive Cybersecurity, Log Correlation & AI-Assisted SOC Operations  
**Status:** Day-1, Day-4, Day-5, and Day-6 Completed (Day-2 & Day-3 Preserved as Placeholders)

---

## Project Overview

The **AI Security Log Analyzer Agent** is a modular, educational, defensive cybersecurity platform that ingests authentication and system CSV logs, detects suspicious authentication patterns, correlates related multi-source events into investigation timelines, classifies risks with transparent evidence-based scoring, investigates findings with an opt-in AI agent (with local offline fallback), and presents everything inside an interactive **Streamlit SOC Dashboard** with downloadable Markdown, CSV, and PDF incident reports.

---

## End-to-End Architecture

```mermaid
flowchart LR
    A["Day-1: LogParser & DetectionEngine\n(CSV Validation, Rules 001-005, Risk Scoring)"] --> B["Day-4: MultiLogProcessor & EventCorrelator\n(Multi-CSV Merge, detection_rules.json, Incident Clusters)"]
    B --> C["Day-5: AISecurityInvestigationAgent\n(Opt-in LLM + Redaction + Local Rule Fallback + Q&A)"]
    C --> D["Day-6: Streamlit SOC Dashboard & Reports\n(Charts, Filters, Interactive Q&A, MD/CSV/PDF Export)"]
```

---

## Repository Structure

```text
24P31A42F0_DRIVEREADY/ (AI-Security-Log-Analyzer-Agent)
├── Day-1/
│   ├── task.py               # Core CSV LogParser, DetectionEngine, RuleBasedExplainer & CLI
│   ├── sample_logs.csv       # Synthetic baseline authentication dataset (28 events)
│   ├── test_task.py          # 14 unit tests
│   ├── requirements.txt
│   └── README.md
├── Day-2/
│   ├── task.py               # Future task placeholder
│   └── README.md
├── Day-3/
│   ├── task.py               # Future task placeholder
│   └── README.md
├── Day-4/
│   ├── task.py               # Day-4 Multi-Log Correlation CLI
│   ├── event_correlator.py   # MultiLogProcessor, EventCorrelator, IncidentCluster builder
│   ├── detection_rules.json  # Externalized thresholds, windows & rule metadata
│   ├── sample_logs.csv       # Synthetic VPN/Portal/API dataset (26 events)
│   ├── test_day4.py          # 6 unit tests
│   ├── requirements.txt
│   └── README.md
├── Day-5/
│   ├── task.py               # Day-5 Investigation & Q&A CLI
│   ├── ai_analyzer.py        # Consent-gated LLM agent + transparent local fallback
│   ├── prompts.py            # Evidence-grounded prompts & IP/username redaction
│   ├── .env.example          # Environment variable template (no hardcoded secrets)
│   ├── test_day5_day6.py     # 6 integration & report export tests
│   ├── requirements.txt
│   └── README.md
├── Day-6/
│   ├── app.py                # Interactive Streamlit SOC Dashboard
│   ├── report_generator.py   # Markdown, CSV, and PDF report generator
│   ├── requirements.txt
│   └── README.md
├── reports/                  # Output folder for saved incident reports
├── screenshots/              # Folder for dashboard captures
├── .gitignore
└── README.md
```

---

## Quick Execution Guide (Windows CMD / VS Code)

### Day 1 – Core Log Analyzer CLI
```cmd
cd Day-1
python task.py --file sample_logs.csv
```

### Day 4 – Multi-Log Event Correlation
```cmd
cd Day-4
python task.py --files ..\Day-1\sample_logs.csv sample_logs.csv
```

### Day 5 – AI Investigation & Security Q&A Agent
```cmd
cd Day-5
python task.py --files ..\Day-1\sample_logs.csv ..\Day-4\sample_logs.csv -q "What are the most suspicious findings?"
```

### Day 6 – Interactive Streamlit SOC Dashboard
```cmd
cd Day-6
pip install -r requirements.txt
streamlit run app.py
```

### Run All Unit Tests
```cmd
python -m unittest discover -s Day-1 -p "test_*.py" -v
python -m unittest discover -s Day-4 -p "test_*.py" -v
python -m unittest discover -s Day-5 -p "test_*.py" -v
```

---

## Security & Ethical Safeguards
- **Synthetic/Authorized Data Only:** Sample datasets use RFC 5737 documentation IPs and fictional usernames.
- **Strictly Defensive:** Never executes attacks, never automatically blocks IPs, and never disables accounts.
- **Privacy & Consent:** External LLM calls are disabled by default and require explicit user consent plus optional IP/username redaction.
- **Fact vs. Interpretation:** Clearly separates observed log evidence from analytical explanations and never claims suspicious indicators alone prove a confirmed compromise.

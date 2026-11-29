# AI Security Log Analyzer Agent

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Domain:** Defensive Cybersecurity & AI-Assisted Security Operations  
**Status:** Day-1 Complete | Day-2 & Day-3 Prepared as Future Task Placeholders

---

## Project Overview

The **AI Security Log Analyzer Agent** is a defensive cybersecurity project designed to ingest system and authentication logs, detect suspicious authentication patterns, classify risks using evidence-based scoring, and produce clear, human-readable security incident reports.

The architecture intentionally separates **deterministic evidence detection** from **explanation and narrative generation**, establishing a safe, verifiable foundation before integrating user-consented Large Language Model (LLM) reasoning in upcoming phases.

---

## Repository Structure

```text
24P31A42F0_DRIVEREADY/ (AI-Security-Log-Analyzer-Agent)
├── Day-1/
│   ├── task.py               # Core Day-1 Log Analyzer Agent & CLI
│   ├── sample_logs.csv       # Synthetic authentication & security dataset
│   ├── test_task.py          # Automated unit tests (unittest)
│   ├── requirements.txt      # Dependency specification (Python 3 stdlib)
│   └── README.md             # Detailed Day-1 technical documentation
├── Day-2/
│   ├── task.py               # Future task placeholder
│   └── README.md             # Day-2 placeholder documentation
├── Day-3/
│   ├── task.py               # Future task placeholder
│   └── README.md             # Day-3 placeholder documentation
├── .gitignore
└── README.md                 # Root project overview & roadmap
```

---

## Development Roadmap

| Phase | Focus Area | Status |
|---|---|---|
| **Day 1** | CSV log parsing & validation, sliding-window failed login detection, multi-rule suspicious pattern analysis, configurable evidence-based risk classification (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`), separated explanation layer, CLI, and unit tests. | **Completed** |
| **Day 2** | Expanded log format support and optional, user-consented LLM-assisted incident summarization via `BaseExplainer` / `FutureLLMExplainer`. | **Placeholder (Upcoming)** |
| **Day 3** | Multi-step agentic triage, privacy-preserving log redaction, and read-only analyst response workflows. | **Placeholder (Upcoming)** |

---

## Quick Start (Day-1)

From Windows Command Prompt (CMD) or VS Code terminal (inside the repository root):

```cmd
cd Day-1
python task.py
```

Or run directly against the synthetic dataset:

```cmd
python task.py --file sample_logs.csv
```

Run the automated test suite:

```cmd
python -m unittest test_task.py -v
```

See [`Day-1/README.md`](Day-1/README.md) for full documentation, architecture diagrams, testing scenarios, and sample output.

---

## Security & Ethical Principles

- Uses **only synthetic or authorized log data** (no real credentials or PII).
- Strictly **defensive**: does not execute attacks or automatically block IPs / disable accounts.
- Never sends private logs to external AI services without explicit user consent.
- Clearly separates **observed deterministic evidence** from **analytical interpretations** and never claims that suspicious indicators alone prove a confirmed compromise.

# AI Security Log Analyzer Agent – Day 6: LangGraph Workflow, Intent Routing & Specialist Agents

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Framework:** LangGraph (`StateGraph`, `START`, `END`, `add_conditional_edges`) + LangChain + Groq API

---

## 1. Day-6 Objectives
- Separate **fixed orchestration** (LangGraph `StateGraph` router) from **focused specialist reasoning** (`create_agent`).
- Define shared state (`SOCState`) and structured intent classification (`Intent`) in `state.py`.
- Build three single-purpose specialist agents (`log_agent`, `policy_agent`, `incident_agent`) in `specialists.py`.
- Stream node-by-node updates (`stream_mode="updates"`) and generate a visual workflow diagram (`workflow_graph.png`) in `main.py`.

---

## 2. Workflows vs. Agents (Why Both?)
- **Why use a fixed Workflow (`StateGraph`) on the outside?**
  Routing a user's message into `log_query`, `policy_faq`, `incident_log`, or `other` is predictable and auditable. Using a fixed `StateGraph` with `add_conditional_edges` guarantees that greetings (`"Good morning!"`) never waste an LLM tool-calling loop, and log questions never accidentally call `log_incident`.
- **Why use focused Agents inside each branch?**
  Inside each branch (`log_query`, `policy_faq`, `incident_log`), the specialist agent still needs reasoning to pick the right parameters, call multiple tools if needed, or validate Pydantic inputs—with a much smaller tool list and sharper system prompt than a single monolithic agent.

---

## 3. State, Nodes, and Conditional Edges

- **State (`SOCState`):** `{"message": str, "intent": str, "reply": str}`
- **Nodes:**
  - `classify`: Uses `llm.with_structured_output(Intent)` to return `{"intent": ...}`.
  - `log_query`: Runs `log_agent` (`[check_ip_activity, check_user_activity, get_severity_summary]`).
  - `policy_faq`: Runs `policy_agent` (`[search_security_playbook]`).
  - `incident_log`: Runs `incident_agent` (`[get_severity_summary, log_incident]`).
  - `other`: Fixed polite response without invoking an LLM agent.
- **Conditional Edges:**
  `START` -> `classify` -> `route(state)` -> (`log_query` | `policy_faq` | `incident_log` | `other`) -> `END`.

---

## 4. Module Descriptions

| File | Purpose |
|---|---|
| [`state.py`](state.py) | `SOCState` TypedDict and Pydantic `Intent` structured classifier schema. |
| [`specialists.py`](specialists.py) | Focused `log_agent`, `policy_agent`, and `incident_agent` reusing Day-4 & Day-5 tools. |
| [`workflow.py`](workflow.py) | Builds and compiles `StateGraph(SOCState)` exported as `graph`. |
| [`main.py`](main.py) | Loads Day-3 sample logs, saves `workflow_graph.png`, runs the 4-branch streaming suite, and opens interactive CLI. |
| [`test_day6.py`](test_day6.py) | Unit tests for `Intent`, `route()`, `other_node`, mocked 4-branch streaming, and Mermaid export. |

---

## 5. How to Run in Windows CMD

```cmd
cd "c:\Users\keerthi meghana\Downloads\agentai\AI-Security-Log-Analyzer-Agent"
.venv\Scripts\activate
cd Day-6
python main.py
```

Run only the 4-branch streaming test suite and diagram export:
```cmd
python main.py --tests-only
```

Run unit tests:
```cmd
python -m unittest test_day6.py -v
```

*(Note: Running `main.py` also generates `Day-6/workflow_graph.png` when Mermaid rendering is reachable, or prints the Mermaid graph text offline.)*

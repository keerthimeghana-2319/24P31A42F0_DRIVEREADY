# AI Security Log Analyzer Agent – Day 5: Conversation Memory & ChromaDB RAG

**Program:** Aditya University – Drive Ready AI Agents | One Person Company (OPC) Initiative 2026  
**Framework:** LangChain + LangGraph (`InMemorySaver`) + Groq API + ChromaDB

---

## 1. Day-5 Objectives
- Build a **ChromaDB Vector Knowledge Base** (`knowledge_base.py`) containing SOC policies, escalation SLAs, and incident response playbooks.
- Expose semantic retrieval to the agent via a LangChain `@tool` (`search_security_playbook` in `rag_tool.py`).
- Add **per-thread conversation memory** using LangGraph's `InMemorySaver` checkpointer (`agent.py`).
- Demonstrate isolated analyst threads (`analyst_1` vs. `analyst_2`) in an interactive CLI (`main.py`).
- Run automated sign-off evaluation across live log queries, playbook RAG queries, and out-of-scope guardrails (`tests.csv` + `evaluate.py`).

---

## 2. Three Types of AI Memory Explained

| Memory Type | Purpose | How It Works in Our Project |
|---|---|---|
| **Short-Term / Thread Memory** | Remembers messages within one ongoing analyst conversation. | Implemented via LangGraph `InMemorySaver()` keyed by `config={"configurable": {"thread_id": thread_id}}`. Switching from `analyst_1` to `analyst_2` isolates each analyst's context. |
| **Semantic / Knowledge Memory (RAG)** | Stores domain rules and policies outside the model prompt and retrieves only relevant chunks on demand. | Implemented via ChromaDB (`soc_security_playbooks` collection) queried by `search_security_playbook(question)`. |
| **Persistent External Record Memory** | Stores validated outputs permanently outside the LLM session. | Implemented in Day 4 via `log_incident` -> Google Sheets (`"AI Security Incident Log"`) or `Day-4/local_incident_log.csv`. |

---

## 3. How Threads & ChromaDB RAG Work

1. **Thread Isolation (`InMemorySaver`):** Every call to `chat(thread_id, text)` passes a unique `thread_id`. LangGraph saves and reloads message history separately per `thread_id`, so `analyst_1` and `analyst_2` never leak context into each other.
2. **ChromaDB RAG (`knowledge_base.py` + `rag_tool.py`):**
   - Policy facts are split cleanly using `chunk_text(text, size=300, overlap=50)` and stored via `collection.upsert(...)`.
   - When the user asks a policy/SLA/procedure question, the agent calls `search_security_playbook(question)` (`n_results=3`) and answers strictly from retrieved chunks.
   - If a question is out of scope (not covered in the playbook), the system prompt instructs the agent to reply: *"That is not covered in our security playbook; please check with the SOC lead."*

---

## 4. Installation Instructions (Windows CMD)

From the project root `AI-Security-Log-Analyzer-Agent`:

```cmd
.venv\Scripts\activate
pip install -r requirements.txt
```

---

## 5. Execution Commands (Windows CMD)

### Verify ChromaDB Knowledge Base Directly
```cmd
cd AI-Security-Log-Analyzer-Agent\Day-5
python knowledge_base.py
```

### Run the Multi-Thread Isolation Demo (`analyst_1` vs. `analyst_2`)
```cmd
python main.py --demo
```

### Launch Interactive Multi-Thread Chat
```cmd
python main.py
```
Inside chat, use `/thread analyst_2` to switch threads, `/demo` to run the 2-thread isolation check, or `exit` to quit.

### Run Automated Sign-Off Evaluation (`tests.csv`)
```cmd
python evaluate.py
```

---

## 6. Example Verified Results

- **ChromaDB Knowledge Base:** `18` policy chunks stored in `soc_security_playbooks`.
- **Multi-Thread Demo:** `analyst_1` remembered investigating `admin.ops` and retrieved the 15-minute `CRITICAL` SLA, while `analyst_2` remained isolated to `kiran.rao` and had no knowledge of `analyst_1`'s name or user.
- **Automated Evaluation (`evaluate.py`):** `10/10 Passed (100.0%)` across live Day-4 log tools, ChromaDB RAG playbook questions, and out-of-scope fallback checks.

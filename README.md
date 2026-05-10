# GhostTrace AI

**ML + RAG-based local system behavior analysis CLI.**

GhostTrace AI monitors local system telemetry, builds a baseline of "normal" behavior using Isolation Forest anomaly detection, then flags unusual activity. When an anomaly is detected, it uses ML scoring, rule-based security heuristics, and RAG threat-pattern retrieval over a local vector knowledge base to explain *what happened*, *why it's unusual*, and *what known threat it resembles*.

---

## Features

- **Isolation Forest ML** — Trains on your system baseline, flags deviations
- **Rule Engine** — Heuristic rules for shells, downloaders, privilege escalation, persistence
- **RAG Knowledge Base** — FAISS vector search over MITRE-style threat documents
- **GhostScore** — Weighted composite score (ML + Rules + RAG) with severity levels
- **Live Dashboard** — Real-time system monitoring with Rich terminal UI
- **6 Threat Simulations** — Safe synthetic events for demo/testing
- **HTML Reports** — Modern dark-themed security reports with score breakdowns
- **Analyst Q&A** — Ask questions about your events from the CLI
- **100% Local** — No cloud, no telemetry, no API keys needed

---

## Installation

```bash
git clone <repo-url>
cd Ghosttrace
pip install -e .
```

Or run directly:

```bash
python -m ghosttrace
```

---

## Quickstart

```bash
# 1. Initialize environment
python -m ghosttrace init

# 2. Build the threat knowledge base
python -m ghosttrace kb build

# 3. Train baseline model (1 minute)
python -m ghosttrace train --duration 1m --interval 2

# 4. Run a scan
python -m ghosttrace scan

# 5. Simulate threats
python -m ghosttrace simulate all

# 6. View event history
python -m ghosttrace history

# 7. Explain an event
python -m ghosttrace explain 1

# 8. Generate HTML report
python -m ghosttrace report

# 9. Ask the analyst
python -m ghosttrace ask "What were the riskiest events?"

# 10. Live dashboard
python -m ghosttrace dashboard
```

---

## CLI Commands

| Command | Description |
|---|---|
| `init` | Initialize GhostTrace environment |
| `train` | Train anomaly model from system baseline |
| `scan` / `s` | One-time system scan |
| `watch` / `w` | Continuous monitoring mode |
| `dashboard` / `dash` | Live system monitoring dashboard |
| `report` / `r` | Generate HTML security report |
| `explain` / `e` | Explain an event by ID |
| `history` / `h` | Browse past events |
| `status` / `st` | System & GhostTrace status overview |
| `ask` | Ask the analyst engine a question |
| `simulate` / `sim` | Run a safe threat simulation |
| `export` | Export events to JSON |
| `purge` | Delete all events |
| `kb build` | Build vector index for threat docs |
| `kb add` | Add custom threat document |
| `kb list` | List knowledge base documents |
| `config show` | Show configuration |
| `config set` | Update a config value |

---

## Simulation Scenarios

| Scenario | Description | Severity |
|---|---|---|
| `downloader` | Script-Based Downloader Execution | HIGH |
| `reverse_shell` | Reverse Shell Connection | CRITICAL |
| `privesc` | Privilege Escalation Attempt | CRITICAL |
| `persistence` | Persistence Mechanism Install | HIGH |
| `exfiltration` | Data Exfiltration via DNS | CRITICAL |
| `credential_access` | Credential Harvesting | CRITICAL |
| `all` | Run all scenarios | — |

---

## Architecture

```
Telemetry Collectors (psutil, watchdog)
        |
   Feature Engine  -->  Numeric vector + Behavior text
        |                       |
  Isolation Forest        Sentence-Transformers
   (ML anomaly)            (behavior embeddings)
        |                       |
   Rule Engine              FAISS RAG
   (heuristics)          (threat retrieval)
        |                       |
        +-------+-------+------+
                |
          GhostScore = 0.45*ML + 0.30*Rules + 0.25*RAG
                |
         SQLite + Rich CLI + HTML Report
```

---

## GhostScore

The final risk score is a weighted composite:

```
GhostScore = 0.45 * ML_Score + 0.30 * Rule_Score + 0.25 * RAG_Score
```

| Range | Severity |
|---|---|
| 0-39 | LOW |
| 40-69 | MEDIUM |
| 70-84 | HIGH |
| 85-100 | CRITICAL |

---

## Tech Stack

- Python 3.10+, Typer, Rich
- psutil, watchdog
- scikit-learn (Isolation Forest)
- sentence-transformers (all-MiniLM-L6-v2)
- FAISS for vector search
- SQLAlchemy + SQLite
- Jinja2 for HTML reports

---

## Safety

- Does NOT execute harmful commands
- Does NOT download files during simulation
- Does NOT require root/admin access
- Does NOT read sensitive file contents
- Does NOT send any telemetry
- Everything stays 100% local

---

## License

MIT

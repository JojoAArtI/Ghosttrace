# GhostTrace AI

GhostTrace AI is an ML + RAG-based local system behavior analysis CLI. It learns normal system behavior, detects anomalous process/network/file activity, explains suspicious events using ML + rule-based scoring + RAG threat-pattern retrieval, and generates readable security reports.

## Features

- **ML Anomaly Detection**: Uses Isolation Forest to build a baseline of normal behavior and flag unusual activity.
- **Rule-based Security Scoring**: Applies heuristic rules for known suspicious patterns.
- **RAG Threat Knowledge Base**: Retrieves explanations from a local knowledge base of threat patterns using vector search.
- **Local & Private**: No cloud dependencies. All data is stored locally in SQLite.

## Installation

```bash
pip install -e .
```

## Quickstart

Initialize the project:
```bash
ghosttrace init
ghosttrace kb build
```

Train a baseline for 1 minute:
```bash
ghosttrace train --duration 1m --interval 2
```

Run a scan:
```bash
ghosttrace scan
```

Simulate a suspicious event:
```bash
ghosttrace simulate downloader
```

Explain an event:
```bash
ghosttrace explain 1
```

Generate a report:
```bash
ghosttrace report
```

## Architecture

Telemetry Collectors -> Feature Engine -> ML Model / Rule Engine -> RAG Match -> GhostScore -> Local DB

## Limitations
This is not an antivirus. It does not scan file contents or block executions.

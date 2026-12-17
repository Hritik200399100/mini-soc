# Mini SOC — Security Operations Center

A lightweight local-first SOC training lab using Python, Flask and SQLite. Demonstrates event collection → rule-based detection → alert triage → incident documentation.

> **Training lab only.** Events are synthetic. Bind to localhost only. Do not expose this app to the internet or use it as a production SIEM. Monitor only systems and networks you own or are authorized to assess.

## Features
- JSON event ingestion API and SQLite event store
- Rules for repeated failed logins, suspicious commands, unusual outbound connections and sensitive-file access
- Severity-tagged alerts and alert status lifecycle
- Incident register for investigation and response notes
- Lightweight dashboard; no Docker, Elasticsearch or cloud dependency
- Automated pytest suite and GitHub Actions matrix (Python 3.10–3.13)

## Requirements
Python 3.10+; 8 GB RAM is sufficient.

## Kali Linux / Ubuntu
```bash
sudo apt update && sudo apt install -y python3 python3-venv
git clone https://github.com/Hritik200399100/mini-soc.git
cd mini-soc
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000.

## Windows PowerShell
```powershell
py -3 -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000.

## Send a sample event
```bash
curl -X POST http://127.0.0.1:5000/ingest -H 'Content-Type: application/json' -d '{"source":"linux-auth","event_type":"auth_failed","username":"testuser","source_ip":"192.0.2.25","details":"Failed password for testuser"}'
```
Repeat `auth_failed` events to exercise AUTH-001 (threshold 5). Other event types: `suspicious_command`, `unusual_connection`, `sensitive_file_access`.

## Detection rules
| Rule | Event type | Threshold | Severity |
|---|---|---:|---|
| AUTH-001 | `auth_failed` | 5 | High |
| PROC-001 | `suspicious_command` | 1 | Critical |
| NET-001 | `unusual_connection` | 1 | Medium |
| FILE-001 | `sensitive_file_access` | 1 | High |

These are illustrative rules, not comprehensive detections; tune them with environment context to reduce false positives.

## API
- `GET /health` health check
- `GET /api/events` latest events as JSON
- `POST /ingest` ingest a JSON event
- `POST /alerts/<id>/status` status: `open`, `investigating`, `resolved`
- `POST /alerts/<id>/incident` record summary and response actions

## Tests
`pytest -q`

## Project layout
```text
mini-soc/ app.py requirements.txt templates/ static/ tests/ docs/ .github/workflows/tests.yml
```

## Roadmap
1. Add robust Linux auth-log parser and safe file tailing.
2. Add Windows event-log ingestion.
3. Make detection rules configurable and auditable.
4. Optional notification adapters (off by default).
5. Optional Wazuh / Elastic integration.
6. Add analyst authentication, CSRF protection and audit logging before shared deployment.

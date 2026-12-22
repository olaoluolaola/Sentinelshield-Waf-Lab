# SentinelShield: Advanced Intrusion Detection & Web Protection System

A lightweight, reverse-proxy Web Application Firewall (WAF) and Intrusion Detection System (IDS) lab built with Python and Flask. It inspects incoming HTTP traffic, evaluates URL-decoded payloads against signature rules, enforces per-IP rate limiting, records structured security events in JSONL, and generates summary reports.

## Project Structure

- `README.md` — Project overview and setup instructions
- `requirements.txt` — Python dependencies (`flask`, `requests`)
- `backend_app.py` — Dummy backend target app (`127.0.0.1:5001`)
- `sentinelshield.py` — WAF / IDS reverse proxy (`127.0.0.1:8080`)
- `test_runner.py` — Automated benign, attack, evasion, and burst test suite
- `analyze_logs.py` — Summarizes actions, categories, and top flagged IPs
- `logs/security_events.jsonl` — Structured security event log

## Architecture & Workflow

`Client (test_runner.py / curl.exe)` -> `SentinelShield Proxy (127.0.0.1:8080)` -> `Rate Limiter (RATE-001: max 10 requests / 10s per IP -> HTTP 429)` -> `Signature Engine (SQLI-001, XSS-001, LFI-001, CMD-001 -> HTTP 403)` -> `Target Backend (127.0.0.1:5001 -> HTTP 200)` -> `Structured Event Log (logs/security_events.jsonl)` -> `Log Analyzer (analyze_logs.py)`

## Active Detection Rules

| Rule ID | Category | Detection Focus | Response |
| :--- | :--- | :--- | :--- |
| `SQLI-001` | SQL Injection | `UNION SELECT`, `OR 1=1`, `--`, `;`, quoted `OR` patterns | `403` |
| `XSS-001` | Cross-Site Scripting (XSS) | `<script>`, `javascript:`, `onerror=`, `onload=` | `403` |
| `LFI-001` | LFI / Directory Traversal | `../`, `..\`, `/etc/passwd`, `boot.ini`, `win.ini` | `403` |
| `CMD-001` | Command Injection | Chained shell commands (`;`, `&&`, `\|`) with common binaries | `403` |
| `RATE-001` | Rate Limit / Brute Force | More than 10 requests from the same IP in 10 seconds | `429` |

## Setup & Usage

1. Install dependencies: `pip install -r requirements.txt`
2. Start the backend target app (Terminal 1): `python backend_app.py`
3. Start the SentinelShield WAF proxy (Terminal 2): `python sentinelshield.py`
4. Run the automated test suite (Terminal 3): `python test_runner.py`
5. Run a manual encoded XSS check (PowerShell): `curl.exe -i "http://127.0.0.1:8080/search?q=%3Cscript%3Ealert(1)%3C/script%3E"`
6. Summarize the logs: `python analyze_logs.py`

## Sample Results (Local Run)

- **Signature Tests (11 labeled cases):** `TP=6`, `TN=4`, `FP=0`, `FN=1` (**90.9% accuracy**)
- **Rate-Limit Burst (15 rapid `POST /login` requests from `10.0.0.99`):** `5/15` blocked with `HTTP 429`
- **Logged Events (`logs/security_events.jsonl`):** `15` allowed, `12` blocked (`27` total including manual `curl.exe` check)
- **Known Limitation:** Inline SQL comment obfuscation (`1/**/UN/**/ION/**/SEL/**/ECT/**/1`) bypassed `SQLI-001`, highlighting the need for input normalization before regex evaluation.

# Triagent
 
**Automated triage for Wazuh alerts.** Triagent receives Wazuh-format alerts through a webhook, enriches their indicators with threat intelligence from VirusTotal and AbuseIPDB, calculates an explainable risk score, and notifies analysts in Discord, so the alerts that matter get looked at first.
 
<!-- Add a screenshot of a Discord alert, then uncomment the line below -->
![Example Discord alert](docs/discord-alert.png)
 
---
 
## Why I built this
 
During my internship I helped deploy Wazuh on AWS. Wazuh is good at *detecting* activity, but every alert still needs a human to answer the same questions: *Is this IP known to be malicious? Has this file been seen before? How urgent is this?*
 
Triagent automates that first triage step. It works like a small SOAR (Security Orchestration, Automation and Response) service: an alert comes in, the lookups happen automatically, and the analyst receives a summary with a risk score and the reasons behind it.
 
---
 
## How it works
 
```mermaid
flowchart LR
    A[Wazuh alert] -->|POST /webhook| B[FastAPI service]
    B --> C[Extract IOCs<br/>IPs and file hashes]
    C --> D{Enrich in parallel}
    D --> E[AbuseIPDB<br/>IP reputation]
    D --> F[VirusTotal<br/>file reputation]
    E --> G[Risk scoring<br/>0 to 100 + reasons]
    F --> G
    G --> H[Discord notification]
```
 
1. **Receive**: a FastAPI endpoint accepts Wazuh alert JSON at `POST /webhook`.
2. **Extract**: pulls Indicators of Compromise (IOCs) out of the alert: source IPs from `data.srcip` and SHA-256 hashes from File Integrity Monitoring (`syscheck.sha256_after`). Private and invalid IPs are filtered out.
3. **Enrich**: looks up every IOC on AbuseIPDB and VirusTotal **concurrently** with `asyncio` and `httpx`. A failed lookup (timeout, rate limit, bad key) is recorded without dropping the alert.
4. **Score**: combines Wazuh's rule severity with the threat-intel results into a single 0–100 score, a severity level, and a list of human-readable reasons.
5. **Notify**: posts a color-coded Discord embed with the score, the reasons and direct links to the AbuseIPDB and VirusTotal reports.
 
---
 
## Risk scoring
 
```
wazuh_score = rule level / 15 × 100
intel_score = max(AbuseIPDB confidence score, VirusTotal score)
final_score = 0.4 × wazuh_score + 0.6 × intel_score
```
 
| Signal | How it's scored |
|---|---|
| Wazuh rule level (0–15) | normalized to 0–100 |
| AbuseIPDB | abuse confidence score (0–100), worst IP in the alert |
| VirusTotal | 5 points per engine that flags the file, capped at 100 |
 
| Score | Severity |
|---|---|
| 70–100 | 🔴 High |
| 40–69 | 🟠 Medium |
| 0–39 | 🟢 Low |
 
**Design decisions:**
 
- **Threat intel is weighted above Wazuh severity.** Wazuh knows *what happened*; threat intel knows *who did it*. The same SSH brute-force alert scores **27 (low)** from a clean IP and **87 (high)** from an IP with hundreds of abuse reports.
- **VirusTotal uses points per engine instead of a percentage.** A file flagged by 8 of 70 engines is only 11% by percentage, but 8 independent detections is a serious warning.
- **Every score comes with its reasons**, so analysts can see why an alert was prioritized instead of trusting a bare number.
- **All weights and thresholds live in `config.yaml`**, so scoring can be tuned without code changes.
 
---
 
## Tech stack
 
- **Python 3.10+**
- **FastAPI** and **uvicorn**: webhook receiver
- **httpx**: async HTTP client for the threat-intel APIs and Discord
- **python-dotenv**: loads secrets from `.env`
- **PyYAML**: configuration
- **pytest**: unit tests
 
---
 
## Project structure
 
```
├── app/
│   ├── main.py            # FastAPI app and /webhook route
│   ├── config.py          # loads .env secrets and config.yaml
│   ├── extract.py         # pulls IPs and hashes out of an alert
│   ├── enrichment.py      # runs lookups concurrently with error handling
│   ├── enrich/
│   │   ├── abuseipdb.py   # IP reputation lookup
│   │   └── virustotal.py  # file hash lookup
│   ├── scoring.py         # risk score, severity and reasons
│   └── notify.py          # Discord embed formatting and sending
├── samples/               # synthetic Wazuh alerts for testing
├── tests/                 # pytest unit tests
├── config.yaml            # scoring weights and notification settings
├── .env.example           # template for required secrets
└── requirements.txt
```
 
---
 
## Setup
 
### 1. Clone and create a virtual environment
 
```bash
git clone https://github.com/YOUR-USERNAME/triagent.git
cd triagent
python -m venv .venv
```
 
Activate it:
 
| System | Command |
|---|---|
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |
| Windows (Git Bash) | `source .venv/Scripts/activate` |
| macOS / Linux | `source .venv/bin/activate` |
 
### 2. Install dependencies
 
```bash
pip install -r requirements.txt
```
 
### 3. Add your API keys
 
Copy `.env.example` to `.env` and fill in your keys:
 
```
ABUSEIPDB_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
DISCORD_WEBHOOK_URL=your_discord_webhook_url_here
```
 
- **AbuseIPDB**: free account → Account → API
- **VirusTotal**: free account → profile → API key
- **Discord**: channel settings → Integrations → Webhooks → New Webhook
 
`.env` is listed in `.gitignore` and is never committed. The app stops at startup with a clear message if any key is missing.
 
### 4. (Optional) Tune `config.yaml`
 
```yaml
scoring:
  wazuh_weight: 0.4
  intel_weight: 0.6
  vt_points_per_engine: 5
  thresholds:
    medium: 40
    high: 70
 
notifications:
  min_score: 0   # only notify for alerts at or above this score
```
 
---
 
## Usage
 
Start the service from the project root:
 
```bash
uvicorn app.main:app --reload
```
 
Send a sample alert from a second terminal:
 
```bash
curl -X POST localhost:8000/webhook \
  -H "Content-Type: application/json" \
  -d @samples/ssh_bruteforce.json
```
 
Response:
 
```json
{"status": "received", "score": 27}
```
 
The alert's score and reasons are printed in the server terminal and posted to Discord.
 
You can also send test alerts from the interactive API docs at **http://localhost:8000/docs**.
 
> **Note:** the free VirusTotal API allows about 4 requests per minute. Space out tests that include file hashes.
 
---
 
## Sample data
 
The files in `samples/` are **synthetic alerts**, modeled on the structure of real Wazuh alert JSON. They contain no real data. See [`samples/README.md`](samples/README.md) for details.
 
| File | Simulates |
|---|---|
| `ssh_bruteforce.json` | SSH brute force from a clean IP (rule 5712) |
| `fim_new_file.json` | New file detected by File Integrity Monitoring (rule 554), using the harmless EICAR test hash |
| `no_data.json` | Alert with no `data` section, to test error handling |
 
---
 
## Testing
 
```bash
python -m pytest -v
```
 
The scoring and notification formatting are pure functions, so the tests run against fake enrichment data with no API calls and no quota used.
 
---
 
## Security considerations
 
- **Secrets stay out of code.** API keys and the Discord webhook URL are loaded from `.env`, which is git-ignored. `.env.example` documents what's required.
- **Fail fast on missing configuration**, with error messages that name the missing key.
- **Alert data is treated as untrusted input.** Log fields can be attacker-influenced, so IPs are validated with Python's `ipaddress` module and optional fields are read defensively. Malformed values are skipped instead of crashing the service.
- **Failures are isolated.** A timeout or error from one threat-intel provider or from Discord doesn't stop the rest of the alert from being processed.
- **Every outbound request has a timeout.**
- **`yaml.safe_load`** is used for configuration, so the config file can't execute code.
- **Private IPs are never sent** to third-party APIs.
 
---
 
## Scope
 
Triagent covers the full triage pipeline: receiving an alert, extracting its indicators, enriching them with threat intelligence, scoring the risk and notifying an analyst.
 
It was developed and tested with **synthetic alerts** that follow Wazuh's alert JSON structure, sent to the webhook with `curl`. It has not been connected to a live Wazuh deployment.
 
## Possible extensions
 
- **Live Wazuh integration:** a custom integration script (`custom-triagent`) in `/var/ossec/integrations/` that forwards alerts at or above a chosen rule level to the webhook.
- **Background processing:** respond to the webhook immediately and enrich in FastAPI's `BackgroundTasks`.
- **Caching:** store lookup results in SQLite to stay within the free API rate limits.
- **Automated response:** block high-risk IPs through Wazuh active response, with an allowlist, a dry-run mode and audit logging.
- **Packaging:** Docker and docker-compose.
 
---
 
## Author
 
**Ahmed Ali**: Computer Science, University of Utah · CompTIA Security+
 

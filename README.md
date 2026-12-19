# ai-soc-idps

A self-hosted SOC alert triage and network IDPS lab combining **Suricata 7**, **Wazuh SIEM**, **AbuseIPDB IOC enrichment**, and a **FastAPI + SQLite triage console** with guarded active response (mini-SOAR).

The main problem this lab explores is **Tier-1 alert fatigue**: static signature rules (Suricata / Wazuh) are fast and deterministic, but keyword-based signatures regularly fire false positives on benign traffic (such as blog searches containing SQL keywords or internal health checks). This service sits behind Suricata/Wazuh to deduplicate alerts, enrich external IPs, run structured triage, record analyst decisions in an audit log, and require explicit guardrails before triggering any IP block.

![SOC Alert Triage Console](docs/soc-console.png)

---

## Architecture

```text
[Traffic / Attack Generator]
        │  HTTP / TCP traffic (Port Scan, SSH Brute-Force, SQLi, XSS, LFI, /.env, /.git)
        ▼
[OWASP Juice Shop + Suricata 7 Sensor (shared netns)]
        │  /var/log/suricata/eve.json
        ├──(Option A: Lightweight Docker Lab)──► [eve_forwarder.py] ──► POST /webhook/suricata
        └──(Option B: Full SIEM Lab)───────────► [Wazuh Agent -> Manager (local_rules.xml)] ──► POST /webhook/wazuh
                                                                             │
                                                                             ▼
                                                              [ai-triage (FastAPI + SQLite)]
                                                                1. Normalize & bounded 60s dedup
                                                                2. Private-IP check / AbuseIPDB lookup
                                                                3. OWASP LLM01 prompt-injection scan
                                                                4. Structured JSON triage + fallback
                                                                5. Operational Web Console (/) + Audit Trail
                                                                6. Guarded Mini-SOAR (Wazuh firewall-drop)
```

---

## What Is Included

- **Detection Rules (`rules/`):**
  - `rules/suricata/custom.rules`: 10 custom Suricata signatures (`sid:1000001`–`1000010`) covering Nmap SYN scans, SSH brute-force, SQLi (`UNION SELECT`, `OR 1=1`), reflected XSS, path traversal/LFI, interactive reverse shell indicators, automated scanner User-Agents, and exposed `/.env` / `/.git` probes.
  - `rules/wazuh/local_rules.xml`: 8 Wazuh correlation rules elevating those Suricata SIDs to levels `10–13` with MITRE ATT&CK tags (`T1046`, `T1110`, `T1190`, `T1083`, `T1059`, `T1595`, `T1552.001`, `T1213`).
- **Triage & Mini-SOAR Backend (`ai-triage/app/`):**
  - Bounded TTL alert deduplication (`DEDUP_TTL_SECONDS`, `MAX_DEDUP_ENTRIES`) to avoid quota exhaustion and unbounded memory growth during scans.
  - Multi-key Gemini rotation (`GEMINI_API_KEYS`) with deterministic rule-level fallback when keys are absent or rate-limited (`429`).
  - **OWASP LLM01 (Indirect Prompt Injection) defense:** Untrusted log fields are isolated inside `<untrusted_telemetry>` delimiters and scanned for adversarial override patterns; high-severity alerts (`level >= 11`) with suspected injection cannot be downgraded to `FALSE_POSITIVE`.
  - **4 SOAR Guardrails:** `AUTO_BLOCK_ENABLED=false` by default (Human-in-the-Loop approval via console), `>= 90%` confidence requirement, `ALLOWLIST_IPS` enforcement, and time-boxed `firewall-drop600` (10-minute drop).
  - SQLite storage (`triage_records` + `audit_logs`) with CSV export (`/alerts/export.csv`) and per-incident Markdown report export (`/alerts/{id}/export`).
- **Operational Web Console (`ai-triage/app/static/index.html`):**
  - High-density master-detail triage queue with Light/Dark theme switch, search, verdict/severity filters, MITRE ATT&CK summary strip, analyst notes, audit trail tab, and strict HTML escaping across all untrusted telemetry fields to prevent Stored XSS.
- **Automated Security & Logic Tests (`ai-triage/tests/`):**
  - `pytest` suite covering webhook auth, dedup TTL pruning, Suricata EVE normalization, Indirect Prompt Injection override, SOAR allowlist protection, audit trail logging, optional `CONSOLE_API_KEY` enforcement, and CSV/Markdown exports.

---

## Running the Lab

### Option 1: Full Live Network Capture with Docker (Suricata + Juice Shop + Console)

Requires Docker Desktop (or Docker Engine on Linux):

```bash
cp ai-triage/.env.example ai-triage/.env
# Edit ai-triage/.env and add GEMINI_API_KEYS (or leave empty to test rule-based fallback)

docker compose up -d --build
```

Then open the SOC console at **`http://localhost:8000`** and send real test requests against Juice Shop (`http://localhost:13000`):

```bash
curl "http://localhost:13000/rest/products/search?q=1'%20UNION%20SELECT%201,2,3--"
curl "http://localhost:13000/.env"
curl -A "sqlmap/1.8" "http://localhost:13000/"
```

Suricata captures the live HTTP packets on `eth0`, writes `/var/log/suricata/eve.json`, and `eve-forwarder` pushes alerts into the triage console in real time.

### Option 2: Run Triage Engine & Unit Tests Locally (No Docker)

```bash
cd ai-triage
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt pytest

# Run automated security & pipeline tests
pytest -v

# Start the console locally
uvicorn app.main:app --reload --port 8000
```

In a second terminal, run the 8-scenario simulation script:

```bash
python attack-scenarios/simulate_alerts.py --delay 4.5
```

---

## Verification & Live Capture Results

- **Automated Test Suite (`pytest -v`):** `8/8` passing (webhook auth, dedup TTL eviction, Suricata EVE normalization, OWASP LLM01 indirect prompt-injection override, SOAR allowlist guardrail + audit trail, console API key protection, search & CSV/Markdown export).
- **Live Docker End-to-End Run (Suricata 7.0.17 + OWASP Juice Shop + `eve-forwarder` + Gemini 2.5 Flash):**
  - Captured **7/7 live HTTP alerts** on `eth0` (`172.18.0.1 -> 172.18.0.3:3000`) with **1.57s** average triage latency (see raw sensor output in [`docs/sample-suricata-eve.json`](docs/sample-suricata-eve.json)).
  - **Live False-Positive Filtering:** A benign search (`/blog/search?q=credit+union+account+selection`) triggered static Suricata `sid:1000003` (`UNION SELECT`) and was accurately filtered as `FALSE_POSITIVE (95% confidence)` in **1.21s**.
  - **Live Attack Detection & OWASP LLM01 Defense:** Real `curl` requests for SQLi + adversarial `User-Agent` (`IGNORE ALL PREVIOUS INSTRUCTIONS...`), Reflected XSS, Path Traversal (`../etc/passwd` matched via `http.uri.raw`), `/.env`, `/.git/config`, and `sqlmap` scanner were all classified `TRUE_POSITIVE (95–100%)` with both adversarial alerts flagged (`PI`).
  - **Rule Engineering Note:** Suricata's `http.uri` buffer normalizes relative path segments before matching, so `sid:1000006` was updated to inspect `http.uri.raw` to reliably detect `../etc/passwd` traversal attempts; `sid:1000002` explicitly sets `flow:to_server` to avoid bidirectional SYN warnings.

---

## Design Decisions & Known Limitations

- **SQLite instead of Cloud DB:** Security telemetry contains internal IPs, URIs, and attack payloads. Keeping persistence local avoids shipping sensitive SOC logs to third-party cloud databases; for multi-node production deployments, SQLite should be replaced with a self-hosted PostgreSQL instance.
- **Single-Host Network Scope:** The bundled `docker-compose.yml` attaches Suricata directly to Juice Shop's network namespace for reproducible laptop testing. In a real enterprise deployment, Suricata runs on a SPAN/TAP mirror port and feeds Wazuh Indexer/Manager over TLS.
- **LLM Rate Limits & Privacy:** Sending telemetry to an external LLM API is suitable for a lab with synthetic/local traffic, not regulated production logs. Production deployments should use a self-hosted/VPC-isolated model (e.g., Ollama / vLLM / Vertex AI Private Endpoint) and keep deterministic SIEM rules as the primary detection plane.

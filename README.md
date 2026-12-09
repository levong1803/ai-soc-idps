# AI-SOC-IDPS: AI-Powered SOC Triage & Network IDPS Lab

An automated **Blue Team & Network Security** pipeline combining **Suricata IDPS**, **Wazuh SIEM**, **Threat Intelligence (AbuseIPDB)**, **SQLite Persistence**, a **Human-in-the-Loop SOC Web Console**, and an **LLM-based SOC Triage Agent (FastAPI + Gemini)** to reduce alert fatigue and accelerate incident response.

---

## Architecture

```text
[Attacker (Kali / WSL2)]
        │  (Port Scan, SSH Brute-Force, SQLi, XSS, LFI, Reverse Shell)
        ▼
[Victim Node: Ubuntu + OWASP Juice Shop + Suricata IDPS + Wazuh Agent]
        │  (Suricata eve.json + Host Logs)
        ▼
[Wazuh SIEM Manager] ──(level >= 10 webhook)──► [AI SOC Triage Agent (FastAPI)]
                                                     ├── 1. Alert Normalization & Deduplication (60s TTL)
                                                     ├── 2. IOC Enrichment (AbuseIPDB API / Private IP Check)
                                                     ├── 3. LLM Triage (Gemini 2.5 Flash + Key Rotation + Fallback)
                                                     ├── 4. SQLite Persistence & Live SOC Web Dashboard (/)
                                                     └── 5. Discord Alert + Guarded / Human-in-the-Loop Mini-SOAR
```

---

## Key Features

- **Custom Network IDPS Detection:** 8 custom Suricata rules (`rules/suricata/custom.rules`) covering Nmap SYN Scan, SSH Brute-Force, SQLi, XSS, LFI/Path Traversal, Reverse Shell indicators, and automated scanner detection.
- **SIEM Correlation & MITRE ATT&CK Mapping:** 7 custom Wazuh rules (`rules/wazuh/local_rules.xml`) elevating Suricata alerts and tagging techniques (`T1046`, `T1110`, `T1190`, `T1083`, `T1059`, `T1595`).
- **AI SOC Copilot (`ai-triage/`):** Structured JSON triage with Gemini (`temperature=0.1`) to classify **True Positive vs. False Positive vs. Needs Review**, generate technical reasoning, and output remediation playbooks, with automatic multi-key rotation and deterministic heuristic fallback.
- **SOC Web Console & SQLite Storage (`GET /`):** Persistent alert history stored locally in SQLite (on-premise friendly, zero cloud data exposure) with KPI cards, verdict filters, MITRE ATT&CK metadata, and **Approve Block IP / Dismiss** buttons.
- **Guarded Mini-SOAR:** Wazuh Active Response (`firewall-drop600`) protected by 4 guardrails (`AUTO_BLOCK_ENABLED`, minimum confidence threshold `>= 90%`, `ALLOWLIST_IPS`, and Human-in-the-Loop approval endpoints).

---

## Quick Start (Run Locally)

1. Configure environment variables:
   ```bash
   cp ai-triage/.env.example ai-triage/.env
   # Add GEMINI_API_KEYS (comma-separated) or GEMINI_API_KEY
   ```
2. Start the AI Triage service & SOC Web Console:
   ```bash
   cd ai-triage
   pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8000
   ```
3. Open the SOC Dashboard in your browser: **`http://localhost:8000`**
4. Run the 8-scenario benchmark (5 True Positives + 3 False Positives):
   ```bash
   python attack-scenarios/simulate_alerts.py --delay 4.5
   ```

---

## Integrating with Wazuh SIEM & Suricata

1. Deploy Wazuh Single-Node using the official [`wazuh/wazuh-docker`](https://github.com/wazuh/wazuh-docker) repository.
2. Copy `rules/suricata/custom.rules` to your victim node's `/etc/suricata/rules/` and enable `eve.json` ingestion in the Wazuh Agent `ossec.conf`.
3. Copy `rules/wazuh/local_rules.xml` into Wazuh Manager `/var/ossec/etc/rules/local_rules.xml`.
4. Copy `integrations/custom-ai-triage.py` into Wazuh Manager `/var/ossec/integrations/custom-ai-triage` (`chmod 750`, `chown root:wazuh`) and register `<integration>` in `ossec.conf`.

---

## Observed Benchmark Results

Tested on the 8-scenario suite (`attack-scenarios/simulate_alerts.py`: 5 attack payloads + 3 benign false-positive triggers):

| Metric | Rule-Based Baseline (No LLM) | Gemini 2.5 Flash AI Triage |
|---|---|---|
| Custom Detection Rules | 8 Suricata / 7 Wazuh MITRE rules | 8 Suricata / 7 Wazuh MITRE rules |
| Attack Payloads Detected (TP) | 5 / 5 (80% static confidence) | 5 / 5 (up to 95% confidence) |
| Benign SQLi-Keyword Search (`FP-1`) | Flagged as `TRUE_POSITIVE` (False Alarm) | Correctly filtered as `FALSE_POSITIVE` (**95%**, **3.28s**) |
| Average AI Triage Latency (successful LLM calls) | N/A | **~4.6s / alert** (range: 3.16s – 6.80s) |
| Resilience under API Rate Limit (`429`) | N/A | 100% uptime via Key Rotation + Heuristic Fallback |
| Human-in-the-Loop SOAR Approval | N/A | Verified (`POST /alerts/{id}/approve-block` persisted in SQLite) |

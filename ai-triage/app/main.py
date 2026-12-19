import csv
import io
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse

from .database import (
    clear_records,
    compute_metrics,
    get_record_by_alert_id,
    init_db,
    list_audit_events,
    list_records,
    save_record,
    update_analyst_decision,
    update_analyst_note,
)
from .enricher import enrich_ip
from .llm_analyst import analyze_alert
from .models import AnalystActionRequest, NormalizedAlert, TriageRecord
from .soar_responder import (
    execute_manual_block,
    send_discord_notification,
    trigger_wazuh_block,
)

load_dotenv()

app = FastAPI(
    title="AI-SOC-IDPS Triage Engine",
    description="SIEM/Suricata IDPS Alert Triage, IOC Enrichment, and Guarded Mini-SOAR",
    version="2.1.0",
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
DEDUP_CACHE: Dict[str, float] = {}
DEDUP_TTL_SECONDS = int(os.getenv("DEDUP_TTL_SECONDS", "60"))
MAX_DEDUP_ENTRIES = int(os.getenv("MAX_DEDUP_ENTRIES", "5000"))

# Mapping from custom Suricata SIDs -> (Wazuh-equivalent level, MITRE ATT&CK IDs)
SURICATA_SID_MAP: Dict[str, tuple[int, List[str]]] = {
    "1000001": (10, ["T1046"]),
    "1000002": (11, ["T1110"]),
    "1000003": (12, ["T1190"]),
    "1000004": (12, ["T1190"]),
    "1000005": (11, ["T1190"]),
    "1000006": (12, ["T1083", "T1190"]),
    "1000007": (13, ["T1059"]),
    "1000008": (10, ["T1595"]),
    "1000009": (12, ["T1552.001"]),
    "1000010": (12, ["T1213"]),
}

init_db()


def _verify_console_auth(x_console_key: Optional[str]) -> None:
    expected = os.getenv("CONSOLE_API_KEY", "").strip()
    if expected and x_console_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-Console-Key")


def normalize_wazuh_alert(payload: Dict[str, Any], source: str = "wazuh") -> NormalizedAlert:
    rule = payload.get("rule", {}) or {}
    agent = payload.get("agent", {}) or {}
    data = payload.get("data", {}) or {}
    http_data = data.get("http", {}) or {}
    mitre = rule.get("mitre", {}) or {}
    mitre_ids = mitre.get("id", [])
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]

    src_ip = data.get("src_ip") or data.get("srcip")
    dst_ip = data.get("dest_ip") or data.get("dstip")

    return NormalizedAlert(
        alert_id=str(payload.get("id", f"{source}-{int(time.time() * 1000)}")),
        timestamp=str(payload.get("timestamp", datetime.now(timezone.utc).isoformat())),
        source=source,  # type: ignore[arg-type]
        agent_name=str(agent.get("name", "unknown")),
        rule_id=str(rule.get("id", "0")),
        rule_level=int(rule.get("level", 0)),
        rule_description=str(rule.get("description", "No description")),
        mitre_ids=list(mitre_ids),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=data.get("src_port"),
        dst_port=data.get("dest_port"),
        http_uri=http_data.get("url") or data.get("url"),
        user_agent=http_data.get("http_user_agent"),
        raw_log=str(payload.get("full_log") or json.dumps(data, ensure_ascii=False))[:2000],
    )


def normalize_suricata_eve(event: Dict[str, Any]) -> NormalizedAlert:
    """Normalize a raw Suricata eve.json alert record directly into NormalizedAlert."""
    alert_obj = event.get("alert", {}) or {}
    http_obj = event.get("http", {}) or {}
    sid = str(alert_obj.get("signature_id", "0"))
    mapped_level, mitre_ids = SURICATA_SID_MAP.get(sid, (10, []))

    # Suricata severity: 1 (highest) -> level 12, 2 -> 10, 3 -> 7
    suri_sev = int(alert_obj.get("severity", 2))
    fallback_level = {1: 12, 2: 10, 3: 7}.get(suri_sev, 10)
    rule_level = mapped_level if sid in SURICATA_SID_MAP else fallback_level

    flow_id = event.get("flow_id") or int(time.time() * 1000)
    return NormalizedAlert(
        alert_id=f"suri-{sid}-{flow_id}",
        timestamp=str(event.get("timestamp", datetime.now(timezone.utc).isoformat())),
        source="suricata",
        agent_name=str(event.get("in_iface") or "suricata-sensor"),
        rule_id=sid,
        rule_level=rule_level,
        rule_description=str(alert_obj.get("signature", "Suricata IDPS Alert")),
        mitre_ids=mitre_ids,
        src_ip=event.get("src_ip"),
        dst_ip=event.get("dest_ip"),
        src_port=event.get("src_port"),
        dst_port=event.get("dest_port"),
        http_uri=http_obj.get("url"),
        user_agent=http_obj.get("http_user_agent"),
        raw_log=json.dumps(event, ensure_ascii=False)[:2000],
    )


def _prune_dedup_cache(now: float) -> None:
    """Evict expired entries and cap cache size to prevent unbounded memory growth."""
    expired = [k for k, ts in DEDUP_CACHE.items() if (now - ts) >= DEDUP_TTL_SECONDS]
    for key in expired:
        DEDUP_CACHE.pop(key, None)

    if len(DEDUP_CACHE) > MAX_DEDUP_ENTRIES:
        oldest = sorted(DEDUP_CACHE.items(), key=lambda item: item[1])[: len(DEDUP_CACHE) - MAX_DEDUP_ENTRIES]
        for key, _ in oldest:
            DEDUP_CACHE.pop(key, None)


def _is_duplicate(alert: NormalizedAlert) -> bool:
    now = time.time()
    _prune_dedup_cache(now)
    key = f"{alert.rule_id}:{alert.src_ip}:{alert.http_uri}"
    last_seen = DEDUP_CACHE.get(key)
    if last_seen and (now - last_seen) < DEDUP_TTL_SECONDS:
        return True
    DEDUP_CACHE[key] = now
    return False


async def _process_alert(alert: NormalizedAlert, skip_dedup: bool = False) -> Dict[str, Any]:
    if not skip_dedup and _is_duplicate(alert):
        return {"status": "deduplicated", "alert_id": alert.alert_id}

    start = time.perf_counter()
    ioc = await enrich_ip(alert.src_ip)
    triage = await analyze_alert(alert, ioc)
    soar_action = await trigger_wazuh_block(alert, triage)
    latency = round(time.perf_counter() - start, 3)

    await send_discord_notification(alert, ioc, triage, soar_action, latency)

    record = TriageRecord(
        processed_at=datetime.now(timezone.utc),
        latency_seconds=latency,
        alert=alert,
        ioc=ioc,
        triage=triage,
        soar_action_taken=soar_action,
    )
    save_record(record)
    return {"status": "processed", "record": record.model_dump(mode="json")}


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> HTMLResponse:
    if not STATIC_INDEX.exists():
        return HTMLResponse("<h1>SOC Triage API Running</h1><p>Console UI not found.</p>")
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "ai-soc-idps-triage",
        "version": "2.1.0",
        "dedup_cache_entries": len(DEDUP_CACHE),
    }


@app.post("/webhook/wazuh")
async def wazuh_webhook(
    payload: Dict[str, Any],
    x_webhook_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    expected_token = os.getenv("WEBHOOK_TOKEN", "").strip()
    if expected_token and x_webhook_token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid webhook token")

    alert = normalize_wazuh_alert(payload, source="wazuh")
    return await _process_alert(alert)


@app.post("/webhook/suricata")
async def suricata_webhook(
    payload: Dict[str, Any],
    x_webhook_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Ingest live Suricata eve.json alert objects forwarded from the network sensor."""
    expected_token = os.getenv("WEBHOOK_TOKEN", "").strip()
    if expected_token and x_webhook_token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid webhook token")

    if payload.get("event_type") and payload.get("event_type") != "alert":
        return {"status": "ignored", "reason": "non-alert eve event"}

    alert = normalize_suricata_eve(payload)
    return await _process_alert(alert)


@app.post("/simulate")
async def simulate_alert(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Run an alert through IOC + LLM Triage + SQLite + SOAR without requiring Wazuh."""
    alert = normalize_wazuh_alert(payload, source="simulation")
    return await _process_alert(alert, skip_dedup=True)


@app.get("/alerts")
async def list_alerts(
    limit: int = 50,
    verdict: Optional[str] = None,
    severity: Optional[str] = None,
    q: Optional[str] = None,
) -> Dict[str, Any]:
    items = list_records(limit=limit, verdict=verdict, severity=severity, query=q)
    return {"count": len(items), "alerts": items}


@app.get("/alerts/export.csv")
async def export_alerts_csv() -> StreamingResponse:
    items = list_records(limit=500)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "alert_id", "processed_at", "source", "rule_id", "rule_description",
        "src_ip", "verdict", "confidence", "severity", "mitre_attack",
        "soar_action_taken", "analyst_status", "prompt_injection_flag", "latency_seconds",
    ])
    for item in items:
        a = item["alert"]
        t = item["triage"]
        writer.writerow([
            a["alert_id"],
            item["processed_at"],
            a.get("source", "wazuh"),
            a["rule_id"],
            a["rule_description"],
            a.get("src_ip") or "",
            t["verdict"],
            t["confidence"],
            t["severity"],
            "; ".join(t.get("mitre_attack") or []),
            item["soar_action_taken"],
            item.get("analyst_status", "PENDING"),
            item.get("prompt_injection_flag", False),
            item["latency_seconds"],
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=soc_triage_alerts.csv"},
    )


@app.get("/alerts/{alert_id}/export", response_class=PlainTextResponse)
async def export_incident_markdown(alert_id: str) -> PlainTextResponse:
    rec = get_record_by_alert_id(alert_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found")

    a = rec["alert"]
    t = rec["triage"]
    ioc = rec["ioc"]
    audit = list_audit_events(alert_id=alert_id, limit=20)
    playbook_md = "\n".join(f"{i}. {step}" for i, step in enumerate(t.get("remediation_playbook", []), 1))
    audit_md = "\n".join(
        f"- `{ev['timestamp']}` **{ev['actor']}** — `{ev['action']}` ({ev['details']})" for ev in audit
    )

    md = f"""# Incident Triage Report: {a['alert_id']}

- **Processed At:** {rec['processed_at']}
- **Telemetry Source:** {a.get('source', 'wazuh')} / `{a.get('agent_name', 'unknown')}`
- **Rule:** `{a['rule_id']}` (Level {a['rule_level']}) — {a['rule_description']}
- **Source IP:** `{a.get('src_ip') or 'N/A'}` -> **Destination:** `{a.get('dst_ip') or 'N/A'}:{a.get('dst_port') or ''}`
- **Verdict:** `{t['verdict']}` ({t['confidence']}% confidence) | **Severity:** `{t['severity']}`
- **MITRE ATT&CK:** {', '.join(t.get('mitre_attack') or ['N/A'])}
- **SOAR Status:** `{rec['soar_action_taken']}` | **Analyst Status:** `{rec.get('analyst_status', 'PENDING')}`
- **Prompt Injection Suspected:** `{rec.get('prompt_injection_flag', False)}`

## Executive Summary
{t['summary']}

## Technical Reasoning
{t['reasoning']}

## IOC Enrichment
- **Source:** {ioc.get('source', 'none')} | **Private IP:** {ioc.get('is_private')} | **Note:** {ioc.get('note', 'N/A')}

## Remediation Playbook
{playbook_md or 'None'}

## Analyst Notes
{rec.get('analyst_notes') or '_No analyst notes recorded._'}

## Raw Evidence
```text
{a.get('http_uri') or a.get('raw_log') or 'N/A'}
```

## Audit Trail
{audit_md or '_No audit events._'}
"""
    return PlainTextResponse(
        md,
        headers={"Content-Disposition": f"attachment; filename=incident_{alert_id}.md"},
    )


@app.get("/alerts/{alert_id}/audit")
async def get_alert_audit(alert_id: str) -> Dict[str, Any]:
    events = list_audit_events(alert_id=alert_id, limit=50)
    return {"alert_id": alert_id, "events": events}


@app.post("/alerts/{alert_id}/approve-block")
async def approve_block(
    alert_id: str,
    body: Optional[AnalystActionRequest] = None,
    x_console_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Human-in-the-Loop SOAR: SOC Analyst approves blocking the source IP."""
    _verify_console_auth(x_console_key)
    rec = get_record_by_alert_id(alert_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found")

    src_ip = rec.get("alert", {}).get("src_ip") or ""
    action_result = await execute_manual_block(src_ip)
    actor = body.actor if body else "soc-analyst"
    note = body.note if body else ""
    update_analyst_decision(
        alert_id,
        analyst_status="APPROVED_BLOCK",
        soar_action_taken=action_result,
        actor=actor,
        note=note,
    )
    return {"status": "updated", "alert_id": alert_id, "soar_action_taken": action_result}


@app.post("/alerts/{alert_id}/dismiss")
async def dismiss_alert(
    alert_id: str,
    body: Optional[AnalystActionRequest] = None,
    x_console_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Human-in-the-Loop SOAR: SOC Analyst marks alert as benign / dismissed."""
    _verify_console_auth(x_console_key)
    rec = get_record_by_alert_id(alert_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found")

    actor = body.actor if body else "soc-analyst"
    note = body.note if body else ""
    update_analyst_decision(
        alert_id,
        analyst_status="DISMISSED",
        soar_action_taken="DISMISSED_BY_ANALYST",
        actor=actor,
        note=note,
    )
    return {"status": "updated", "alert_id": alert_id, "soar_action_taken": "DISMISSED_BY_ANALYST"}


@app.post("/alerts/{alert_id}/note")
async def save_analyst_note(
    alert_id: str,
    body: AnalystActionRequest,
    x_console_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    _verify_console_auth(x_console_key)
    if not update_analyst_note(alert_id, note=body.note, actor=body.actor):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "saved", "alert_id": alert_id}


@app.delete("/alerts")
async def reset_alerts(x_console_key: Optional[str] = Header(default=None)) -> Dict[str, str]:
    _verify_console_auth(x_console_key)
    clear_records()
    DEDUP_CACHE.clear()
    return {"status": "cleared"}


@app.get("/metrics")
async def get_metrics() -> Dict[str, Any]:
    """Persistent SQLite metrics including verdict, severity, and MITRE breakdown."""
    return compute_metrics()

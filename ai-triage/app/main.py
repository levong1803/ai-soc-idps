import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse

from .database import (
    clear_records,
    compute_metrics,
    get_record_by_alert_id,
    init_db,
    list_records,
    save_record,
    update_analyst_decision,
)
from .enricher import enrich_ip
from .llm_analyst import analyze_alert
from .models import NormalizedAlert, TriageRecord
from .soar_responder import (
    execute_manual_block,
    send_discord_notification,
    trigger_wazuh_block,
)

load_dotenv()

app = FastAPI(
    title="AI-SOC-IDPS Triage Agent",
    description="Automated SIEM/IDPS Alert Triage, IOC Enrichment, and Human-in-the-Loop Mini-SOAR",
    version="2.0.0",
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
DEDUP_CACHE: Dict[str, float] = {}
DEDUP_TTL_SECONDS = int(os.getenv("DEDUP_TTL_SECONDS", "60"))

init_db()


def normalize_wazuh_alert(payload: Dict[str, Any]) -> NormalizedAlert:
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
        alert_id=str(payload.get("id", f"sim-{int(time.time() * 1000)}")),
        timestamp=str(payload.get("timestamp", datetime.now(timezone.utc).isoformat())),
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


def _is_duplicate(alert: NormalizedAlert) -> bool:
    key = f"{alert.rule_id}:{alert.src_ip}:{alert.http_uri}"
    now = time.time()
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
        return HTMLResponse("<h1>AI-SOC-IDPS API Running</h1><p>Dashboard UI not found.</p>")
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok", "service": "ai-soc-idps-triage", "version": "2.0.0"}


@app.post("/webhook/wazuh")
async def wazuh_webhook(
    payload: Dict[str, Any],
    x_webhook_token: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    expected_token = os.getenv("WEBHOOK_TOKEN", "").strip()
    if expected_token and x_webhook_token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid webhook token")

    alert = normalize_wazuh_alert(payload)
    return await _process_alert(alert)


@app.post("/simulate")
async def simulate_alert(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Test the full IOC + LLM Triage + SQLite + SOAR pipeline without needing Wazuh running."""
    alert = normalize_wazuh_alert(payload)
    return await _process_alert(alert, skip_dedup=True)


@app.get("/alerts")
async def list_alerts(limit: int = 50, verdict: Optional[str] = None) -> Dict[str, Any]:
    items = list_records(limit=limit, verdict=verdict)
    return {"count": len(items), "alerts": items}


@app.post("/alerts/{alert_id}/approve-block")
async def approve_block(alert_id: str) -> Dict[str, Any]:
    """Human-in-the-Loop SOAR: SOC Analyst approves blocking the source IP."""
    rec = get_record_by_alert_id(alert_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found")

    src_ip = rec.get("alert", {}).get("src_ip") or ""
    action_result = await execute_manual_block(src_ip)
    update_analyst_decision(alert_id, analyst_status="APPROVED_BLOCK", soar_action_taken=action_result)
    return {"status": "updated", "alert_id": alert_id, "soar_action_taken": action_result}


@app.post("/alerts/{alert_id}/dismiss")
async def dismiss_alert(alert_id: str) -> Dict[str, Any]:
    """Human-in-the-Loop SOAR: SOC Analyst marks alert as benign / dismissed."""
    rec = get_record_by_alert_id(alert_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Alert not found")

    update_analyst_decision(alert_id, analyst_status="DISMISSED", soar_action_taken="DISMISSED_BY_ANALYST")
    return {"status": "updated", "alert_id": alert_id, "soar_action_taken": "DISMISSED_BY_ANALYST"}


@app.delete("/alerts")
async def reset_alerts() -> Dict[str, str]:
    clear_records()
    DEDUP_CACHE.clear()
    return {"status": "cleared"}


@app.get("/metrics")
async def get_metrics() -> Dict[str, Any]:
    """Persistent SQLite benchmark metrics for Dashboard, README, and CV."""
    return compute_metrics()

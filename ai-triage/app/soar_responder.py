import os
import httpx

from .models import IOCEnrichment, NormalizedAlert, TriageResult

VERDICT_COLORS = {
    "TRUE_POSITIVE": 0xE74C3C,   # Red
    "NEEDS_REVIEW": 0xF39C12,    # Orange
    "FALSE_POSITIVE": 0x2ECC71,  # Green
}


async def send_discord_notification(
    alert: NormalizedAlert,
    ioc: IOCEnrichment,
    triage: TriageResult,
    soar_action: str,
    latency: float,
) -> bool:
    webhook_url = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return False

    playbook_text = "\n".join(
        f"{idx}. {step}" for idx, step in enumerate(triage.remediation_playbook, start=1)
    ) or "None"

    embed = {
        "title": f"[{triage.verdict}] {alert.rule_description}",
        "color": VERDICT_COLORS.get(triage.verdict, 0x3498DB),
        "description": triage.summary,
        "fields": [
            {"name": "Severity", "value": triage.severity, "inline": True},
            {"name": "Confidence", "value": f"{triage.confidence}%", "inline": True},
            {"name": "Triage Latency", "value": f"{latency:.2f}s", "inline": True},
            {"name": "Source IP", "value": alert.src_ip or "N/A", "inline": True},
            {"name": "MITRE ATT&CK", "value": ", ".join(triage.mitre_attack) or "N/A", "inline": True},
            {"name": "SOAR Action", "value": soar_action, "inline": True},
            {"name": "IOC Intel", "value": ioc.note or "N/A", "inline": False},
            {"name": "AI Reasoning", "value": triage.reasoning[:1000], "inline": False},
            {"name": "Remediation Playbook", "value": playbook_text[:1000], "inline": False},
        ],
        "footer": {"text": f"AI-SOC-IDPS | Agent: {alert.agent_name} | Rule: {alert.rule_id}"},
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(webhook_url, json={"embeds": [embed]})
            return resp.status_code < 400
    except Exception:
        return False


def _is_allowlisted(ip: str) -> bool:
    allowlist = {
        item.strip()
        for item in os.getenv("ALLOWLIST_IPS", "127.0.0.1,::1").split(",")
        if item.strip()
    }
    return ip in allowlist


async def _call_wazuh_firewall_drop(src_ip: str, prefix: str = "BLOCKED_IP") -> str:
    wazuh_api_url = os.getenv("WAZUH_API_URL", "").rstrip("/")
    wazuh_user = os.getenv("WAZUH_API_USER", "")
    wazuh_pass = os.getenv("WAZUH_API_PASSWORD", "")

    if not (wazuh_api_url and wazuh_user and wazuh_pass):
        return f"{prefix} ({src_ip} — simulated, Wazuh API credentials not set)"

    try:
        async with httpx.AsyncClient(verify=False, timeout=10.0) as client:
            auth_resp = await client.post(
                f"{wazuh_api_url}/security/user/authenticate",
                auth=(wazuh_user, wazuh_pass),
            )
            auth_resp.raise_for_status()
            token = auth_resp.json()["data"]["token"]

            ar_resp = await client.put(
                f"{wazuh_api_url}/active-response",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "command": "firewall-drop600",
                    "arguments": ["-", "null", src_ip, "-"],
                    "alert": {"data": {"srcip": src_ip}},
                },
            )
            ar_resp.raise_for_status()
            return f"{prefix} ({src_ip} for 600s via Wazuh Active Response)"
    except Exception as exc:
        return f"BLOCK_FAILED ({exc})"


async def trigger_wazuh_block(alert: NormalizedAlert, triage: TriageResult) -> str:
    """
    Guarded Mini-SOAR action:
    Only triggers Wazuh Active Response (firewall-drop) automatically when:
      1. AUTO_BLOCK_ENABLED=true
      2. verdict == TRUE_POSITIVE and confidence >= AUTO_BLOCK_MIN_CONFIDENCE (default 90)
      3. recommended_action == BLOCK_IP and src_ip is present
      4. src_ip is not in ALLOWLIST_IPS
    """
    if os.getenv("AUTO_BLOCK_ENABLED", "false").lower() != "true":
        return "AWAITING_APPROVAL" if triage.recommended_action == "BLOCK_IP" else "NONE"

    min_conf = int(os.getenv("AUTO_BLOCK_MIN_CONFIDENCE", "90"))
    if (
        triage.verdict != "TRUE_POSITIVE"
        or triage.confidence < min_conf
        or triage.recommended_action != "BLOCK_IP"
        or not alert.src_ip
    ):
        return "NONE"

    if _is_allowlisted(alert.src_ip):
        return f"SKIPPED (IP {alert.src_ip} is allowlisted)"

    return await _call_wazuh_firewall_drop(alert.src_ip, prefix="BLOCKED_IP")


async def execute_manual_block(src_ip: str) -> str:
    """Human-in-the-loop analyst-approved IP block."""
    if not src_ip:
        return "SKIPPED (No source IP)"
    if _is_allowlisted(src_ip):
        return f"SKIPPED (IP {src_ip} is allowlisted)"
    return await _call_wazuh_firewall_drop(src_ip, prefix="APPROVED_BLOCK")

import json
import os
from typing import List
import httpx

from .models import IOCEnrichment, NormalizedAlert, TriageResult

SYSTEM_PROMPT = """You are a senior Tier-2 SOC Analyst and Incident Responder.
Analyze the provided SIEM/IDPS alert and IOC enrichment data, then return ONLY a valid JSON object matching this exact schema:
{
  "verdict": "TRUE_POSITIVE" | "FALSE_POSITIVE" | "NEEDS_REVIEW",
  "confidence": <integer 0-100>,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
  "mitre_attack": ["<Technique ID - Technique Name>"],
  "summary": "<1-2 concise sentences summarizing the event>",
  "reasoning": "<Concrete technical evidence explaining why it is TP, FP, or Needs Review>",
  "remediation_playbook": ["<Step 1>", "<Step 2>", "<Step 3>"],
  "recommended_action": "BLOCK_IP" | "MONITOR" | "IGNORE"
}

Guidelines:
- Distinguish genuine exploitation/scanning payloads from benign traffic (e.g., harmless search queries containing English words like 'select', single mistyped login, or internal health checks).
- Recommend BLOCK_IP only when confidence >= 85 and verdict is TRUE_POSITIVE.
- Never fabricate logs or IOCs that are not present in the input.
"""

_KEY_INDEX = 0


def _get_api_keys() -> List[str]:
    multi = os.getenv("GEMINI_API_KEYS", "").strip()
    if multi:
        return [k.strip() for k in multi.split(",") if k.strip()]
    single = os.getenv("GEMINI_API_KEY", "").strip()
    return [single] if single else []


def _heuristic_fallback(alert: NormalizedAlert, ioc: IOCEnrichment) -> TriageResult:
    """Deterministic fallback when no Gemini API key is configured or all keys fail."""
    high_risk = alert.rule_level >= 11 or (ioc.abuse_confidence_score or 0) >= 75
    return TriageResult(
        verdict="TRUE_POSITIVE" if high_risk else "NEEDS_REVIEW",
        confidence=80 if high_risk else 55,
        severity="HIGH" if alert.rule_level >= 11 else "MEDIUM",
        mitre_attack=alert.mitre_ids or ["Unknown"],
        summary=f"[Fallback Mode] {alert.rule_description} from {alert.src_ip or 'unknown source'}.",
        reasoning="No valid Gemini API key available; classification based on Wazuh rule severity level.",
        remediation_playbook=[
            "Review full Suricata eve.json and web/SSH logs around the alert timestamp.",
            "Verify whether the source IP belongs to an authorized host or scanner.",
            "Block the source IP at the host firewall if malicious activity is confirmed.",
        ],
        recommended_action="MONITOR",
    )


async def analyze_alert(alert: NormalizedAlert, ioc: IOCEnrichment) -> TriageResult:
    global _KEY_INDEX
    keys = _get_api_keys()
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()

    if not keys:
        return _heuristic_fallback(alert, ioc)

    user_content = json.dumps(
        {
            "alert": alert.model_dump(),
            "ioc_enrichment": ioc.model_dump(),
        },
        ensure_ascii=False,
        indent=2,
    )

    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"role": "user", "parts": [{"text": user_content}]}],
        "generationConfig": {
            "temperature": 0.1,
            "responseMimeType": "application/json",
            "thinkingConfig": {"thinkingBudget": 0},
        },
    }

    last_error = ""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"

    for attempt in range(len(keys)):
        key = keys[(_KEY_INDEX + attempt) % len(keys)]
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                resp = await client.post(url, params={"key": key}, json=payload)
                if resp.status_code in (429, 403):
                    last_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
                    continue
                resp.raise_for_status()
                _KEY_INDEX = (_KEY_INDEX + attempt + 1) % len(keys)
                body = resp.json()
                raw_text = body["candidates"][0]["content"]["parts"][0]["text"]
                parsed = json.loads(raw_text)
                return TriageResult(**parsed)
        except Exception as exc:
            last_error = str(exc)

    fallback = _heuristic_fallback(alert, ioc)
    fallback.reasoning = f"All Gemini API keys failed ({last_error}); fell back to rule-based triage."
    return fallback

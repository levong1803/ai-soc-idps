import ipaddress
import os
from typing import Optional
import httpx

from .models import IOCEnrichment


def is_private_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
    except ValueError:
        return True


async def enrich_ip(ip_str: Optional[str]) -> IOCEnrichment:
    """Enrich a source IP using AbuseIPDB if public and API key is configured."""
    if not ip_str:
        return IOCEnrichment(ip=None, is_private=True, note="No source IP present in alert.")

    if is_private_ip(ip_str):
        return IOCEnrichment(
            ip=ip_str,
            is_private=True,
            source="local-check",
            note="Private/Lab IP address; skipped external threat intel lookup.",
        )

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return IOCEnrichment(
            ip=ip_str,
            is_private=False,
            source="none",
            note="ABUSEIPDB_API_KEY not configured; external lookup skipped.",
        )

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip_str, "maxAgeInDays": "90"}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url, headers=headers, params=params)
            resp.raise_for_status()
            data = resp.json().get("data", {})
            return IOCEnrichment(
                ip=ip_str,
                is_private=False,
                source="AbuseIPDB",
                abuse_confidence_score=data.get("abuseConfidenceScore"),
                country_code=data.get("countryCode"),
                isp=data.get("isp"),
                total_reports=data.get("totalReports"),
                note="Enriched via AbuseIPDB v2 API.",
            )
    except Exception as exc:
        return IOCEnrichment(
            ip=ip_str,
            is_private=False,
            source="AbuseIPDB",
            note=f"AbuseIPDB lookup failed: {exc}",
        )

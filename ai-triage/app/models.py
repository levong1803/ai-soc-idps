from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class NormalizedAlert(BaseModel):
    alert_id: str
    timestamp: str
    source: Literal["wazuh", "suricata", "simulation"] = "wazuh"
    agent_name: str = "unknown"
    rule_id: str
    rule_level: int
    rule_description: str
    mitre_ids: List[str] = Field(default_factory=list)
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    http_uri: Optional[str] = None
    user_agent: Optional[str] = None
    raw_log: str = ""


class IOCEnrichment(BaseModel):
    ip: Optional[str] = None
    is_private: bool = True
    source: str = "none"
    abuse_confidence_score: Optional[int] = None
    country_code: Optional[str] = None
    isp: Optional[str] = None
    total_reports: Optional[int] = None
    note: str = ""


class TriageResult(BaseModel):
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"]
    confidence: int = Field(ge=0, le=100)
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    mitre_attack: List[str] = Field(default_factory=list)
    summary: str
    reasoning: str
    remediation_playbook: List[str] = Field(default_factory=list)
    recommended_action: Literal["BLOCK_IP", "MONITOR", "IGNORE"]
    prompt_injection_suspected: bool = False
    prompt_injection_indicators: List[str] = Field(default_factory=list)


class TriageRecord(BaseModel):
    processed_at: datetime
    latency_seconds: float
    alert: NormalizedAlert
    ioc: IOCEnrichment
    triage: TriageResult
    soar_action_taken: str = "NONE"


class AnalystActionRequest(BaseModel):
    actor: str = Field(default="soc-analyst", max_length=64)
    note: str = Field(default="", max_length=1000)

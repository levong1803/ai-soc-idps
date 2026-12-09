import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import TriageRecord

DB_PATH = Path(os.getenv("SOC_DB_PATH", Path(__file__).resolve().parent.parent / "data" / "soc_triage.db"))


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE NOT NULL,
                processed_at TEXT NOT NULL,
                latency_seconds REAL NOT NULL,
                rule_id TEXT NOT NULL,
                rule_level INTEGER NOT NULL,
                rule_description TEXT NOT NULL,
                src_ip TEXT,
                verdict TEXT NOT NULL,
                confidence INTEGER NOT NULL,
                severity TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                soar_action_taken TEXT NOT NULL,
                analyst_status TEXT NOT NULL DEFAULT 'PENDING',
                record_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_record(record: TriageRecord) -> None:
    analyst_status = "AUTO_HANDLED" if record.soar_action_taken.startswith("BLOCKED_IP") else "PENDING"
    if record.triage.verdict == "FALSE_POSITIVE":
        analyst_status = "DISMISSED"

    payload_json = json.dumps(record.model_dump(mode="json"), ensure_ascii=False)
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO triage_records (
                alert_id, processed_at, latency_seconds,
                rule_id, rule_level, rule_description, src_ip,
                verdict, confidence, severity, recommended_action,
                soar_action_taken, analyst_status, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.alert.alert_id,
                record.processed_at.isoformat(),
                record.latency_seconds,
                record.alert.rule_id,
                record.alert.rule_level,
                record.alert.rule_description,
                record.alert.src_ip,
                record.triage.verdict,
                record.triage.confidence,
                record.triage.severity,
                record.triage.recommended_action,
                record.soar_action_taken,
                analyst_status,
                payload_json,
            ),
        )
        conn.commit()


def list_records(limit: int = 50, verdict: Optional[str] = None) -> List[Dict[str, Any]]:
    query = "SELECT record_json, analyst_status, soar_action_taken FROM triage_records"
    params: List[Any] = []
    if verdict and verdict in ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"):
        query += " WHERE verdict = ?"
        params.append(verdict)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with _connect() as conn:
        rows = conn.execute(query, params).fetchall()

    results: List[Dict[str, Any]] = []
    for row in rows:
        item = json.loads(row["record_json"])
        item["analyst_status"] = row["analyst_status"]
        item["soar_action_taken"] = row["soar_action_taken"]
        results.append(item)
    return results


def get_record_by_alert_id(alert_id: str) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT record_json, analyst_status, soar_action_taken FROM triage_records WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
    if not row:
        return None
    item = json.loads(row["record_json"])
    item["analyst_status"] = row["analyst_status"]
    item["soar_action_taken"] = row["soar_action_taken"]
    return item


def update_analyst_decision(alert_id: str, analyst_status: str, soar_action_taken: str) -> bool:
    with _connect() as conn:
        cur = conn.execute(
            """
            UPDATE triage_records
            SET analyst_status = ?, soar_action_taken = ?
            WHERE alert_id = ?
            """,
            (analyst_status, soar_action_taken, alert_id),
        )
        conn.commit()
        return cur.rowcount > 0


def clear_records() -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM triage_records")
        conn.commit()


def compute_metrics() -> Dict[str, Any]:
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM triage_records").fetchone()[0]
        if total == 0:
            return {
                "total_processed": 0,
                "verdicts": {"TRUE_POSITIVE": 0, "FALSE_POSITIVE": 0, "NEEDS_REVIEW": 0},
                "avg_triage_latency_seconds": 0.0,
                "blocked_actions": 0,
                "analyst_approved": 0,
            }

        verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM triage_records GROUP BY verdict"
        ).fetchall()
        verdicts = {"TRUE_POSITIVE": 0, "FALSE_POSITIVE": 0, "NEEDS_REVIEW": 0}
        for row in verdict_rows:
            verdicts[row["verdict"]] = row["cnt"]

        avg_latency = conn.execute("SELECT AVG(latency_seconds) FROM triage_records").fetchone()[0] or 0.0
        blocked = conn.execute(
            "SELECT COUNT(*) FROM triage_records WHERE soar_action_taken LIKE 'BLOCKED_IP%' OR soar_action_taken LIKE 'APPROVED_BLOCK%'"
        ).fetchone()[0]
        approved = conn.execute(
            "SELECT COUNT(*) FROM triage_records WHERE analyst_status = 'APPROVED_BLOCK'"
        ).fetchone()[0]

    return {
        "total_processed": total,
        "verdicts": verdicts,
        "avg_triage_latency_seconds": round(float(avg_latency), 3),
        "blocked_actions": blocked,
        "analyst_approved": approved,
    }

import json
import os
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import TriageRecord


def _get_db_path() -> Path:
    env_path = os.getenv("SOC_DB_PATH", "").strip()
    if env_path:
        return Path(env_path)
    return Path(__file__).resolve().parent.parent / "data" / "soc_triage.db"


def _connect() -> sqlite3.Connection:
    db_path = _get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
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
                source TEXT NOT NULL DEFAULT 'wazuh',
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
                analyst_notes TEXT NOT NULL DEFAULT '',
                prompt_injection_flag INTEGER NOT NULL DEFAULT 0,
                record_json TEXT NOT NULL
            )
            """
        )
        # Lightweight forward-migration for existing SQLite files created with v1/v2 schema
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(triage_records)").fetchall()
        }
        migrations = {
            "source": "ALTER TABLE triage_records ADD COLUMN source TEXT NOT NULL DEFAULT 'wazuh'",
            "analyst_notes": "ALTER TABLE triage_records ADD COLUMN analyst_notes TEXT NOT NULL DEFAULT ''",
            "prompt_injection_flag": "ALTER TABLE triage_records ADD COLUMN prompt_injection_flag INTEGER NOT NULL DEFAULT 0",
        }
        for col_name, sql in migrations.items():
            if col_name not in existing_cols:
                conn.execute(sql)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT ''
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_alert_id ON audit_logs(alert_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_records_verdict ON triage_records(verdict)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_records_severity ON triage_records(severity)")
        conn.commit()


def add_audit_event(alert_id: str, actor: str, action: str, details: str = "") -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO audit_logs (alert_id, timestamp, actor, action, details) VALUES (?, ?, ?, ?, ?)",
            (alert_id, now, actor[:64], action[:64], details[:1000]),
        )
        conn.commit()


def list_audit_events(alert_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    with _connect() as conn:
        if alert_id:
            rows = conn.execute(
                "SELECT alert_id, timestamp, actor, action, details FROM audit_logs WHERE alert_id = ? ORDER BY id DESC LIMIT ?",
                (alert_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT alert_id, timestamp, actor, action, details FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


def save_record(record: TriageRecord) -> None:
    analyst_status = "AUTO_HANDLED" if record.soar_action_taken.startswith("BLOCKED_IP") else "PENDING"
    if record.triage.verdict == "FALSE_POSITIVE":
        analyst_status = "DISMISSED"

    payload_json = json.dumps(record.model_dump(mode="json"), ensure_ascii=False)
    with _connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO triage_records (
                alert_id, processed_at, latency_seconds, source,
                rule_id, rule_level, rule_description, src_ip,
                verdict, confidence, severity, recommended_action,
                soar_action_taken, analyst_status, analyst_notes,
                prompt_injection_flag, record_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)
            """,
            (
                record.alert.alert_id,
                record.processed_at.isoformat(),
                record.latency_seconds,
                record.alert.source,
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
                1 if record.triage.prompt_injection_suspected else 0,
                payload_json,
            ),
        )
        conn.commit()

    add_audit_event(
        alert_id=record.alert.alert_id,
        actor="ai-triage-engine",
        action="INGESTED_AND_TRIAGED",
        details=(
            f"source={record.alert.source} verdict={record.triage.verdict} "
            f"confidence={record.triage.confidence}% soar={record.soar_action_taken}"
        ),
    )


def list_records(
    limit: int = 50,
    verdict: Optional[str] = None,
    severity: Optional[str] = None,
    query: Optional[str] = None,
) -> List[Dict[str, Any]]:
    sql = (
        "SELECT record_json, analyst_status, soar_action_taken, analyst_notes, prompt_injection_flag "
        "FROM triage_records WHERE 1=1"
    )
    params: List[Any] = []

    if verdict and verdict in ("TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"):
        sql += " AND verdict = ?"
        params.append(verdict)
    if severity and severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        sql += " AND severity = ?"
        params.append(severity)
    if query and query.strip():
        like_term = f"%{query.strip()}%"
        sql += " AND (src_ip LIKE ? OR rule_id LIKE ? OR rule_description LIKE ? OR record_json LIKE ?)"
        params.extend([like_term, like_term, like_term, like_term])

    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with _connect() as conn:
        rows = conn.execute(sql, params).fetchall()

    results: List[Dict[str, Any]] = []
    for row in rows:
        item = json.loads(row["record_json"])
        item["analyst_status"] = row["analyst_status"]
        item["soar_action_taken"] = row["soar_action_taken"]
        item["analyst_notes"] = row["analyst_notes"] or ""
        item["prompt_injection_flag"] = bool(row["prompt_injection_flag"])
        results.append(item)
    return results


def get_record_by_alert_id(alert_id: str) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT record_json, analyst_status, soar_action_taken, analyst_notes, prompt_injection_flag "
            "FROM triage_records WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
    if not row:
        return None
    item = json.loads(row["record_json"])
    item["analyst_status"] = row["analyst_status"]
    item["soar_action_taken"] = row["soar_action_taken"]
    item["analyst_notes"] = row["analyst_notes"] or ""
    item["prompt_injection_flag"] = bool(row["prompt_injection_flag"])
    return item


def update_analyst_decision(
    alert_id: str,
    analyst_status: str,
    soar_action_taken: str,
    actor: str = "soc-analyst",
    note: str = "",
) -> bool:
    with _connect() as conn:
        if note.strip():
            cur = conn.execute(
                """
                UPDATE triage_records
                SET analyst_status = ?, soar_action_taken = ?, analyst_notes = ?
                WHERE alert_id = ?
                """,
                (analyst_status, soar_action_taken, note.strip(), alert_id),
            )
        else:
            cur = conn.execute(
                """
                UPDATE triage_records
                SET analyst_status = ?, soar_action_taken = ?
                WHERE alert_id = ?
                """,
                (analyst_status, soar_action_taken, alert_id),
            )
        conn.commit()
        updated = cur.rowcount > 0

    if updated:
        details = f"soar={soar_action_taken}" + (f" | note={note.strip()}" if note.strip() else "")
        add_audit_event(alert_id=alert_id, actor=actor, action=analyst_status, details=details)
    return updated


def update_analyst_note(alert_id: str, note: str, actor: str = "soc-analyst") -> bool:
    with _connect() as conn:
        cur = conn.execute(
            "UPDATE triage_records SET analyst_notes = ? WHERE alert_id = ?",
            (note.strip(), alert_id),
        )
        conn.commit()
        updated = cur.rowcount > 0
    if updated:
        add_audit_event(alert_id=alert_id, actor=actor, action="NOTE_UPDATED", details=note.strip())
    return updated


def clear_records() -> None:
    with _connect() as conn:
        conn.execute("DELETE FROM triage_records")
        conn.execute("DELETE FROM audit_logs")
        conn.commit()


def compute_metrics() -> Dict[str, Any]:
    with _connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM triage_records").fetchone()[0]
        if total == 0:
            return {
                "total_processed": 0,
                "verdicts": {"TRUE_POSITIVE": 0, "FALSE_POSITIVE": 0, "NEEDS_REVIEW": 0},
                "severities": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "mitre_top": [],
                "avg_triage_latency_seconds": 0.0,
                "blocked_actions": 0,
                "analyst_approved": 0,
                "prompt_injection_flagged": 0,
            }

        verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM triage_records GROUP BY verdict"
        ).fetchall()
        verdicts = {"TRUE_POSITIVE": 0, "FALSE_POSITIVE": 0, "NEEDS_REVIEW": 0}
        for row in verdict_rows:
            verdicts[row["verdict"]] = row["cnt"]

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM triage_records GROUP BY severity"
        ).fetchall()
        severities = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for row in sev_rows:
            severities[row["severity"]] = row["cnt"]

        avg_latency = conn.execute("SELECT AVG(latency_seconds) FROM triage_records").fetchone()[0] or 0.0
        blocked = conn.execute(
            "SELECT COUNT(*) FROM triage_records WHERE soar_action_taken LIKE 'BLOCKED_IP%' OR soar_action_taken LIKE 'APPROVED_BLOCK%'"
        ).fetchone()[0]
        approved = conn.execute(
            "SELECT COUNT(*) FROM triage_records WHERE analyst_status = 'APPROVED_BLOCK'"
        ).fetchone()[0]
        pi_flagged = conn.execute(
            "SELECT COUNT(*) FROM triage_records WHERE prompt_injection_flag = 1"
        ).fetchone()[0]

        mitre_counter: Counter[str] = Counter()
        for row in conn.execute("SELECT record_json FROM triage_records").fetchall():
            rec = json.loads(row["record_json"])
            for tech in rec.get("triage", {}).get("mitre_attack", []):
                code = str(tech).split()[0].strip()
                if code.startswith("T"):
                    mitre_counter[code] += 1

    return {
        "total_processed": total,
        "verdicts": verdicts,
        "severities": severities,
        "mitre_top": [{"technique": k, "count": v} for k, v in mitre_counter.most_common(6)],
        "avg_triage_latency_seconds": round(float(avg_latency), 3),
        "blocked_actions": blocked,
        "analyst_approved": approved,
        "prompt_injection_flagged": pi_flagged,
    }

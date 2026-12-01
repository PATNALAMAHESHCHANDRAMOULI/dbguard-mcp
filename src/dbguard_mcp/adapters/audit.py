from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from dbguard_mcp.core.config import settings

AuditDecision = Literal["allowed", "blocked", "executed", "failed", "rejected_by_human"]


class AuditEntry(BaseModel):
    """Single tamper-evident governance audit record."""

    id: int
    timestamp_utc: str
    actor: str
    tool_name: str
    operation_type: str
    decision: AuditDecision
    risk_level: str
    original_sql: str
    sanitized_sql: str | None = None
    tables_accessed: list[str] = Field(default_factory=list)
    estimated_cost: float | None = None
    row_count: int | None = None
    redacted_fields_count: int = 0
    duration_ms: float | None = None
    reason: str | None = None
    prev_hash: str
    entry_hash: str


def _compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    raw = f"{prev_hash}|{canonical}".encode()
    return hashlib.sha256(raw).hexdigest()


class AuditLogger:
    """Append-only SQLite audit log with immutability triggers and SHA-256 hash chaining."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = Path(db_path) if db_path is not None else settings.audit_db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    operation_type TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    original_sql TEXT NOT NULL,
                    sanitized_sql TEXT,
                    tables_accessed TEXT NOT NULL,
                    estimated_cost REAL,
                    row_count INTEGER,
                    redacted_fields_count INTEGER NOT NULL DEFAULT 0,
                    duration_ms REAL,
                    reason TEXT,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_audit_update
                BEFORE UPDATE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'Audit logs are immutable and cannot be modified.');
                END
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
                BEFORE DELETE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'Audit logs are immutable and cannot be deleted.');
                END
                """
            )

    def record(
        self,
        *,
        tool_name: str,
        operation_type: str,
        decision: AuditDecision,
        risk_level: str,
        original_sql: str,
        sanitized_sql: str | None = None,
        tables_accessed: list[str] | None = None,
        estimated_cost: float | None = None,
        row_count: int | None = None,
        redacted_fields_count: int = 0,
        duration_ms: float | None = None,
        reason: str | None = None,
        actor: str = "mcp-agent",
    ) -> AuditEntry:
        """Append an immutable, hash-chained audit record."""
        timestamp_utc = datetime.now(UTC).isoformat()
        tables = tables_accessed or []
        tables_json = json.dumps(tables)

        payload = {
            "timestamp_utc": timestamp_utc,
            "actor": actor,
            "tool_name": tool_name,
            "operation_type": operation_type,
            "decision": decision,
            "risk_level": risk_level,
            "original_sql": original_sql,
            "sanitized_sql": sanitized_sql,
            "tables_accessed": tables,
            "estimated_cost": estimated_cost,
            "row_count": row_count,
            "redacted_fields_count": redacted_fields_count,
            "duration_ms": duration_ms,
            "reason": reason,
        }

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(row["entry_hash"]) if row is not None else self.GENESIS_HASH
            entry_hash = _compute_entry_hash(prev_hash, payload)

            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp_utc, actor, tool_name, operation_type, decision,
                    risk_level, original_sql, sanitized_sql, tables_accessed,
                    estimated_cost, row_count, redacted_fields_count,
                    duration_ms, reason, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp_utc,
                    actor,
                    tool_name,
                    operation_type,
                    decision,
                    risk_level,
                    original_sql,
                    sanitized_sql,
                    tables_json,
                    estimated_cost,
                    row_count,
                    redacted_fields_count,
                    duration_ms,
                    reason,
                    prev_hash,
                    entry_hash,
                ),
            )
            entry_id = int(cursor.lastrowid or 0)

        return AuditEntry(
            id=entry_id,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            **payload,
        )

    def get_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the most recent audit records, newest first."""
        safe_limit = max(1, min(limit, 500))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()

        records: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["tables_accessed"] = json.loads(item["tables_accessed"])
            records.append(item)
        return records

    def verify_chain(self) -> dict[str, Any]:
        """Recompute every SHA-256 link in the audit log to verify tamper-evidence."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

        expected_prev = self.GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_entries": len(rows),
                    "broken_at_id": row["id"],
                    "reason": "prev_hash mismatch",
                }
            payload = {
                "timestamp_utc": row["timestamp_utc"],
                "actor": row["actor"],
                "tool_name": row["tool_name"],
                "operation_type": row["operation_type"],
                "decision": row["decision"],
                "risk_level": row["risk_level"],
                "original_sql": row["original_sql"],
                "sanitized_sql": row["sanitized_sql"],
                "tables_accessed": json.loads(row["tables_accessed"]),
                "estimated_cost": row["estimated_cost"],
                "row_count": row["row_count"],
                "redacted_fields_count": row["redacted_fields_count"],
                "duration_ms": row["duration_ms"],
                "reason": row["reason"],
            }
            expected_hash = _compute_entry_hash(expected_prev, payload)
            if row["entry_hash"] != expected_hash:
                return {
                    "valid": False,
                    "checked_entries": len(rows),
                    "broken_at_id": row["id"],
                    "reason": "entry_hash mismatch",
                }
            expected_prev = expected_hash

        return {
            "valid": True,
            "checked_entries": len(rows),
            "latest_hash": expected_prev if rows else self.GENESIS_HASH,
        }

    def get_summary(self) -> dict[str, Any]:
        """Return aggregate governance telemetry for MCP resources and dashboards."""
        with self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN decision = 'blocked' THEN 1 ELSE 0 END), 0)
                        AS blocked_events,
                    COALESCE(SUM(CASE WHEN decision = 'executed' THEN 1 ELSE 0 END), 0)
                        AS executed_events,
                    COALESCE(SUM(redacted_fields_count), 0) AS total_redacted_fields
                FROM audit_logs
                """
            ).fetchone()

        return {
            "total_events": int(totals["total_events"]),
            "executed_events": int(totals["executed_events"]),
            "blocked_events": int(totals["blocked_events"]),
            "total_redacted_fields": int(totals["total_redacted_fields"]),
            "chain_integrity": self.verify_chain(),
        }
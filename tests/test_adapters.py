from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from dbguard_mcp.adapters.audit import AuditLogger
from dbguard_mcp.adapters.database import DatabaseAdapter
from dbguard_mcp.core.pii import redact_rows
from dbguard_mcp.core.policy import evaluate_read_policy, evaluate_write_policy


@pytest.fixture
def seeded_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "test_saas.db"
    result = subprocess.run(
        [sys.executable, "scripts/seed_demo_db.py", "--db-path", str(db_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Seeded demo database" in result.stdout
    return db_path


class TestDatabaseAdapter:
    def test_schema_introspection_hides_denied_tables(self, seeded_db: Path) -> None:
        adapter = DatabaseAdapter(
            f"sqlite:///{seeded_db}",
            denied_tables={"api_keys", "secrets"},
        )
        schema = adapter.get_schema()

        table_names = {t["table"] for t in schema["tables"]}
        assert table_names == {"customers", "subscriptions", "invoices", "support_tickets"}
        assert "api_keys" not in table_names
        assert schema["hidden_denied_tables_count"] == 1

    def test_explain_detects_indexed_search_vs_full_scan_and_cost_gate(
        self,
        seeded_db: Path,
    ) -> None:
        adapter = DatabaseAdapter(f"sqlite:///{seeded_db}", max_scan_cost=500.0)

        indexed = adapter.explain_query(
            "SELECT id, company_name FROM customers WHERE status = 'active' LIMIT 10"
        )
        assert indexed.within_budget is True
        assert indexed.full_table_scan is False

        full_scan = adapter.explain_query(
            "SELECT id, subject FROM support_tickets WHERE priority = 'urgent' LIMIT 10",
            max_scan_cost=5.0,
        )
        assert full_scan.full_table_scan is True
        assert full_scan.within_budget is False
        assert any("exceeds cost gate" in w.lower() for w in full_scan.warnings)

    def test_execute_read_enforces_driver_level_read_only(self, seeded_db: Path) -> None:
        adapter = DatabaseAdapter(f"sqlite:///{seeded_db}")

        result = adapter.execute_read(
            "SELECT id, company_name, email FROM customers WHERE plan = 'enterprise' LIMIT 5"
        )
        assert result.row_count == 5
        assert result.columns == ["id", "company_name", "email"]

        # Even if AST policy were somehow bypassed, SQLite read-only URI blocks writes.
        with pytest.raises(sqlite3.OperationalError):
            adapter.execute_read("DELETE FROM customers WHERE id = 1")

    def test_execute_write_updates_scoped_row(self, seeded_db: Path) -> None:
        adapter = DatabaseAdapter(f"sqlite:///{seeded_db}")
        sql = "UPDATE invoices SET status = 'paid' WHERE status = 'draft' AND id = 15"
        decision = evaluate_write_policy(sql)
        assert decision.allowed is True
        assert decision.sanitized_sql is not None

        write_res = adapter.execute_write(decision.sanitized_sql)
        assert write_res.affected_rows == 1


class TestAuditLoggerAndEndToEndGovernance:
    def test_audit_log_hash_chain_and_immutability_triggers(self, tmp_path: Path) -> None:
        audit_path = tmp_path / "audit.db"
        logger = AuditLogger(db_path=audit_path)

        e1 = logger.record(
            tool_name="run_safe_query",
            operation_type="read",
            decision="executed",
            risk_level="low",
            original_sql="SELECT id FROM customers",
            sanitized_sql="SELECT id FROM customers LIMIT 100",
            tables_accessed=["customers"],
            estimated_cost=12.0,
            row_count=12,
            redacted_fields_count=0,
            duration_ms=1.5,
        )
        e2 = logger.record(
            tool_name="run_safe_query",
            operation_type="blocked",
            decision="blocked",
            risk_level="critical",
            original_sql="SELECT * FROM api_keys",
            tables_accessed=["api_keys"],
            reason="Access to restricted table 'api_keys' is forbidden.",
        )

        assert e2.prev_hash == e1.entry_hash
        integrity = logger.verify_chain()
        assert integrity["valid"] is True
        assert integrity["checked_entries"] == 2

        summary = logger.get_summary()
        assert summary["total_events"] == 2
        assert summary["executed_events"] == 1
        assert summary["blocked_events"] == 1

        # Prove database triggers prevent tampering with audit history.
        conn = sqlite3.connect(audit_path)
        try:
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute("DELETE FROM audit_logs WHERE id = 1")
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute("UPDATE audit_logs SET decision = 'allowed' WHERE id = 2")
        finally:
            conn.close()

    def test_end_to_end_read_pipeline_redacts_ticket_pii_and_audits(
        self,
        seeded_db: Path,
        tmp_path: Path,
    ) -> None:
        adapter = DatabaseAdapter(f"sqlite:///{seeded_db}")
        logger = AuditLogger(db_path=tmp_path / "e2e_audit.db")

        raw_sql = "SELECT id, subject, notes FROM support_tickets"
        decision = evaluate_read_policy(raw_sql, dialect=adapter.dialect)
        assert decision.allowed is True
        assert decision.sanitized_sql is not None

        explain = adapter.explain_query(decision.sanitized_sql)
        assert explain.within_budget is True

        query_res = adapter.execute_read(decision.sanitized_sql)
        redacted = redact_rows(query_res.rows, enabled=True)

        joined_notes = " ".join(str(r["notes"]) for r in redacted.rows)
        assert "[REDACTED_CARD]" in joined_notes
        assert "[REDACTED_PAN]" in joined_notes
        assert "[REDACTED_SECRET]" in joined_notes
        assert "1234-5678-9012-3456" in joined_notes
        assert "4242-4242-4242-4242" not in joined_notes
        assert "sk-proj9876543210abcdef1234" not in joined_notes

        entry = logger.record(
            tool_name="run_safe_query",
            operation_type="read",
            decision="executed",
            risk_level=decision.risk_level,
            original_sql=raw_sql,
            sanitized_sql=decision.sanitized_sql,
            tables_accessed=decision.tables_accessed,
            estimated_cost=explain.estimated_cost,
            row_count=query_res.row_count,
            redacted_fields_count=redacted.redacted_fields_count,
            duration_ms=query_res.duration_ms,
        )
        assert entry.redacted_fields_count >= 4
        assert logger.verify_chain()["valid"] is True
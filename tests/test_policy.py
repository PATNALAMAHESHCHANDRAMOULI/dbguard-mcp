from __future__ import annotations

import pytest

from dbguard_mcp.core.pii import redact_rows
from dbguard_mcp.core.policy import evaluate_read_policy, evaluate_write_policy


class TestReadPolicy:
    def test_valid_select_injects_default_limit(self) -> None:
        decision = evaluate_read_policy(
            "SELECT id, plan FROM customers WHERE status = 'active'",
            max_rows=50,
        )
        assert decision.allowed is True
        assert decision.operation_type == "read"
        assert decision.limit_enforced == 50
        assert decision.sanitized_sql is not None
        assert "LIMIT 50" in decision.sanitized_sql.upper()
        assert decision.tables_accessed == ["customers"]

    def test_select_preserves_smaller_limit(self) -> None:
        decision = evaluate_read_policy(
            "SELECT id, plan FROM customers LIMIT 10",
            max_rows=100,
        )
        assert decision.allowed is True
        assert decision.limit_enforced == 10
        assert decision.sanitized_sql is not None
        assert "LIMIT 10" in decision.sanitized_sql.upper()

    def test_select_clamps_excessive_limit(self) -> None:
        decision = evaluate_read_policy(
            "SELECT id FROM customers LIMIT 999999",
            max_rows=25,
        )
        assert decision.allowed is True
        assert decision.limit_enforced == 25
        assert decision.sanitized_sql is not None
        assert "LIMIT 25" in decision.sanitized_sql.upper()
        assert any("clamped" in w.lower() for w in decision.warnings)

    def test_cte_alias_is_not_mistaken_for_real_table(self) -> None:
        sql = """
        WITH active_users AS (
            SELECT id, plan FROM customers WHERE status = 'active'
        )
        SELECT plan, COUNT(*) AS cnt FROM active_users GROUP BY plan
        """
        decision = evaluate_read_policy(sql, max_rows=20)
        assert decision.allowed is True
        assert decision.tables_accessed == ["customers"]

    def test_blocks_stacked_sql_injection(self) -> None:
        decision = evaluate_read_policy("SELECT id FROM customers; DROP TABLE customers;")
        assert decision.allowed is False
        assert decision.risk_level == "critical"
        assert any("multi-statement" in v.lower() for v in decision.violations)

    @pytest.mark.parametrize(
        "malicious_sql",
        [
            "DROP TABLE customers",
            "DELETE FROM customers WHERE id = 1",
            "UPDATE customers SET plan = 'free' WHERE id = 1",
            "INSERT INTO customers (id) VALUES (999)",
            "PRAGMA table_info(customers)",
            "VACUUM",
            "ATTACH DATABASE 'evil.db' AS evil",
        ],
    )
    def test_blocks_non_select_and_command_statements(self, malicious_sql: str) -> None:
        decision = evaluate_read_policy(malicious_sql)
        assert decision.allowed is False
        assert decision.operation_type == "blocked"

    def test_blocks_writable_cte_bypass_in_postgres(self) -> None:
        sql = (
            "WITH wiped AS (DELETE FROM customers RETURNING id) "
            "SELECT id FROM wiped"
        )
        decision = evaluate_read_policy(sql, dialect="postgres")
        assert decision.allowed is False
        assert any("delete" in v.lower() for v in decision.violations)

    def test_blocks_select_into(self) -> None:
        decision = evaluate_read_policy(
            "SELECT id INTO stolen_copy FROM customers",
            dialect="postgres",
        )
        assert decision.allowed is False
        assert any("into" in v.lower() for v in decision.violations)

    @pytest.mark.parametrize(
        "fn_sql",
        [
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_sleep(30)",
            "SELECT load_extension('malicious.so')",
        ],
    )
    def test_blocks_dangerous_functions(self, fn_sql: str) -> None:
        decision = evaluate_read_policy(fn_sql, dialect="postgres")
        assert decision.allowed is False
        assert any("dangerous function" in v.lower() for v in decision.violations)

    @pytest.mark.parametrize(
        "restricted_sql",
        [
            "SELECT * FROM api_keys",
            "SELECT * FROM pg_shadow",
            "SELECT * FROM sqlite_master",
            "SELECT * FROM pg_catalog.pg_tables",
        ],
    )
    def test_blocks_denied_and_system_tables(self, restricted_sql: str) -> None:
        decision = evaluate_read_policy(
            restricted_sql,
            denied_tables={"api_keys", "secrets"},
        )
        assert decision.allowed is False
        assert any("forbidden" in v.lower() for v in decision.violations)


class TestWritePolicy:
    def test_allows_scoped_update_and_delete(self) -> None:
        update_decision = evaluate_write_policy(
            "UPDATE customers SET plan = 'pro' WHERE id = 42"
        )
        delete_decision = evaluate_write_policy(
            "DELETE FROM invoices WHERE id = 105 AND status = 'draft'"
        )
        assert update_decision.allowed is True
        assert update_decision.risk_level == "high"
        assert delete_decision.allowed is True
        assert delete_decision.risk_level == "high"

    def test_allows_insert_as_medium_risk(self) -> None:
        decision = evaluate_write_policy(
            "INSERT INTO support_tickets (customer_id, subject) VALUES (1, 'Billing question')"
        )
        assert decision.allowed is True
        assert decision.risk_level == "medium"

    @pytest.mark.parametrize(
        "unsafe_write",
        [
            "DELETE FROM customers",
            "UPDATE customers SET status = 'inactive'",
            "DELETE FROM customers WHERE 1 = 1",
            "DELETE FROM customers WHERE TRUE",
            "UPDATE customers SET plan = 'free' WHERE id = 5 OR 1 = 1",
            "UPDATE customers SET plan = 'free' WHERE (id = 5) OR (1 = 1)",
            "DROP TABLE customers",
            "TRUNCATE TABLE customers",
            "ALTER TABLE customers ADD COLUMN hacked TEXT",
            "UPDATE api_keys SET revoked = 1 WHERE id = 1",
        ],
    )
    def test_blocks_unbounded_tautological_and_ddl_writes(self, unsafe_write: str) -> None:
        decision = evaluate_write_policy(
            unsafe_write,
            denied_tables={"api_keys"},
        )
        assert decision.allowed is False
        assert decision.risk_level == "critical"


class TestPIIRedactor:
    def test_masks_sensitive_columns_and_preserves_safe_columns(self) -> None:
        rows = [
            {
                "id": 101,
                "full_name": "Aarav Sharma",
                "email": "aarav.sharma@acme.io",
                "email_verified": True,
                "phone_number": "+91-98765-43210",
                "password_hash": "$2b$12$abcdef123456",
                "amount_usd": 499.0,
            }
        ]
        result = redact_rows(rows, enabled=True)
        row = result.rows[0]

        assert row["id"] == 101
        assert row["full_name"] == "Aarav Sharma"
        assert row["email"] == "a***@acme.io"
        assert row["email_verified"] is True
        assert row["phone_number"] == "***-***-3210"
        assert row["password_hash"] == "[REDACTED]"
        assert row["amount_usd"] == 499.0
        assert result.redacted_fields_count == 3
        assert set(result.pii_types_detected) == {"email", "phone", "secret"}

    def test_masks_inline_pii_in_free_text_with_luhn_accuracy(self) -> None:
        rows = [
            {
                "ticket_id": "TKT-901",
                "notes": (
                    "User john@example.com shared card 4242-4242-4242-4242, "
                    "PAN ABCDE1234F, SSN 123-45-6789, key sk-proj1234567890abcdef, "
                    "and non-card order ref 1234-5678-9012-3456."
                ),
            }
        ]
        result = redact_rows(rows, enabled=True)
        notes = result.rows[0]["notes"]

        assert "j***@example.com" in notes
        assert "[REDACTED_CARD]" in notes
        assert "[REDACTED_PAN]" in notes
        assert "[REDACTED_SSN]" in notes
        assert "[REDACTED_SECRET]" in notes
        # Non-Luhn 16-digit order reference must NOT be falsely redacted
        assert "1234-5678-9012-3456" in notes
        assert result.redacted_fields_count == 1
        assert set(result.pii_types_detected) == {
            "credit_card",
            "email",
            "pan",
            "secret",
            "ssn",
        }

    def test_disabled_redaction_returns_raw_rows(self) -> None:
        rows = [{"email": "raw@company.com"}]
        result = redact_rows(rows, enabled=False)
        assert result.rows == rows
        assert result.redacted_fields_count == 0
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.elicitation import ElicitResult

from dbguard_mcp.adapters.audit import AuditLogger
from dbguard_mcp.adapters.database import DatabaseAdapter
from dbguard_mcp.core.config import Settings
from dbguard_mcp.server import create_server


@pytest.fixture
def isolated_server(tmp_path: Path) -> Any:
    db_path = tmp_path / "server_test.db"
    audit_path = tmp_path / "server_audit.db"

    subprocess.run(
        [sys.executable, "scripts/seed_demo_db.py", "--db-path", str(db_path)],
        capture_output=True,
        text=True,
        check=True,
    )

    cfg = Settings(
        database_url=f"sqlite:///{db_path}",
        audit_db_path=audit_path,
        max_rows=50,
        max_scan_cost=500.0,
        mask_pii=True,
        denied_tables="api_keys,secrets",
    )
    adapter = DatabaseAdapter(
        cfg.database_url,
        max_scan_cost=cfg.max_scan_cost,
        denied_tables=cfg.denied_table_set,
    )
    logger = AuditLogger(db_path=audit_path)
    return create_server(db_adapter=adapter, audit_logger=logger, config=cfg)


async def test_server_exposes_all_tools_resources_and_prompts(isolated_server: Any) -> None:
    async with Client(isolated_server) as client:
        tools = await client.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == {
            "inspect_schema",
            "explain_query",
            "run_safe_query",
            "propose_write_query",
            "verify_audit_integrity",
            "preview_pii_redaction",
        }

        resources = await client.list_resources()
        resource_uris = {str(r.uri) for r in resources}
        assert {"dbguard://schema", "dbguard://policy"}.issubset(resource_uris)

        templates = await client.list_resource_templates()
        template_uris = {str(t.uri_template) for t in templates}
        assert "dbguard://audit/{limit}" in template_uris

        prompts = await client.list_prompts()
        prompt_names = {p.name for p in prompts}
        assert prompt_names == {
            "safe_analytics_query",
            "optimize_slow_query",
            "governance_security_audit",
        }


async def test_run_safe_query_masks_pii_and_records_audit(isolated_server: Any) -> None:
    async with Client(isolated_server) as client:
        sql = (
            "SELECT id, company_name, email, phone "
            "FROM customers WHERE plan = 'enterprise'"
        )
        res = await client.call_tool("run_safe_query", {"sql": sql})
        payload = res.data
        assert payload["status"] == "executed"
        assert payload["row_count"] == 5
        assert payload["pii_redaction"]["redacted_fields_count"] == 10

        first_row = payload["rows"][0]
        assert first_row["email"].endswith("@apexcloud.io")
        assert first_row["email"].startswith("a***@")
        assert first_row["phone"].startswith("***-***-")

        # Blocked query test
        blocked = await client.call_tool(
            "run_safe_query",
            {"sql": "SELECT * FROM api_keys"},
        )
        assert blocked.data["status"] == "blocked"

        # Verify hash chain via tool and parameterized resource
        integrity = await client.call_tool("verify_audit_integrity", {})
        assert integrity.data["chain_integrity"]["valid"] is True
        assert integrity.data["total_events"] == 2

        audit_res = await client.read_resource("dbguard://audit/5")
        audit_doc = json.loads(audit_res[0].text)
        assert len(audit_doc["entries"]) == 2
        assert audit_doc["integrity"]["valid"] is True


@pytest.mark.parametrize("client_mode", ["auto", "legacy"])
async def test_propose_write_query_elicitation_accept_and_decline(
    isolated_server: Any,
    client_mode: str,
) -> None:
    async def approve_handler(
        message: str,
        response_type: type[Any] | None,
        params: Any,
        context: Any,
    ) -> Any:
        assert "DBGUARD WRITE APPROVAL REQUIRED" in message
        assert response_type is not None
        return response_type(approve=True, reviewer_note="Approved by release manager")

    async def decline_handler(
        message: str,
        response_type: type[Any] | None,
        params: Any,
        context: Any,
    ) -> Any:
        return ElicitResult(action="decline")

    # 1. Human approves scoped UPDATE
    async with Client(
        isolated_server,
        mode=client_mode,
        elicitation_handler=approve_handler,
    ) as client:
        approved_res = await client.call_tool(
            "propose_write_query",
            {
                "sql": "UPDATE customers SET plan = 'enterprise' WHERE id = 3",
                "justification": "Customer upgraded to Enterprise tier",
            },
        )
        assert approved_res.data["status"] == "executed"
        assert approved_res.data["affected_rows"] == 1
        assert approved_res.data["reviewer_note"] == "Approved by release manager"

    # 2. Human declines scoped DELETE
    async with Client(
        isolated_server,
        mode=client_mode,
        elicitation_handler=decline_handler,
    ) as client:
        declined_res = await client.call_tool(
            "propose_write_query",
            {
                "sql": "DELETE FROM invoices WHERE id = 36",
                "justification": "Remove draft invoice",
            },
        )
        assert declined_res.data["status"] == "rejected_by_human"


async def test_prompt_rendering_and_static_resources(isolated_server: Any) -> None:
    async with Client(isolated_server) as client:
        policy_res = await client.read_resource("dbguard://policy")
        policy_doc = json.loads(policy_res[0].text)
        assert policy_doc["mask_pii"] is True
        assert "api_keys" in policy_doc["denied_tables"]

        prompt_res = await client.get_prompt(
            "safe_analytics_query",
            {"question": "Which enterprise customers have overdue invoices?"},
        )
        rendered = prompt_res.messages[0].content.text
        assert "inspect_schema" in rendered
        assert "explain_query" in rendered
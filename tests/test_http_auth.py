from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.utilities.asgi_transport import StreamingASGITransport, run_asgi_lifespan

from dbguard_mcp.adapters.audit import AuditLogger
from dbguard_mcp.adapters.database import DatabaseAdapter
from dbguard_mcp.core.config import Settings
from dbguard_mcp.server import create_server

TEST_API_KEY = "dbg-prod-test-secret-token-2026"


@pytest.fixture
def protected_http_app(tmp_path: Path) -> Any:
    db_path = tmp_path / "http_test.db"
    audit_path = tmp_path / "http_audit.db"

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
        dbguard_api_key=TEST_API_KEY,
    )
    adapter = DatabaseAdapter(
        cfg.database_url,
        max_scan_cost=cfg.max_scan_cost,
        denied_tables=cfg.denied_table_set,
    )
    logger = AuditLogger(db_path=audit_path)
    server = create_server(db_adapter=adapter, audit_logger=logger, config=cfg)
    return server.http_app(path="/mcp", stateless_http=True)


async def test_health_endpoint_is_unauthenticated_and_reports_integrity(
    protected_http_app: Any,
) -> None:
    async with run_asgi_lifespan(protected_http_app):
        async with httpx2.AsyncClient(
            transport=StreamingASGITransport(protected_http_app),
            base_url="http://testserver",
        ) as http_client:
            resp = await http_client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "healthy"
            assert body["service"] == "DBGuard MCP"
            assert body["dialect"] == "sqlite"
            assert body["auth_enabled"] is True
            assert body["audit_chain_valid"] is True


async def test_mcp_endpoint_rejects_missing_and_invalid_bearer_tokens(
    protected_http_app: Any,
) -> None:
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "security-test", "version": "1.0"},
        },
    }

    async with run_asgi_lifespan(protected_http_app):
        async with httpx2.AsyncClient(
            transport=StreamingASGITransport(protected_http_app),
            base_url="http://testserver",
        ) as http_client:
            no_auth = await http_client.post("/mcp", json=init_payload)
            assert no_auth.status_code == 401

            bad_auth = await http_client.post(
                "/mcp",
                json=init_payload,
                headers={"Authorization": "Bearer wrong-key-attempt"},
            )
            assert bad_auth.status_code == 401


async def test_mcp_streamable_http_allows_valid_bearer_token_and_masks_pii(
    protected_http_app: Any,
) -> None:
    def http_client_factory(**kwargs: Any) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=StreamingASGITransport(protected_http_app),
            **kwargs,
        )

    transport = StreamableHttpTransport(
        url="http://testserver/mcp",
        auth=TEST_API_KEY,
        httpx_client_factory=http_client_factory,
    )

    async with run_asgi_lifespan(protected_http_app):
        async with Client(transport) as client:
            tools = await client.list_tools()
            assert len(tools) == 6

            result = await client.call_tool(
                "run_safe_query",
                {"sql": "SELECT id, subject, notes FROM support_tickets LIMIT 3"},
            )
            assert result.data["status"] == "executed"
            assert result.data["row_count"] == 3
            assert result.data["pii_redaction"]["redacted_fields_count"] >= 3
            joined = " ".join(str(r["notes"]) for r in result.data["rows"])
            assert "[REDACTED_CARD]" in joined
            assert "[REDACTED_SECRET]" in joined
from __future__ import annotations

import json
import os
from typing import Any

from fastmcp import Context, FastMCP
from fastmcp.server.elicitation import AcceptedElicitation
from mcp.types import ElicitRequest, ElicitRequestFormParams, InputRequiredResult
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from dbguard_mcp.adapters.audit import AuditLogger
from dbguard_mcp.adapters.database import DatabaseAdapter
from dbguard_mcp.core.auth import build_auth_verifier
from dbguard_mcp.core.config import Settings, settings
from dbguard_mcp.core.pii import redact_rows
from dbguard_mcp.core.policy import evaluate_read_policy, evaluate_write_policy

MODERN_MCP_PROTOCOL_VERSION = "2026-07-28"


class WriteApproval(BaseModel):
    """Structured human-in-the-loop confirmation schema for MCP Elicitation."""

    approve: bool = Field(
        default=False,
        description="Set to true to authorize executing this validated write query.",
    )
    reviewer_note: str = Field(
        default="",
        description="Optional approval justification stored in the immutable audit log.",
    )


def _build_write_approval_request(prompt_message: str) -> InputRequiredResult:
    """Build a stateless MCP 2026-07-28 InputRequiredResult elicitation form."""
    params = ElicitRequestFormParams(
        message=prompt_message,
        requested_schema={
            "type": "object",
            "properties": {
                "approve": {
                    "type": "boolean",
                    "title": "Approve Write",
                    "description": (
                        "Set to true to authorize executing this validated write query."
                    ),
                    "default": False,
                },
                "reviewer_note": {
                    "type": "string",
                    "title": "Reviewer Note",
                    "description": (
                        "Optional approval justification stored in the immutable audit log."
                    ),
                    "default": "",
                },
            },
            "required": ["approve"],
        },
    )
    return InputRequiredResult(
        result_type="input_required",
        input_requests={
            "write_approval": ElicitRequest(
                method="elicitation/create",
                params=params,
            )
        },
    )


def create_server(
    *,
    db_adapter: DatabaseAdapter | None = None,
    audit_logger: AuditLogger | None = None,
    config: Settings | None = None,
) -> FastMCP:
    """Construct and configure the DBGuard MCP server instance."""
    cfg = config or settings
    adapter = db_adapter or DatabaseAdapter(
        cfg.database_url,
        max_scan_cost=cfg.max_scan_cost,
        query_timeout_seconds=cfg.query_timeout_seconds,
        denied_tables=cfg.denied_table_set,
    )
    audit = audit_logger or AuditLogger(db_path=cfg.audit_db_path)
    auth_verifier = build_auth_verifier(cfg.dbguard_api_key)

    mcp = FastMCP(
        name="DBGuard MCP",
        version="0.1.0",
        auth=auth_verifier,
        instructions=(
            "Policy-enforced database governance gateway. Always inspect schema via "
            "inspect_schema or dbguard://schema before writing SQL, check expensive queries "
            "with explain_query, and use run_safe_query for read-only analytics. Never attempt "
            "to query restricted tables or bypass row limits."
        ),
    )

    # -------------------------------------------------------------------------
    # OPERATIONAL HEALTH PROBE (Unauthenticated for Cloud Run / Render / K8s)
    # -------------------------------------------------------------------------
    @mcp.custom_route("/", methods=["GET"])
    async def root_info(request: Request) -> JSONResponse:
        """Public service metadata card for browsers and API discovery."""
        return JSONResponse(
            {
                "service": "DBGuard MCP",
                "version": "0.1.0",
                "status": "online",
                "description": (
                    "Policy-enforced MCP server for safe SQL execution, EXPLAIN cost "
                    "gating, PII redaction, and human-in-the-loop write approvals."
                ),
                "endpoints": {
                    "health": "/health",
                    "mcp_streamable_http": "/mcp (POST, Bearer token required)",
                },
                "repository": "https://github.com/PATNALAMAHESHCHANDRAMOULI/dbguard-mcp",
            }
        )
    @mcp.custom_route("/health", methods=["GET"])
    async def health_check(request: Request) -> JSONResponse:
        """Readiness probe verifying server status and audit hash-chain integrity."""
        integrity = audit.verify_chain()
        is_healthy = bool(integrity.get("valid", False))
        payload = {
            "status": "healthy" if is_healthy else "degraded",
            "service": "DBGuard MCP",
            "version": "0.1.0",
            "dialect": adapter.dialect,
            "auth_enabled": auth_verifier is not None,
            "audit_chain_valid": is_healthy,
            "audit_entries": integrity.get("checked_entries", 0),
        }
        return JSONResponse(payload, status_code=200 if is_healthy else 503)

    # -------------------------------------------------------------------------
    # 6 PRODUCTION TOOLS
    # -------------------------------------------------------------------------

    @mcp.tool()
    def inspect_schema() -> dict[str, Any]:
        """Inspect tables, columns, data types, indexes, foreign keys, and row counts.

        Restricted tables configured in DENIED_TABLES are automatically hidden from output.
        """
        return adapter.get_schema()

    @mcp.tool()
    def explain_query(
        sql: str,
        max_scan_cost: float | None = None,
    ) -> dict[str, Any]:
        """Validate a read-only SQL query and run EXPLAIN to check planner cost before execution.

        Args:
            sql: Read-only SQL query (SELECT / UNION / INTERSECT / EXCEPT) to analyze.
            max_scan_cost: Optional custom planner cost ceiling overriding MAX_SCAN_COST.
        """
        decision = evaluate_read_policy(
            sql,
            dialect=adapter.dialect,
            max_rows=cfg.max_rows,
            denied_tables=cfg.denied_table_set,
        )
        if not decision.allowed or decision.sanitized_sql is None:
            reason = "; ".join(decision.violations)
            entry = audit.record(
                tool_name="explain_query",
                operation_type="blocked",
                decision="blocked",
                risk_level=decision.risk_level,
                original_sql=sql,
                tables_accessed=decision.tables_accessed,
                reason=reason,
            )
            return {
                "allowed": False,
                "audit_id": entry.id,
                "violations": decision.violations,
                "tables_accessed": decision.tables_accessed,
            }

        explain = adapter.explain_query(
            decision.sanitized_sql,
            max_scan_cost=max_scan_cost,
        )
        entry = audit.record(
            tool_name="explain_query",
            operation_type="read",
            decision="allowed" if explain.within_budget else "blocked",
            risk_level="low" if explain.within_budget else "high",
            original_sql=sql,
            sanitized_sql=decision.sanitized_sql,
            tables_accessed=decision.tables_accessed,
            estimated_cost=explain.estimated_cost,
            reason=None if explain.within_budget else "; ".join(explain.warnings),
        )
        return {
            "allowed": explain.within_budget,
            "audit_id": entry.id,
            "sanitized_sql": decision.sanitized_sql,
            "tables_accessed": decision.tables_accessed,
            "policy_warnings": decision.warnings,
            "explain": explain.model_dump(),
        }

    @mcp.tool()
    def run_safe_query(
        sql: str,
        max_rows: int | None = None,
        bypass_cost_gate: bool = False,
    ) -> dict[str, Any]:
        """Execute a governed read-only SQL query with AST checks, cost gating, and PII masking.

        Args:
            sql: Read-only SQL query to execute.
            max_rows: Optional row cap (clamped to server MAX_ROWS ceiling).
            bypass_cost_gate: Allow queries above MAX_SCAN_COST when explicitly needed.
        """
        effective_limit = (
            min(max(1, max_rows), cfg.max_rows) if max_rows is not None else cfg.max_rows
        )
        decision = evaluate_read_policy(
            sql,
            dialect=adapter.dialect,
            max_rows=effective_limit,
            denied_tables=cfg.denied_table_set,
        )
        if not decision.allowed or decision.sanitized_sql is None:
            reason = "; ".join(decision.violations)
            entry = audit.record(
                tool_name="run_safe_query",
                operation_type="blocked",
                decision="blocked",
                risk_level=decision.risk_level,
                original_sql=sql,
                tables_accessed=decision.tables_accessed,
                reason=reason,
            )
            return {
                "status": "blocked",
                "audit_id": entry.id,
                "risk_level": decision.risk_level,
                "violations": decision.violations,
            }

        explain = adapter.explain_query(decision.sanitized_sql)
        if not explain.within_budget and not bypass_cost_gate:
            reason = (
                f"Query blocked by EXPLAIN cost gate: estimated cost {explain.estimated_cost} "
                f"exceeds ceiling {explain.max_scan_cost}."
            )
            entry = audit.record(
                tool_name="run_safe_query",
                operation_type="blocked",
                decision="blocked",
                risk_level="high",
                original_sql=sql,
                sanitized_sql=decision.sanitized_sql,
                tables_accessed=decision.tables_accessed,
                estimated_cost=explain.estimated_cost,
                reason=reason,
            )
            return {
                "status": "blocked",
                "audit_id": entry.id,
                "risk_level": "high",
                "reason": reason,
                "explain": explain.model_dump(),
            }

        try:
            exec_result = adapter.execute_read(decision.sanitized_sql)
        except Exception as exc:
            entry = audit.record(
                tool_name="run_safe_query",
                operation_type="read",
                decision="failed",
                risk_level="medium",
                original_sql=sql,
                sanitized_sql=decision.sanitized_sql,
                tables_accessed=decision.tables_accessed,
                estimated_cost=explain.estimated_cost,
                reason=str(exc),
            )
            return {
                "status": "error",
                "audit_id": entry.id,
                "error": str(exc),
            }

        redacted = redact_rows(exec_result.rows, enabled=cfg.mask_pii)
        entry = audit.record(
            tool_name="run_safe_query",
            operation_type="read",
            decision="executed",
            risk_level=decision.risk_level,
            original_sql=sql,
            sanitized_sql=decision.sanitized_sql,
            tables_accessed=decision.tables_accessed,
            estimated_cost=explain.estimated_cost,
            row_count=exec_result.row_count,
            redacted_fields_count=redacted.redacted_fields_count,
            duration_ms=exec_result.duration_ms,
        )

        return {
            "status": "executed",
            "audit_id": entry.id,
            "dialect": exec_result.dialect,
            "sanitized_sql": decision.sanitized_sql,
            "columns": exec_result.columns,
            "rows": redacted.rows,
            "row_count": exec_result.row_count,
            "duration_ms": exec_result.duration_ms,
            "estimated_cost": explain.estimated_cost,
            "pii_redaction": {
                "enabled": cfg.mask_pii,
                "redacted_fields_count": redacted.redacted_fields_count,
                "redacted_columns": redacted.redacted_columns,
                "pii_types_detected": redacted.pii_types_detected,
            },
            "warnings": list(dict.fromkeys(decision.warnings + explain.warnings)),
        }

    @mcp.tool()
    async def propose_write_query(
        sql: str,
        justification: str,
        ctx: Context,
    ) -> dict[str, Any] | InputRequiredResult:
        """Propose a scoped DML write (INSERT, UPDATE, DELETE) gated by human MCP Elicitation.

        Supports both MCP 2026-07-28 stateless MRTR elicitation (InputRequiredResult) and
        handshake-era elicitation (ctx.elicit) so any MCP client works seamlessly.

        Args:
            sql: Scoped INSERT, UPDATE, or DELETE statement.
            justification: Business reason for proposing this database mutation.
            ctx: FastMCP request context used to trigger interactive human elicitation.
        """
        decision = evaluate_write_policy(
            sql,
            dialect=adapter.dialect,
            denied_tables=cfg.denied_table_set,
        )
        if not decision.allowed or decision.sanitized_sql is None:
            reason = "; ".join(decision.violations)
            entry = audit.record(
                tool_name="propose_write_query",
                operation_type="blocked",
                decision="blocked",
                risk_level=decision.risk_level,
                original_sql=sql,
                tables_accessed=decision.tables_accessed,
                reason=reason,
            )
            return {
                "status": "blocked",
                "audit_id": entry.id,
                "risk_level": decision.risk_level,
                "violations": decision.violations,
            }

        prompt_message = (
            f"DBGUARD WRITE APPROVAL REQUIRED ({decision.risk_level.upper()} RISK)\n"
            f"Dialect: {adapter.dialect}\n"
            f"Target Tables: {', '.join(decision.tables_accessed) or 'none'}\n"
            f"Justification: {justification}\n"
            f"Validated SQL: {decision.sanitized_sql}\n\n"
            "Approve executing this database mutation?"
        )

        req_ctx = ctx.request_context
        protocol_version = getattr(req_ctx, "protocol_version", None) if req_ctx else None
        is_modern_protocol = bool(
            protocol_version and protocol_version >= MODERN_MCP_PROTOCOL_VERSION
        )

        approved = False
        reviewer_note = ""
        action_name = "decline"

        if is_modern_protocol:
            responses = ctx.input_responses
            if responses is None or "write_approval" not in responses:
                return _build_write_approval_request(prompt_message)

            answer = responses["write_approval"]
            action_name = str(getattr(answer, "action", "decline"))
            if action_name == "accept":
                content = getattr(answer, "content", None) or {}
                if isinstance(content, dict):
                    approved = bool(content.get("approve", False))
                    reviewer_note = str(content.get("reviewer_note", "")).strip()
        else:
            elicit_result = await ctx.elicit(
                message=prompt_message,
                response_type=WriteApproval,
            )
            action_name = str(getattr(elicit_result, "action", "decline"))
            if isinstance(elicit_result, AcceptedElicitation):
                approval_data = elicit_result.data
                approved = bool(getattr(approval_data, "approve", False))
                reviewer_note = str(getattr(approval_data, "reviewer_note", "")).strip()

        if not approved:
            rejection_reason = (
                f"Human operator declined write ({action_name}). "
                f"Justification: {justification}"
            )
            if reviewer_note:
                rejection_reason += f" | Reviewer note: {reviewer_note}"
            entry = audit.record(
                tool_name="propose_write_query",
                operation_type="write",
                decision="rejected_by_human",
                risk_level=decision.risk_level,
                original_sql=sql,
                sanitized_sql=decision.sanitized_sql,
                tables_accessed=decision.tables_accessed,
                reason=rejection_reason,
            )
            return {
                "status": "rejected_by_human",
                "audit_id": entry.id,
                "sanitized_sql": decision.sanitized_sql,
                "reason": rejection_reason,
            }

        try:
            write_res = adapter.execute_write(decision.sanitized_sql)
        except Exception as exc:
            entry = audit.record(
                tool_name="propose_write_query",
                operation_type="write",
                decision="failed",
                risk_level=decision.risk_level,
                original_sql=sql,
                sanitized_sql=decision.sanitized_sql,
                tables_accessed=decision.tables_accessed,
                reason=str(exc),
            )
            return {
                "status": "error",
                "audit_id": entry.id,
                "error": str(exc),
            }

        audit_note = f"Approved by human operator. Justification: {justification}"
        if reviewer_note:
            audit_note += f" | Reviewer note: {reviewer_note}"

        entry = audit.record(
            tool_name="propose_write_query",
            operation_type="write",
            decision="executed",
            risk_level=decision.risk_level,
            original_sql=sql,
            sanitized_sql=decision.sanitized_sql,
            tables_accessed=decision.tables_accessed,
            row_count=write_res.affected_rows,
            duration_ms=write_res.duration_ms,
            reason=audit_note,
            actor="human-approved-agent",
        )
        return {
            "status": "executed",
            "audit_id": entry.id,
            "dialect": write_res.dialect,
            "sanitized_sql": decision.sanitized_sql,
            "affected_rows": write_res.affected_rows,
            "duration_ms": write_res.duration_ms,
            "reviewer_note": reviewer_note,
        }

    @mcp.tool()
    def verify_audit_integrity() -> dict[str, Any]:
        """Verify the SHA-256 cryptographic hash chain and return governance summary metrics."""
        return audit.get_summary()

    @mcp.tool()
    def preview_pii_redaction(sample_rows: list[dict[str, Any]]) -> dict[str, Any]:
        """Dry-run the deterministic PII redaction engine on sample records.

        Args:
            sample_rows: List of JSON row objects to test against column and inline PII rules.
        """
        result = redact_rows(sample_rows, enabled=True)
        return result.model_dump()

    # -------------------------------------------------------------------------
    # 3 MCP RESOURCES (2 Static + 1 Parameterized URI Template)
    # -------------------------------------------------------------------------

    @mcp.resource("dbguard://schema", mime_type="application/json")
    def schema_resource() -> str:
        """Live database schema catalog excluding restricted tables."""
        return json.dumps(adapter.get_schema(), indent=2)

    @mcp.resource("dbguard://policy", mime_type="application/json")
    def policy_resource() -> str:
        """Active SQL governance policy thresholds and redaction settings."""
        policy_doc = {
            "dialect": adapter.dialect,
            "read_only_mode": cfg.read_only_mode,
            "max_rows": cfg.max_rows,
            "max_scan_cost": cfg.max_scan_cost,
            "query_timeout_seconds": cfg.query_timeout_seconds,
            "mask_pii": cfg.mask_pii,
            "denied_tables": sorted(cfg.denied_table_set),
            "auth_enabled": auth_verifier is not None,
            "write_approval_mechanism": (
                "Dual-era MCP Elicitation (2026-07-28 InputRequiredResult + legacy ctx.elicit)"
            ),
            "audit_tamper_protection": (
                "SQLite BEFORE UPDATE/DELETE triggers + SHA-256 hash chain"
            ),
        }
        return json.dumps(policy_doc, indent=2)

    @mcp.resource("dbguard://audit/{limit}", mime_type="application/json")
    def recent_audit_resource(limit: int = 20) -> str:
        """Most recent immutable governance audit entries plus hash-chain verification."""
        payload = {
            "integrity": audit.verify_chain(),
            "entries": audit.get_recent(limit=limit),
        }
        return json.dumps(payload, indent=2)

    # -------------------------------------------------------------------------
    # 3 MCP PROMPTS (Reusable Structured Agent Workflows)
    # -------------------------------------------------------------------------

    @mcp.prompt()
    def safe_analytics_query(question: str) -> str:
        """Guide the agent to answer a business analytics question safely using DBGuard tools.

        Args:
            question: Natural-language analytics question to answer from the database.
        """
        return (
            "You are querying a governed production database via DBGuard MCP.\n"
            f"Business question: {question}\n\n"
            "Follow these exact steps:\n"
            "1. Call `inspect_schema` (or read `dbguard://schema`) to verify exact table and "
            "column names.\n"
            "2. Write a minimal SELECT query using explicit column names (avoid SELECT *) and "
            "an appropriate LIMIT.\n"
            "3. Call `explain_query` first to confirm the query passes the EXPLAIN cost gate.\n"
            "4. Call `run_safe_query` to retrieve masked results and summarize the findings "
            "clearly without attempting to guess redacted PII values."
        )

    @mcp.prompt()
    def optimize_slow_query(sql: str) -> str:
        """Diagnose full-table scans and recommend index or query optimizations.

        Args:
            sql: Slow or high-cost SQL SELECT query to analyze.
        """
        return (
            "Analyze the following SQL query for execution cost and index usage using DBGuard:\n"
            f"```sql\n{sql}\n```\n\n"
            "Steps:\n"
            "1. Call `explain_query` on the SQL statement and inspect `plan_lines`, "
            "`estimated_cost`, and `full_table_scan`.\n"
            "2. Call `inspect_schema` to review existing indexes on the referenced tables.\n"
            "3. Recommend concrete index definitions (CREATE INDEX ...) or query rewrites to "
            "eliminate full table scans and reduce planner cost."
        )

    @mcp.prompt()
    def governance_security_audit() -> str:
        """Generate a compliance and security posture report from the immutable audit trail."""
        return (
            "Perform a DBGuard MCP security and compliance audit:\n"
            "1. Call `verify_audit_integrity` to confirm the SHA-256 hash chain has no "
            "tampering.\n"
            "2. Read `dbguard://audit/25` and `dbguard://policy`.\n"
            "3. Summarize executed queries, blocked policy or injection attempts, "
            "human-reviewed writes, and total PII fields masked, highlighting repeated "
            "blocked patterns."
        )

    return mcp


mcp = create_server()


def main() -> None:
    """CLI entrypoint for launching DBGuard MCP over STDIO or Streamable HTTP."""
    if settings.mcp_transport == "http":
        port = int(os.environ.get("PORT", str(settings.mcp_port)))
        mcp.run(
            transport="http",
            host=settings.mcp_host,
            port=port,
            path="/mcp",
            stateless_http=True,
        )
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
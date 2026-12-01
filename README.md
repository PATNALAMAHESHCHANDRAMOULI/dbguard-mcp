# DBGuard MCP

[![DBGuard MCP CI](https://github.com/PATNALAMAHESHCHANDRAMOULI/dbguard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/PATNALAMAHESHCHANDRAMOULI/dbguard-mcp/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)
![FastMCP 4](https://img.shields.io/badge/FastMCP-4.2.6-009688.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)

**Policy-enforced Model Context Protocol (MCP) server for safe AI database access.**  
DBGuard MCP sits between LLM agents (VS Code Copilot, Kiro, Claude Desktop, Cursor) and SQLite/PostgreSQL databases—blocking destructive queries via SQL AST inspection, preventing full-table scans with an `EXPLAIN` cost gate, masking PII before rows enter the model context, gating writes behind human-in-the-loop MCP Elicitation, and logging every action to a SHA-256 hash-chained audit trail.

---

## Architecture

```mermaid
flowchart LR
    Agent["MCP Client\n(VS Code / Kiro / Claude)"] -->|STDIO or Streamable HTTP + Bearer Auth| Server["FastMCP 4 Server\n(6 Tools · 3 Resources · 3 Prompts)"]
    Server --> Policy["SQL AST Policy Engine\n(sqlglot)"]
    Policy -->|Blocked: DDL / Stacked / Denied Tables| Audit["Tamper-Evident Audit Log\n(SQLite Triggers + SHA-256 Chain)"]
    Policy -->|Sanitized SQL + Enforced LIMIT| Cost["EXPLAIN Cost Gate"]
    Cost -->|Within Budget| DB["Dual DB Adapter\n(SQLite Read-Only URI / PostgreSQL)"]
    DB --> PII["Deterministic PII Redactor\n(Column + Luhn Regex Rules)"]
    PII -->|Masked Rows| Agent
    PII --> Audit
    Server -->|DML Write| Elicit["Human Approval\n(Dual-Era MCP Elicitation)"]
    Elicit -->|Approved| DB
```

---

## Key Production Capabilities

* **AST-Level SQL Policy Engine (`sqlglot`):** Parses every query into an Abstract Syntax Tree to block stacked queries, writable CTEs, `SELECT INTO`, `exp.Command` fallbacks (`PRAGMA`, `VACUUM`, `ATTACH`), dangerous system functions (`pg_read_file`, `pg_sleep`), restricted tables (`api_keys`, `pg_shadow`), and unbounded writes (`UPDATE`/`DELETE` without `WHERE` or with tautologies like `1=1`). Automatically injects or clamps `LIMIT`.
* **`EXPLAIN` Query Cost Gate:** Evaluates execution plans before running queries, flagging full table scans and blocking queries whose planner cost exceeds `MAX_SCAN_COST`.
* **Deterministic Two-Layer PII Redaction:** Masks sensitive columns (`password_hash`, `email`, `phone`) and inline PII inside free-text notes (emails, SSNs, Indian PAN/Aadhaar, API keys, and Luhn-validated credit card numbers while preserving non-card order IDs).
* **Dual-Era Human Elicitation for Writes:** Supports both MCP `2026-07-28` stateless multi-round-trip elicitation (`InputRequiredResult`) and handshake-era `ctx.elicit()` so any MCP client prompts a human operator before executing `INSERT`, `UPDATE`, or `DELETE`.
* **Tamper-Evident Audit Trail:** Records every allowed, blocked, and human-reviewed query in SQLite protected by `BEFORE UPDATE` / `BEFORE DELETE` abort triggers and a cryptographic SHA-256 hash chain (`verify_audit_integrity`).
* **Dual Transport & Remote Security:** Runs locally over `STDIO` or remotely over stateless Streamable HTTP (`/mcp`) protected by constant-time `hmac.compare_digest` Bearer token verification, plus an unauthenticated `/health` readiness endpoint.

---

## MCP Surface Area

### Tools (6)
| Tool | Purpose |
|---|---|
| `inspect_schema` | Lists tables, columns, types, indexes, foreign keys, and row counts while hiding `DENIED_TABLES`. |
| `explain_query` | Validates SQL via AST policy and runs `EXPLAIN` to report planner cost and full-table scan warnings. |
| `run_safe_query` | Executes read-only queries with automatic `LIMIT` clamping, cost gating, driver-level read-only isolation, and PII masking. |
| `propose_write_query` | Validates scoped DML (`INSERT`/`UPDATE`/`DELETE`) and triggers interactive human MCP Elicitation before execution. |
| `verify_audit_integrity` | Recomputes the full SHA-256 hash chain and returns governance metrics (executed, blocked, PII fields masked). |
| `preview_pii_redaction` | Dry-runs the redaction engine against sample JSON records. |

### Resources (3)
* `dbguard://schema` — Live database schema catalog excluding restricted tables.
* `dbguard://policy` — Active governance thresholds (`MAX_ROWS`, `MAX_SCAN_COST`, `MASK_PII`, `DENIED_TABLES`).
* `dbguard://audit/{limit}` — Parameterized resource returning recent audit entries and live hash-chain verification.

### Prompts (3)
* `safe_analytics_query` — Guides the agent through schema inspection, `EXPLAIN` cost verification, and masked query execution.
* `optimize_slow_query` — Diagnoses full-table scans and recommends concrete index definitions.
* `governance_security_audit` — Audits hash-chain integrity, blocked injection attempts, and PII redaction telemetry.

---

## Quickstart (Local STDIO)

```bash
git clone [https://github.com/PATNALAMAHESHCHANDRAMOULI/dbguard-mcp.git](https://github.com/PATNALAMAHESHCHANDRAMOULI/dbguard-mcp.git)
cd dbguard-mcp
uv sync
uv run python scripts/seed_demo_db.py
uv run pytest -v
```

### Connect to VS Code (`.vscode/mcp.json`)
```json
{
  "servers": {
    "dbguard-mcp": {
      "type": "stdio",
      "command": "uv",
      "args": ["--directory", "/absolute/path/to/dbguard-mcp", "run", "dbguard-mcp"]
    }
  }
}
```

### Connect to Kiro (`.kiro/settings/mcp.json`) or Claude Desktop
```json
{
  "mcpServers": {
    "dbguard-mcp": {
      "command": "uv",
      "args": ["--directory", "/absolute/path/to/dbguard-mcp", "run", "dbguard-mcp"]
    }
  }
}
```

---

## Remote HTTP Deployment (Docker / Render / PostgreSQL)

```bash
docker build -t dbguard-mcp .
docker run -p 8000:8000 \
  -e DBGUARD_API_KEY="replace-with-strong-secret" \
  -e DATABASE_URL="sqlite:///data/demo_saas.db" \
  dbguard-mcp
```

* Health check: `GET /health`
* MCP Streamable HTTP endpoint: `POST /mcp` with header `Authorization: Bearer <DBGUARD_API_KEY>`
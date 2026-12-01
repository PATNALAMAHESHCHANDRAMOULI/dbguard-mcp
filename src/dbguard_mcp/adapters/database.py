from __future__ import annotations

import datetime as dt
import decimal
import json
import math
import re
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from dbguard_mcp.core.config import settings

SQLITE_PLAN_TABLE_RE = re.compile(
    r"\b(SCAN|SEARCH)\s+(?:TABLE\s+)?([A-Za-z_][A-Za-z0-9_]*)",
    re.IGNORECASE,
)


class ExplainResult(BaseModel):
    """Structured query planner output and cost gate evaluation."""

    dialect: str
    estimated_cost: float
    estimated_rows: int
    full_table_scan: bool
    within_budget: bool
    max_scan_cost: float
    plan_lines: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class QueryExecutionResult(BaseModel):
    """Sanitized result payload from a read-only SQL execution."""

    columns: list[str]
    rows: list[dict[str, Any]]
    row_count: int
    duration_ms: float
    dialect: str


class WriteExecutionResult(BaseModel):
    """Result payload from a human-approved write execution."""

    affected_rows: int
    duration_ms: float
    dialect: str


def _serialize_value(value: Any) -> Any:
    """Convert database driver types into JSON-safe primitives."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, decimal.Decimal):
        return float(value)
    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<binary:{len(value)} bytes>"
    return str(value)


def _pg_plan_has_seq_scan(node: dict[str, Any]) -> bool:
    if node.get("Node Type") == "Seq Scan":
        return True
    for child in node.get("Plans", []):
        if isinstance(child, dict) and _pg_plan_has_seq_scan(child):
            return True
    return False


class DatabaseAdapter:
    """Unified SQLite and PostgreSQL adapter with EXPLAIN cost gating and read-only safety."""

    def __init__(
        self,
        database_url: str | None = None,
        *,
        max_scan_cost: float | None = None,
        query_timeout_seconds: int | None = None,
        denied_tables: set[str] | None = None,
    ) -> None:
        self._database_url = database_url or settings.database_url
        self._max_scan_cost = (
            max_scan_cost if max_scan_cost is not None else settings.max_scan_cost
        )
        self._timeout_seconds = (
            query_timeout_seconds
            if query_timeout_seconds is not None
            else settings.query_timeout_seconds
        )
        self._denied_tables = (
            {t.lower() for t in denied_tables}
            if denied_tables is not None
            else settings.denied_table_set
        )

    @property
    def is_postgres(self) -> bool:
        return self._database_url.startswith(("postgresql://", "postgres://"))

    @property
    def dialect(self) -> str:
        return "postgres" if self.is_postgres else "sqlite"

    @property
    def sqlite_path(self) -> Path:
        return Path(self._database_url.removeprefix("sqlite:///"))

    def _connect_sqlite(self, *, read_only: bool) -> sqlite3.Connection:
        db_path = self.sqlite_path
        if read_only:
            if not db_path.exists():
                raise FileNotFoundError(
                    f"SQLite database not found at '{db_path}'. "
                    "Run 'uv run python scripts/seed_demo_db.py' first."
                )
            uri = f"{db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=float(self._timeout_seconds))
        else:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(db_path, timeout=float(self._timeout_seconds))

        conn.row_factory = sqlite3.Row
        deadline = time.monotonic() + self._timeout_seconds

        def _timeout_guard() -> int:
            return 1 if time.monotonic() > deadline else 0

        conn.set_progress_handler(_timeout_guard, 10_000)
        return conn

    def _connect_postgres(self) -> Any:
        import psycopg

        return psycopg.connect(
            self._database_url,
            connect_timeout=self._timeout_seconds,
        )

    def _sqlite_table_row_counts(self, conn: sqlite3.Connection) -> dict[str, int]:
        rows = conn.execute(
            """
            SELECT name FROM sqlite_master
            WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
            """
        ).fetchall()
        counts: dict[str, int] = {}
        for row in rows:
            name = str(row["name"])
            quoted = name.replace('"', '""')
            count_row = conn.execute(f'SELECT COUNT(*) AS cnt FROM "{quoted}"').fetchone()
            counts[name.lower()] = int(count_row["cnt"]) if count_row is not None else 0
        return counts

    def get_schema(self) -> dict[str, Any]:
        """Introspect database tables, columns, indexes, and row counts (hiding denied tables)."""
        if self.is_postgres:
            return self._get_postgres_schema()
        return self._get_sqlite_schema()

    def _get_sqlite_schema(self) -> dict[str, Any]:
        conn = self._connect_sqlite(read_only=True)
        try:
            table_rows = conn.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                ORDER BY name
                """
            ).fetchall()

            tables: list[dict[str, Any]] = []
            hidden_count = 0

            for trow in table_rows:
                table_name = str(trow["name"])
                if table_name.lower() in self._denied_tables:
                    hidden_count += 1
                    continue

                quoted = table_name.replace('"', '""')
                col_rows = conn.execute(f'PRAGMA table_info("{quoted}")').fetchall()
                idx_rows = conn.execute(f'PRAGMA index_list("{quoted}")').fetchall()
                fk_rows = conn.execute(f'PRAGMA foreign_key_list("{quoted}")').fetchall()
                cnt_row = conn.execute(f'SELECT COUNT(*) AS cnt FROM "{quoted}"').fetchone()

                columns = [
                    {
                        "name": str(c["name"]),
                        "type": str(c["type"] or "TEXT"),
                        "nullable": not bool(c["notnull"]),
                        "primary_key": bool(c["pk"]),
                    }
                    for c in col_rows
                ]
                indexes = [
                    {"name": str(i["name"]), "unique": bool(i["unique"])}
                    for i in idx_rows
                ]
                foreign_keys = [
                    {
                        "column": str(fk["from"]),
                        "references_table": str(fk["table"]),
                        "references_column": str(fk["to"]),
                    }
                    for fk in fk_rows
                ]

                tables.append(
                    {
                        "table": table_name,
                        "row_count": int(cnt_row["cnt"]) if cnt_row is not None else 0,
                        "columns": columns,
                        "indexes": indexes,
                        "foreign_keys": foreign_keys,
                    }
                )

            return {
                "dialect": "sqlite",
                "table_count": len(tables),
                "hidden_denied_tables_count": hidden_count,
                "tables": tables,
            }
        finally:
            conn.close()

    def _get_postgres_schema(self) -> dict[str, Any]:
        from psycopg.rows import dict_row

        with self._connect_postgres() as conn, conn.cursor(row_factory=dict_row) as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = {self._timeout_seconds * 1000}")
            cur.execute(
                """
                SELECT table_name, column_name, data_type, is_nullable
                FROM information_schema.columns
                WHERE table_schema = 'public'
                ORDER BY table_name, ordinal_position
                """
            )
            col_rows = cur.fetchall()

            cur.execute(
                """
                SELECT tablename, indexname
                FROM pg_indexes
                WHERE schemaname = 'public'
                ORDER BY tablename, indexname
                """
            )
            idx_rows = cur.fetchall()

            cur.execute(
                """
                SELECT relname AS table_name, COALESCE(n_live_tup, 0) AS row_count
                FROM pg_stat_user_tables
                WHERE schemaname = 'public'
                """
            )
            stat_rows = cur.fetchall()

        row_counts = {str(r["table_name"]): int(r["row_count"]) for r in stat_rows}
        indexes_by_table: dict[str, list[dict[str, Any]]] = {}
        for r in idx_rows:
            indexes_by_table.setdefault(str(r["tablename"]), []).append(
                {"name": str(r["indexname"])}
            )

        grouped: dict[str, list[dict[str, Any]]] = {}
        hidden_tables: set[str] = set()
        for r in col_rows:
            tname = str(r["table_name"])
            if tname.lower() in self._denied_tables:
                hidden_tables.add(tname.lower())
                continue
            grouped.setdefault(tname, []).append(
                {
                    "name": str(r["column_name"]),
                    "type": str(r["data_type"]),
                    "nullable": str(r["is_nullable"]).upper() == "YES",
                }
            )

        tables = [
            {
                "table": tname,
                "row_count": row_counts.get(tname, 0),
                "columns": cols,
                "indexes": indexes_by_table.get(tname, []),
            }
            for tname, cols in grouped.items()
        ]
        return {
            "dialect": "postgres",
            "table_count": len(tables),
            "hidden_denied_tables_count": len(hidden_tables),
            "tables": tables,
        }

    def explain_query(
        self,
        sanitized_sql: str,
        *,
        max_scan_cost: float | None = None,
    ) -> ExplainResult:
        """Run EXPLAIN and evaluate whether the query plan stays within the cost gate."""
        budget = max_scan_cost if max_scan_cost is not None else self._max_scan_cost
        if self.is_postgres:
            return self._explain_postgres(sanitized_sql, budget)
        return self._explain_sqlite(sanitized_sql, budget)

    def _explain_sqlite(self, sanitized_sql: str, budget: float) -> ExplainResult:
        conn = self._connect_sqlite(read_only=True)
        try:
            row_counts = self._sqlite_table_row_counts(conn)
            plan_rows = conn.execute(f"EXPLAIN QUERY PLAN {sanitized_sql}").fetchall()

            plan_lines: list[str] = []
            warnings: list[str] = []
            estimated_cost = 0.0
            estimated_rows = 0
            full_table_scan = False

            for row in plan_rows:
                detail = str(row["detail"])
                plan_lines.append(detail)
                upper_detail = detail.upper()

                if "TEMP B-TREE" in upper_detail:
                    estimated_cost += 25.0
                    warnings.append("Query requires a temporary B-Tree sort/group operation.")

                match = SQLITE_PLAN_TABLE_RE.search(detail)
                if match:
                    op = match.group(1).upper()
                    tbl = match.group(2).lower()
                    if tbl in row_counts:
                        rows = row_counts[tbl]
                        if op == "SCAN":
                            full_table_scan = True
                            estimated_cost += max(10.0, rows * 1.5)
                            estimated_rows += rows
                            warnings.append(
                                f"Full table SCAN detected on '{tbl}' (~{rows} rows)."
                            )
                        else:
                            estimated_cost += max(1.0, math.log2(rows + 2) * 2.0)
                            estimated_rows += max(1, int(rows * 0.1))

            if estimated_cost == 0.0:
                estimated_cost = 1.0

            estimated_cost = round(estimated_cost, 2)
            within_budget = estimated_cost <= budget
            if not within_budget:
                warnings.append(
                    f"Estimated cost {estimated_cost} exceeds cost gate ceiling {budget}."
                )

            return ExplainResult(
                dialect="sqlite",
                estimated_cost=estimated_cost,
                estimated_rows=estimated_rows,
                full_table_scan=full_table_scan,
                within_budget=within_budget,
                max_scan_cost=budget,
                plan_lines=plan_lines,
                warnings=list(dict.fromkeys(warnings)),
            )
        finally:
            conn.close()

    def _explain_postgres(self, sanitized_sql: str, budget: float) -> ExplainResult:
        with self._connect_postgres() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = {self._timeout_seconds * 1000}")
            cur.execute(f"EXPLAIN (FORMAT JSON) {sanitized_sql}")
            raw = cur.fetchone()

        plan_payload = raw[0] if raw is not None else []
        if isinstance(plan_payload, str):
            plan_payload = json.loads(plan_payload)

        top_plan = plan_payload[0]["Plan"] if plan_payload else {}
        estimated_cost = round(float(top_plan.get("Total Cost", 0.0)), 2)
        estimated_rows = int(top_plan.get("Plan Rows", 0))
        full_table_scan = _pg_plan_has_seq_scan(top_plan)
        within_budget = estimated_cost <= budget

        warnings: list[str] = []
        if full_table_scan:
            warnings.append("PostgreSQL planner selected a Seq Scan (full table scan).")
        if not within_budget:
            warnings.append(
                f"PostgreSQL planner cost {estimated_cost} exceeds ceiling {budget}."
            )

        plan_lines = [
            f"Node={top_plan.get('Node Type', 'Unknown')} "
            f"TotalCost={estimated_cost} PlanRows={estimated_rows}"
        ]
        return ExplainResult(
            dialect="postgres",
            estimated_cost=estimated_cost,
            estimated_rows=estimated_rows,
            full_table_scan=full_table_scan,
            within_budget=within_budget,
            max_scan_cost=budget,
            plan_lines=plan_lines,
            warnings=warnings,
        )

    def execute_read(self, sanitized_sql: str) -> QueryExecutionResult:
        """Execute a validated read-only SQL query using driver-level read-only isolation."""
        started = time.perf_counter()
        if self.is_postgres:
            from psycopg.rows import dict_row

            with self._connect_postgres() as conn, conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SET TRANSACTION READ ONLY")
                cur.execute(f"SET LOCAL statement_timeout = {self._timeout_seconds * 1000}")
                cur.execute(sanitized_sql)
                fetched = cur.fetchall()
                columns = [desc.name for desc in cur.description] if cur.description else []
            rows = [{k: _serialize_value(v) for k, v in r.items()} for r in fetched]
        else:
            conn = self._connect_sqlite(read_only=True)
            try:
                cur = conn.execute(sanitized_sql)
                columns = [desc[0] for desc in cur.description] if cur.description else []
                fetched_rows = cur.fetchall()
                rows = [
                    {col: _serialize_value(row[col]) for col in columns}
                    for row in fetched_rows
                ]
            finally:
                conn.close()

        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return QueryExecutionResult(
            columns=columns,
            rows=rows,
            row_count=len(rows),
            duration_ms=duration_ms,
            dialect=self.dialect,
        )

    def execute_write(self, sanitized_sql: str) -> WriteExecutionResult:
        """Execute a policy-validated, human-approved DML statement inside a transaction."""
        started = time.perf_counter()
        if self.is_postgres:
            with self._connect_postgres() as conn, conn.cursor() as cur:
                cur.execute(f"SET LOCAL statement_timeout = {self._timeout_seconds * 1000}")
                cur.execute(sanitized_sql)
                affected = cur.rowcount if cur.rowcount is not None else 0
                conn.commit()
        else:
            conn = self._connect_sqlite(read_only=False)
            try:
                with conn:
                    cur = conn.execute(sanitized_sql)
                    affected = cur.rowcount if cur.rowcount is not None else 0
            finally:
                conn.close()

        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return WriteExecutionResult(
            affected_rows=max(0, int(affected)),
            duration_ms=duration_ms,
            dialect=self.dialect,
        )
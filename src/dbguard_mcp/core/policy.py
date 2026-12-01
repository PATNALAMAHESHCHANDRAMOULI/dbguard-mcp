from __future__ import annotations

from typing import Any, Literal

import sqlglot
from pydantic import BaseModel, Field
from sqlglot import exp
from sqlglot.errors import ParseError

from dbguard_mcp.core.config import settings

RiskLevel = Literal["low", "medium", "high", "critical"]
OperationType = Literal["read", "write", "blocked"]


def _resolve_exp_types(names: tuple[str, ...]) -> tuple[type[Any], ...]:
    """Resolve sqlglot expression classes safely across library versions."""
    resolved: list[type[Any]] = []
    for name in names:
        cls = getattr(exp, name, None)
        if isinstance(cls, type):
            resolved.append(cls)
    return tuple(resolved)


ALLOWED_READ_ROOTS: tuple[type[Any], ...] = _resolve_exp_types(
    ("Select", "Union", "Intersect", "Except")
)

ALLOWED_WRITE_ROOTS: tuple[type[Any], ...] = _resolve_exp_types(
    ("Insert", "Update", "Delete")
)

# SQLGlot falls back to exp.Command for unparsed dialect statements (e.g. VACUUM/REINDEX).
# Blocking exp.Command and all write/DDL nodes across the entire AST prevents bypasses.
FORBIDDEN_READ_NODES: tuple[type[Any], ...] = _resolve_exp_types(
    (
        "Insert",
        "Update",
        "Delete",
        "Merge",
        "Drop",
        "Alter",
        "Create",
        "TruncateTable",
        "Truncate",
        "Into",
        "Command",
        "Pragma",
        "Attach",
        "Detach",
        "Copy",
        "Grant",
        "Revoke",
        "Transaction",
        "Commit",
        "Rollback",
        "Set",
        "LoadData",
        "Analyze",
        "Vacuum",
    )
)

# Even for human-approved writes, DDL and admin commands are strictly forbidden.
FORBIDDEN_WRITE_NODES: tuple[type[Any], ...] = _resolve_exp_types(
    (
        "Drop",
        "Alter",
        "Create",
        "TruncateTable",
        "Truncate",
        "Merge",
        "Command",
        "Pragma",
        "Attach",
        "Detach",
        "Copy",
        "Grant",
        "Revoke",
        "Transaction",
        "Commit",
        "Rollback",
        "Set",
        "LoadData",
        "Vacuum",
    )
)

DANGEROUS_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_stat_file",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_sleep",
        "lo_import",
        "lo_export",
        "lo_unlink",
        "load_extension",
        "dblink",
        "dblink_exec",
        "sleep",
        "benchmark",
        "load_file",
    }
)

PROTECTED_SYSTEM_TABLES: frozenset[str] = frozenset(
    {
        "pg_shadow",
        "pg_authid",
        "pg_roles",
        "pg_user",
        "pg_hba_file_rules",
        "sqlite_master",
        "sqlite_schema",
    }
)

PROTECTED_SCHEMAS: frozenset[str] = frozenset(
    {
        "pg_catalog",
        "information_schema",
    }
)


class PolicyDecision(BaseModel):
    """Structured governance decision produced by the SQL AST policy engine."""

    allowed: bool
    operation_type: OperationType
    risk_level: RiskLevel
    original_sql: str
    sanitized_sql: str | None = None
    tables_accessed: list[str] = Field(default_factory=list)
    violations: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    limit_enforced: int | None = None


def _parse_single_statement(sql: str, dialect: str) -> tuple[Any | None, list[str]]:
    cleaned = sql.strip()
    if not cleaned:
        return None, ["Empty SQL query."]

    try:
        parsed = sqlglot.parse(cleaned, read=dialect)
    except ParseError as exc:
        return None, [f"SQL syntax error: {exc}"]

    statements = [stmt for stmt in parsed if stmt is not None]
    if not statements:
        return None, ["No executable SQL statement found."]
    if len(statements) > 1:
        return None, ["Multi-statement (stacked) SQL queries are forbidden."]

    return statements[0], []


def _extract_tables_and_check_access(
    stmt: Any,
    denied_tables: set[str],
) -> tuple[list[str], list[str]]:
    cte_names = {
        cte.alias_or_name.lower()
        for cte in stmt.find_all(exp.CTE)
        if getattr(cte, "alias_or_name", None)
    }
    all_denied = denied_tables | PROTECTED_SYSTEM_TABLES

    tables_accessed: list[str] = []
    violations: list[str] = []

    for tbl in stmt.find_all(exp.Table):
        tbl_name = (tbl.name or "").lower()
        schema_name = (tbl.db or "").lower()

        if not tbl_name:
            continue
        if tbl_name in cte_names and not schema_name:
            continue

        qualified = f"{schema_name}.{tbl_name}" if schema_name else tbl_name
        if qualified not in tables_accessed:
            tables_accessed.append(qualified)

        if schema_name in PROTECTED_SCHEMAS:
            violations.append(f"Access to system schema '{schema_name}' is forbidden.")
        if tbl_name in all_denied or qualified in all_denied:
            violations.append(f"Access to restricted table '{qualified}' is forbidden.")

    return tables_accessed, violations


def _find_dangerous_functions(stmt: Any) -> list[str]:
    violations: list[str] = []
    for node in stmt.walk():
        if isinstance(node, exp.Anonymous):
            fn_name = (node.name or "").lower()
        elif isinstance(node, exp.Func):
            sql_name = node.sql_name() if hasattr(node, "sql_name") else node.name
            fn_name = (sql_name or "").lower()
        else:
            continue

        if fn_name in DANGEROUS_FUNCTIONS:
            violations.append(f"Execution of dangerous function '{fn_name}()' is forbidden.")
    return violations


def _is_tautology(condition: Any) -> bool:
    """Detect always-true predicates such as WHERE 1=1, WHERE TRUE, or WHERE id=1 OR 1=1."""
    if condition is None:
        return True

    while isinstance(condition, exp.Paren):
        condition = condition.this

    if isinstance(condition, exp.Boolean):
        return bool(condition.this)

    if isinstance(condition, exp.Literal) and condition.is_int:
        return int(condition.this) != 0

    if isinstance(condition, exp.EQ):
        return bool(condition.left == condition.right)

    if isinstance(condition, exp.Or):
        return _is_tautology(condition.left) or _is_tautology(condition.right)

    return False


def evaluate_read_policy(
    sql: str,
    *,
    dialect: str = "sqlite",
    max_rows: int | None = None,
    denied_tables: set[str] | None = None,
) -> PolicyDecision:
    """Validate and sanitize a read-only SQL query using AST inspection."""
    effective_max_rows = max_rows if max_rows is not None else settings.max_rows
    effective_denied = (
        {t.lower() for t in denied_tables}
        if denied_tables is not None
        else settings.denied_table_set
    )

    stmt, parse_errors = _parse_single_statement(sql, dialect)
    if parse_errors or stmt is None:
        return PolicyDecision(
            allowed=False,
            operation_type="blocked",
            risk_level="critical",
            original_sql=sql,
            violations=parse_errors,
        )

    violations: list[str] = []
    warnings: list[str] = []

    if not isinstance(stmt, ALLOWED_READ_ROOTS):
        violations.append(
            f"Statement type '{type(stmt).__name__}' is not allowed in read-only mode. "
            "Only SELECT / UNION / INTERSECT / EXCEPT queries are permitted."
        )

    for node in stmt.walk():
        if isinstance(node, FORBIDDEN_READ_NODES):
            violations.append(
                f"Forbidden SQL operation '{type(node).__name__}' detected inside query AST."
            )

    violations.extend(_find_dangerous_functions(stmt))
    tables_accessed, table_violations = _extract_tables_and_check_access(stmt, effective_denied)
    violations.extend(table_violations)

    if violations:
        return PolicyDecision(
            allowed=False,
            operation_type="blocked",
            risk_level="critical",
            original_sql=sql,
            tables_accessed=tables_accessed,
            violations=list(dict.fromkeys(violations)),
        )

    if isinstance(stmt, exp.Select) and any(
        isinstance(proj, exp.Star) for proj in stmt.expressions
    ):
        warnings.append(
            "Avoid SELECT *; select explicit columns to minimize exposure and token cost."
        )

    # Enforce deterministic row ceiling via AST LIMIT injection/clamping.
    limit_node = stmt.args.get("limit")
    limit_enforced: int
    if limit_node is None:
        stmt = stmt.limit(effective_max_rows)
        limit_enforced = effective_max_rows
        warnings.append(
            f"No LIMIT clause found; automatically enforced LIMIT {effective_max_rows}."
        )
    else:
        limit_expr = limit_node.expression
        if isinstance(limit_expr, exp.Literal) and limit_expr.is_int:
            requested_limit = int(limit_expr.this)
            if requested_limit <= 0:
                return PolicyDecision(
                    allowed=False,
                    operation_type="blocked",
                    risk_level="medium",
                    original_sql=sql,
                    tables_accessed=tables_accessed,
                    violations=["LIMIT must be a positive integer."],
                )
            if requested_limit > effective_max_rows:
                stmt = stmt.limit(effective_max_rows)
                limit_enforced = effective_max_rows
                warnings.append(
                    f"Requested LIMIT {requested_limit} exceeded ceiling; "
                    f"clamped to LIMIT {effective_max_rows}."
                )
            else:
                limit_enforced = requested_limit
        else:
            stmt = stmt.limit(effective_max_rows)
            limit_enforced = effective_max_rows
            warnings.append(
                f"Non-literal LIMIT replaced with safe ceiling LIMIT {effective_max_rows}."
            )

    sanitized_sql = stmt.sql(dialect=dialect)
    return PolicyDecision(
        allowed=True,
        operation_type="read",
        risk_level="low",
        original_sql=sql,
        sanitized_sql=sanitized_sql,
        tables_accessed=tables_accessed,
        warnings=warnings,
        limit_enforced=limit_enforced,
    )


def evaluate_write_policy(
    sql: str,
    *,
    dialect: str = "sqlite",
    denied_tables: set[str] | None = None,
) -> PolicyDecision:
    """Validate a governed DML write (INSERT/UPDATE/DELETE) prior to human elicitation."""
    effective_denied = (
        {t.lower() for t in denied_tables}
        if denied_tables is not None
        else settings.denied_table_set
    )

    stmt, parse_errors = _parse_single_statement(sql, dialect)
    if parse_errors or stmt is None:
        return PolicyDecision(
            allowed=False,
            operation_type="blocked",
            risk_level="critical",
            original_sql=sql,
            violations=parse_errors,
        )

    violations: list[str] = []
    warnings: list[str] = []

    if not isinstance(stmt, ALLOWED_WRITE_ROOTS):
        violations.append(
            f"Statement type '{type(stmt).__name__}' is forbidden. "
            "Only scoped INSERT, UPDATE, or DELETE statements may be proposed."
        )

    for node in stmt.walk():
        if isinstance(node, FORBIDDEN_WRITE_NODES):
            violations.append(
                f"Forbidden DDL/admin operation '{type(node).__name__}' detected in AST."
            )

    violations.extend(_find_dangerous_functions(stmt))
    tables_accessed, table_violations = _extract_tables_and_check_access(stmt, effective_denied)
    violations.extend(table_violations)

    if isinstance(stmt, (exp.Update, exp.Delete)):
        where_node = stmt.args.get("where")
        if where_node is None:
            violations.append(
                f"Unbounded {type(stmt).__name__.upper()} without a WHERE clause is forbidden."
            )
        elif _is_tautology(where_node.this):
            violations.append(
                "Tautological WHERE clause (e.g., 1=1 or TRUE) is forbidden on write queries."
            )

    if violations:
        return PolicyDecision(
            allowed=False,
            operation_type="blocked",
            risk_level="critical",
            original_sql=sql,
            tables_accessed=tables_accessed,
            violations=list(dict.fromkeys(violations)),
        )

    risk: RiskLevel = "medium" if isinstance(stmt, exp.Insert) else "high"
    warnings.append("Write operation requires explicit human approval via MCP elicitation.")
    return PolicyDecision(
        allowed=True,
        operation_type="write",
        risk_level=risk,
        original_sql=sql,
        sanitized_sql=stmt.sql(dialect=dialect),
        tables_accessed=tables_accessed,
        warnings=warnings,
    )
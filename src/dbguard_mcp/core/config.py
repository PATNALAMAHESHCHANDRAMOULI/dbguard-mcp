from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized, environment-driven governance configuration for DBGuard MCP."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database & Audit Storage
    database_url: str = Field(
        default="sqlite:///data/demo_saas.db",
        description="SQLite or PostgreSQL connection URI.",
    )
    audit_db_path: Path = Field(
        default=Path("data/dbguard_audit.db"),
        description="Local SQLite file storing immutable governance audit logs.",
    )

    # SQL Governance Guardrails
    read_only_mode: bool = Field(
        default=True,
        description="When True, blocks all INSERT/UPDATE/DELETE/DDL unless explicitly approved.",
    )
    max_rows: int = Field(
        default=100,
        ge=1,
        le=5000,
        description="Maximum rows returned per query; enforced automatically via LIMIT.",
    )
    max_scan_cost: float = Field(
        default=5000.0,
        ge=10.0,
        description="Maximum allowed EXPLAIN planner cost before blocking execution.",
    )
    query_timeout_seconds: int = Field(
        default=10,
        ge=1,
        le=120,
        description="Hard statement execution timeout in seconds.",
    )
    mask_pii: bool = Field(
        default=True,
        description="Mask sensitive columns and PII patterns before returning rows to the LLM.",
    )
    denied_tables: str = Field(
        default="api_keys,secrets,pg_shadow",
        description="Comma-separated table names strictly forbidden from agent queries.",
    )

    # Transport & Remote Security
    mcp_transport: Literal["stdio", "http"] = Field(default="stdio")
    mcp_host: str = Field(default="0.0.0.0")
    mcp_port: int = Field(default=8000, ge=1, le=65535)
    dbguard_api_key: str = Field(default="")

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: str) -> str:
        supported = ("sqlite:///", "postgresql://", "postgres://")
        if not value.startswith(supported):
            raise ValueError(
                "DATABASE_URL must start with sqlite:///, postgresql://, or postgres://"
            )
        return value

    @property
    def denied_table_set(self) -> set[str]:
        return {t.strip().lower() for t in self.denied_tables.split(",") if t.strip()}

    @property
    def is_postgres(self) -> bool:
        return self.database_url.startswith(("postgresql://", "postgres://"))

    @property
    def sqlite_path(self) -> Path:
        raw = self.database_url.removeprefix("sqlite:///")
        return Path(raw)


settings = Settings()
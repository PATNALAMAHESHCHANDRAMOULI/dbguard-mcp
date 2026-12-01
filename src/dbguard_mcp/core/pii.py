from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

# Layer 1: Column-name sensitivity tokens
HARD_REDACT_COLUMN_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "apikey",
        "cvv",
        "ssn",
        "aadhaar",
        "aadhar",
        "pan",
    }
)

HARD_REDACT_COLUMN_PHRASES: tuple[str, ...] = (
    "api_key",
    "private_key",
    "access_key",
    "secret_key",
    "credit_card",
    "card_number",
    "bank_account",
    "password_hash",
)

SAFE_BOOLEAN_SUFFIXES: tuple[str, ...] = (
    "_verified",
    "_confirmed",
    "_enabled",
    "_opt_in",
    "_count",
    "_at",
    "_id",
)

# Layer 2: Regex patterns with strict digit/hyphen boundaries to prevent substring collisions
EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
)
SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
INDIAN_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
INDIAN_AADHAAR_RE = re.compile(r"(?<![\d-])[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?![\d-])")
SECRET_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
)
CARD_CANDIDATE_RE = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
PHONE_RE = re.compile(
    r"(?<![\w-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3,5}[\s.-])\d{3,5}[\s.-]\d{4}(?![\w-])"
)


class RedactionResult(BaseModel):
    """Sanitized query rows plus structured audit telemetry for redactions."""

    rows: list[dict[str, Any]]
    redacted_fields_count: int = 0
    redacted_columns: list[str] = Field(default_factory=list)
    pii_types_detected: list[str] = Field(default_factory=list)


def _passes_luhn(number_str: str) -> bool:
    """Validate candidate card numbers with Luhn checksum to avoid false positives."""
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False

    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _classify_column(column_name: str) -> str | None:
    col = column_name.strip().lower()
    if not col or col.endswith(SAFE_BOOLEAN_SUFFIXES):
        return None

    for phrase in HARD_REDACT_COLUMN_PHRASES:
        if phrase in col:
            return "secret"

    tokens = set(re.split(r"[^a-z0-9]+", col))
    if tokens & HARD_REDACT_COLUMN_TOKENS:
        return "secret"
    if "email" in tokens:
        return "email"
    if tokens & {"phone", "mobile", "telephone"}:
        return "phone"
    return None


def _mask_email_value(value: str) -> str:
    if "@" not in value:
        return "[REDACTED_EMAIL]"
    local, _, domain = value.partition("@")
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def _mask_phone_value(value: str) -> str:
    digits = [ch for ch in value if ch.isdigit()]
    if len(digits) >= 4:
        return f"***-***-{''.join(digits[-4:])}"
    return "[REDACTED_PHONE]"


def _redact_free_text(text: str) -> tuple[str, set[str]]:
    detected: set[str] = set()
    result = text

    if SECRET_RE.search(result):
        result = SECRET_RE.sub("[REDACTED_SECRET]", result)
        detected.add("secret")

    if EMAIL_RE.search(result):
        result = EMAIL_RE.sub(r"\1***@\3", result)
        detected.add("email")

    def _replace_card(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if _passes_luhn(candidate):
            detected.add("credit_card")
            return "[REDACTED_CARD]"
        return candidate

    # Run longest numeric patterns (13-19 digit cards) before 12-digit Aadhaar and phones
    result = CARD_CANDIDATE_RE.sub(_replace_card, result)

    if SSN_RE.search(result):
        result = SSN_RE.sub("[REDACTED_SSN]", result)
        detected.add("ssn")

    if INDIAN_PAN_RE.search(result):
        result = INDIAN_PAN_RE.sub("[REDACTED_PAN]", result)
        detected.add("pan")

    if INDIAN_AADHAAR_RE.search(result):
        result = INDIAN_AADHAAR_RE.sub("[REDACTED_AADHAAR]", result)
        detected.add("aadhaar")

    if PHONE_RE.search(result):
        result = PHONE_RE.sub("[REDACTED_PHONE]", result)
        detected.add("phone")

    return result, detected


def redact_rows(
    rows: list[dict[str, Any]],
    *,
    enabled: bool = True,
) -> RedactionResult:
    """Deterministically mask sensitive columns and inline PII across result rows."""
    if not enabled or not rows:
        return RedactionResult(rows=rows)

    sanitized_rows: list[dict[str, Any]] = []
    redacted_fields = 0
    redacted_columns: set[str] = set()
    pii_types: set[str] = set()

    for row in rows:
        new_row: dict[str, Any] = {}
        for col, val in row.items():
            if val is None:
                new_row[col] = None
                continue

            col_class = _classify_column(col)
            if col_class == "secret":
                new_row[col] = "[REDACTED]"
                redacted_fields += 1
                redacted_columns.add(col)
                pii_types.add("secret")
            elif col_class == "email" and isinstance(val, str):
                new_row[col] = _mask_email_value(val)
                redacted_fields += 1
                redacted_columns.add(col)
                pii_types.add("email")
            elif col_class == "phone" and isinstance(val, str):
                new_row[col] = _mask_phone_value(val)
                redacted_fields += 1
                redacted_columns.add(col)
                pii_types.add("phone")
            elif isinstance(val, str):
                cleaned, found_types = _redact_free_text(val)
                new_row[col] = cleaned
                if found_types:
                    redacted_fields += 1
                    redacted_columns.add(col)
                    pii_types.update(found_types)
            else:
                new_row[col] = val

        sanitized_rows.append(new_row)

    return RedactionResult(
        rows=sanitized_rows,
        redacted_fields_count=redacted_fields,
        redacted_columns=sorted(redacted_columns),
        pii_types_detected=sorted(pii_types),
    )
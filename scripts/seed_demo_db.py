from __future__ import annotations

import argparse
import sqlite3
from datetime import date, timedelta
from pathlib import Path

from dbguard_mcp.core.config import settings

SCHEMA_SQL = """
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS support_tickets;
DROP TABLE IF EXISTS invoices;
DROP TABLE IF EXISTS subscriptions;
DROP TABLE IF EXISTS customers;

CREATE TABLE customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_name TEXT NOT NULL,
    contact_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT NOT NULL,
    plan TEXT NOT NULL CHECK (plan IN ('starter', 'growth', 'enterprise')),
    status TEXT NOT NULL CHECK (status IN ('active', 'trial', 'churned')),
    mrr_usd REAL NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    tier TEXT NOT NULL,
    seats INTEGER NOT NULL,
    billing_cycle TEXT NOT NULL CHECK (billing_cycle IN ('monthly', 'annual')),
    renewal_date TEXT NOT NULL,
    auto_renew INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    invoice_number TEXT NOT NULL UNIQUE,
    amount_usd REAL NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    status TEXT NOT NULL CHECK (status IN ('paid', 'open', 'overdue', 'draft')),
    issued_at TEXT NOT NULL,
    paid_at TEXT
);

CREATE TABLE support_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    priority TEXT NOT NULL CHECK (priority IN ('low', 'medium', 'high', 'urgent')),
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved')),
    subject TEXT NOT NULL,
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL REFERENCES customers(id),
    key_prefix TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_customers_status ON customers(status);
CREATE INDEX idx_customers_plan ON customers(plan);
CREATE INDEX idx_invoices_customer_id ON invoices(customer_id);
CREATE INDEX idx_invoices_status ON invoices(status);
CREATE INDEX idx_tickets_status ON support_tickets(status);
"""

CUSTOMERS_DATA: list[tuple[str, str, str, str, str, str, float, int, str]] = [
    (
        "Apex Cloud Systems", "Aarav Sharma", "aarav.sharma@apexcloud.io",
        "+91-98765-43210", "enterprise", "active", 4800.0, 1, "2025-01-12",
    ),
    (
        "Veridian Analytics", "Priya Nair", "priya.nair@veridian.ai",
        "+91-98450-11223", "enterprise", "active", 6200.0, 1, "2025-02-04",
    ),
    (
        "Kestrel FinTech", "Rohan Kulkarni", "rohan@kestrelfin.com",
        "+91-99801-77665", "growth", "active", 1450.0, 1, "2025-03-19",
    ),
    (
        "Lumina HealthOps", "Sneha Reddy", "sneha.reddy@luminahealth.in",
        "+91-90001-33445", "enterprise", "active", 5100.0, 1, "2025-04-02",
    ),
    (
        "Northstar Logistics", "Vikram Menon", "vikram@northstarlog.com",
        "+91-97312-88990", "growth", "active", 1800.0, 1, "2025-04-27",
    ),
    (
        "Cobalt Retail Labs", "Ananya Iyer", "ananya@cobaltretail.co",
        "+91-98111-55667", "starter", "trial", 299.0, 0, "2025-06-15",
    ),
    (
        "Helios Energy AI", "Karthik Rao", "karthik.rao@heliosai.io",
        "+91-99490-22334", "enterprise", "active", 7500.0, 1, "2025-07-08",
    ),
    (
        "Meridian EdTech", "Meera Krishnan", "meera@meridianedu.org",
        "+91-98840-66778", "growth", "churned", 1200.0, 1, "2025-07-22",
    ),
    (
        "PulseCommerce", "Siddharth Verma", "sid.verma@pulsecommerce.in",
        "+91-97011-44556", "growth", "active", 1650.0, 1, "2025-08-14",
    ),
    (
        "Stratos CyberSec", "Divya Patel", "divya@stratossec.io",
        "+91-98250-99001", "enterprise", "active", 8900.0, 1, "2025-09-03",
    ),
    (
        "Veloce Mobility", "Arjun Das", "arjun.das@velocemob.com",
        "+91-98300-12345", "starter", "active", 350.0, 1, "2025-09-25",
    ),
    (
        "Quanta Robotics", "Neha Joshi", "neha@quantarobotics.ai",
        "+91-97654-32109", "growth", "trial", 1500.0, 0, "2025-10-18",
    ),
]


def seed_database(db_path: Path) -> dict[str, int]:
    """Create and populate the realistic B2B SaaS demo SQLite database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA_SQL)

        conn.executemany(
            """
            INSERT INTO customers (
                company_name, contact_name, email, phone, plan,
                status, mrr_usd, email_verified, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            CUSTOMERS_DATA,
        )

        subscriptions_rows = []
        invoices_rows = []
        api_key_rows = []
        base_date = date(2026, 6, 1)

        for idx, cust in enumerate(CUSTOMERS_DATA, start=1):
            plan = cust[4]
            status = cust[5]
            mrr = cust[6]
            seats = 50 if plan == "enterprise" else (15 if plan == "growth" else 5)
            cycle = "annual" if plan == "enterprise" else "monthly"
            renewal = (base_date + timedelta(days=30 * (idx % 6 + 1))).isoformat()
            subscriptions_rows.append(
                (idx, plan, seats, cycle, renewal, 0 if status == "churned" else 1)
            )

            for m_offset in range(3):
                inv_date = base_date + timedelta(days=30 * m_offset)
                inv_num = f"INV-2026-{idx:03d}-{m_offset + 1:02d}"
                if m_offset < 2:
                    inv_status = "paid"
                    paid_at = (inv_date + timedelta(days=4)).isoformat()
                elif idx % 4 == 0:
                    inv_status = "overdue"
                    paid_at = None
                elif idx % 5 == 0:
                    inv_status = "draft"
                    paid_at = None
                else:
                    inv_status = "open"
                    paid_at = None

                invoices_rows.append(
                    (idx, inv_num, mrr, "USD", inv_status, inv_date.isoformat(), paid_at)
                )

            api_key_rows.append(
                (
                    idx,
                    f"dbg_live_{idx:03d}",
                    f"sha256:fake_secret_hash_for_customer_{idx:03d}",
                    0,
                    cust[8],
                )
            )

        conn.executemany(
            """
            INSERT INTO subscriptions (
                customer_id, tier, seats, billing_cycle, renewal_date, auto_renew
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            subscriptions_rows,
        )
        conn.executemany(
            """
            INSERT INTO invoices (
                customer_id, invoice_number, amount_usd, currency, status, issued_at, paid_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            invoices_rows,
        )
        conn.executemany(
            """
            INSERT INTO api_keys (
                customer_id, key_prefix, secret_hash, revoked, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            api_key_rows,
        )

        # Deliberate inline PII in support tickets to prove redaction works in free-text columns
        tickets_rows = [
            (
                1, "urgent", "open", "Billing card retry failed",
                "Customer emailed from finance@apexcloud.io with card 4242-4242-4242-4242 "
                "and order ref 1234-5678-9012-3456.",
                "2026-10-12",
            ),
            (
                2, "high", "in_progress", "KYC tax ID update",
                "Submitted corporate PAN ABCDE1234F and contact +91-98450-11223 for GST invoice.",
                "2026-10-15",
            ),
            (
                3, "urgent", "open", "Accidental key pasted in ticket",
                "SDK failed with key sk-proj9876543210abcdef1234 when calling /v1/sync.",
                "2026-10-18",
            ),
            (
                4, "medium", "resolved", "SSO SAML metadata refresh",
                "Updated IdP certificate for Lumina HealthOps. Verified login works cleanly.",
                "2026-10-20",
            ),
            (
                7, "high", "open", "Seat expansion for Q4 rollout",
                "Need 25 extra seats before November 15; billing lead is billing@heliosai.io.",
                "2026-10-24",
            ),
            (
                10, "low", "resolved", "Audit export format question",
                "Confirmed CSV and JSON exports match SOC2 compliance schema.",
                "2026-10-28",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO support_tickets (
                customer_id, priority, status, subject, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            tickets_rows,
        )
        conn.commit()

        counts: dict[str, int] = {}
        for table in ("customers", "subscriptions", "invoices", "support_tickets", "api_keys"):
            row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
            counts[table] = int(row[0]) if row is not None else 0
        return counts
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the DBGuard MCP demo SaaS database.")
    parser.add_argument(
        "--db-path",
        type=Path,
        default=settings.sqlite_path,
        help="Target SQLite file path.",
    )
    args = parser.parse_args()
    counts = seed_database(args.db_path)
    print(f"Seeded demo database at: {args.db_path}")
    for table, count in counts.items():
        print(f"  - {table}: {count} rows")


if __name__ == "__main__":
    main()
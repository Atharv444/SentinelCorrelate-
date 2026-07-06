"""
db.py - SQLite database initialization and connection helper for SentinelCorrelate.
Creates all 4 tables on startup: events, incidents, qpc_log, cross_account_signals.
"""

import aiosqlite
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "sentinelcorrelate.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, event_type TEXT NOT NULL,
  category TEXT NOT NULL, device_id TEXT, ip TEXT, amount REAL,
  beneficiary_id TEXT, channel TEXT, segment TEXT NOT NULL,
  is_new_account INTEGER DEFAULT 0, is_attack INTEGER DEFAULT 0,
  timestamp TEXT NOT NULL, raw_json TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, risk_score REAL NOT NULL,
  risk_tier TEXT NOT NULL, ml_score REAL, rule_score REAL,
  cross_account_boost REAL, cold_start_boost REAL,
  explanation TEXT NOT NULL, pattern_hits TEXT NOT NULL,
  correlated_event_ids TEXT, action_taken TEXT,
  analyst_status TEXT DEFAULT 'PENDING', analyst_id TEXT,
  analyst_timestamp TEXT, cert_in_deadline TEXT, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS qpc_log (
  id TEXT PRIMARY KEY, incident_id TEXT, tx_id TEXT,
  plaintext_preview TEXT, kyber_ciphertext_hex TEXT,
  rsa_ciphertext_hex TEXT, public_key_fingerprint TEXT,
  algorithm TEXT DEFAULT 'Kyber768', created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cross_account_signals (
  id TEXT PRIMARY KEY, signal_type TEXT NOT NULL, signal_value TEXT NOT NULL,
  affected_user_ids TEXT, event_count INTEGER, window_minutes INTEGER,
  risk_boost REAL, detected_at TEXT NOT NULL
);
"""


async def get_db() -> aiosqlite.Connection:
    """Get a database connection."""
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    return db


async def init_db():
    """Initialize the database with all required tables."""
    db = await get_db()
    try:
        await db.executescript(SCHEMA_SQL)
        await db.commit()
    finally:
        await db.close()


# --- Standalone verification ---
if __name__ == "__main__":
    import asyncio
    import sqlite3

    async def verify():
        await init_db()
        print(f"Database created at: {DB_PATH}\n")

        # Use synchronous sqlite3 for schema inspection
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        # List all tables
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
        tables = cursor.fetchall()
        print(f"Tables created ({len(tables)}):")
        for t in tables:
            print(f"  - {t[0]}")

        print()

        # Print schema for each table
        for t in tables:
            table_name = t[0]
            print(f"=== Schema for '{table_name}' ===")
            cursor.execute(f"PRAGMA table_info({table_name});")
            columns = cursor.fetchall()
            for col in columns:
                cid, name, col_type, notnull, default_val, pk = col
                parts = [f"  {name:<30} {col_type or 'TEXT':<10}"]
                if pk:
                    parts.append("PRIMARY KEY")
                if notnull:
                    parts.append("NOT NULL")
                if default_val is not None:
                    parts.append(f"DEFAULT {default_val}")
                print(" ".join(parts))
            print()

        conn.close()
        print("[OK] All 4 tables created successfully.")

    asyncio.run(verify())

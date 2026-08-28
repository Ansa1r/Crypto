from __future__ import annotations

import sqlite3
from datetime import datetime, timezone


DB_VERSION = 12


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    if not _table_exists(conn, table):
        return False
    return any(row[1] == column for row in conn.execute(f"PRAGMA table_info({table})").fetchall())


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    if not _column_exists(conn, table, column):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _create_base_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS vault_entries (
            id TEXT PRIMARY KEY,
            encrypted_data BLOB NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            tags_index TEXT NOT NULL DEFAULT ''
        )
    """)
    _ensure_column(conn, "vault_entries", "tags", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "vault_entries", "tags_index", "TEXT NOT NULL DEFAULT ''")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS deleted_entries (
            id TEXT PRIMARY KEY,
            original_id TEXT NOT NULL,
            title TEXT NOT NULL DEFAULT '',
            deleted_data BLOB NOT NULL,
            deleted_at TEXT NOT NULL,
            expires_at REAL NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            setting_key TEXT UNIQUE NOT NULL,
            setting_value TEXT,
            setting_type TEXT DEFAULT 'string',
            updated_at TEXT,
            description TEXT,
            encrypted INTEGER NOT NULL DEFAULT 0
        )
    """)
    _ensure_column(conn, "settings", "encrypted", "INTEGER NOT NULL DEFAULT 0")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS key_store (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_type TEXT NOT NULL,
            key_data BLOB NOT NULL,
            version INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            params TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
    """)


def _upgrade_audit_schema(conn: sqlite3.Connection) -> None:
    required = {
        "sequence_number", "event_type", "severity", "user_id", "source",
        "previous_hash", "entry_hash", "entry_data", "public_key", "key_id"
    }
    if _table_exists(conn, "audit_log"):
        columns = {row[1] for row in conn.execute("PRAGMA table_info(audit_log)").fetchall()}
        if required.issubset(columns):
            return
        conn.execute("ALTER TABLE audit_log RENAME TO audit_log_legacy")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,
            id INTEGER UNIQUE,
            action TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            entry_id TEXT,
            details TEXT,
            signature TEXT NOT NULL DEFAULT '',
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'INFO',
            user_id TEXT NOT NULL DEFAULT 'local-user',
            source TEXT NOT NULL DEFAULT 'application',
            previous_hash TEXT NOT NULL DEFAULT '',
            entry_hash TEXT NOT NULL DEFAULT '',
            entry_data BLOB NOT NULL DEFAULT X'',
            public_key TEXT NOT NULL DEFAULT '',
            key_id TEXT NOT NULL DEFAULT ''
        )
    """)

    if _table_exists(conn, "audit_log_legacy"):
        legacy_columns = [r[1] for r in conn.execute("PRAGMA table_info(audit_log_legacy)").fetchall()]
        select_rows = conn.execute("SELECT * FROM audit_log_legacy ORDER BY id").fetchall()
        now = datetime.now(timezone.utc).isoformat()
        for legacy in select_rows:
            values = dict(zip(legacy_columns, legacy))
            seq = int(values.get("id") or 0) or None
            action = str(values.get("action") or "LegacyEvent")
            timestamp = str(values.get("timestamp") or now)
            details = values.get("details")
            conn.execute(
                "INSERT INTO audit_pending(action, timestamp, entry_id, details, severity, source) VALUES (?, ?, ?, ?, 'INFO', 'legacy-migration')",
                (action, timestamp, values.get("entry_id"), details),
            )
        conn.execute("DROP TABLE audit_log_legacy")


def _create_sprint_4_7_schema(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_pending (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            entry_id TEXT,
            details TEXT,
            severity TEXT NOT NULL DEFAULT 'INFO',
            source TEXT NOT NULL DEFAULT 'pre-auth'
        )
    """)
    _upgrade_audit_schema(conn)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_log_archive (
            sequence_number INTEGER PRIMARY KEY,
            id INTEGER UNIQUE,
            action TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            entry_id TEXT,
            details TEXT,
            signature TEXT NOT NULL DEFAULT '',
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'INFO',
            user_id TEXT NOT NULL DEFAULT 'local-user',
            source TEXT NOT NULL DEFAULT 'application',
            previous_hash TEXT NOT NULL DEFAULT '',
            entry_hash TEXT NOT NULL DEFAULT '',
            entry_data BLOB NOT NULL DEFAULT X'',
            public_key TEXT NOT NULL DEFAULT '',
            key_id TEXT NOT NULL DEFAULT ''
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_keys (
            key_id TEXT PRIMARY KEY,
            algorithm TEXT NOT NULL,
            public_key TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS shared_entries (
            shared_id TEXT PRIMARY KEY,
            original_entry_id TEXT,
            encryption_method TEXT NOT NULL,
            recipient_info TEXT,
            permissions TEXT NOT NULL,
            shared_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active'
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS import_export_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation_type TEXT NOT NULL,
            format TEXT NOT NULL,
            encryption_method TEXT NOT NULL,
            entry_count INTEGER NOT NULL DEFAULT 0,
            file_size INTEGER NOT NULL DEFAULT 0,
            checksum TEXT,
            verification_status TEXT,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            identifier TEXT,
            public_key TEXT NOT NULL,
            key_fingerprint TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            last_used TEXT,
            created_at TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS used_share_nonces (
            nonce_hash TEXT PRIMARY KEY,
            used_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
    """)


def _create_indexes(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_entries_created_at ON vault_entries(created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_entries_updated_at ON vault_entries(updated_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_entries_tags ON vault_entries(tags)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_entries_tags_index ON vault_entries(tags_index)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_key_store_type_version ON key_store(key_type, version DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_event_type ON audit_log(event_type)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_severity ON audit_log(severity)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_log_sequence ON audit_log(sequence_number)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_archive_sequence ON audit_log_archive(sequence_number)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_shared_entries_expiry ON shared_entries(expires_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_history_created_at ON import_export_history(created_at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_contacts_fingerprint ON contacts(key_fingerprint)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_security_alerts_created_at ON security_alerts(created_at DESC)")


def migrate_database(db_path) -> int:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        current = int(conn.execute("PRAGMA user_version").fetchone()[0])
        conn.execute("BEGIN IMMEDIATE")
        _create_base_schema(conn)
        _create_sprint_4_7_schema(conn)
        _create_indexes(conn)
        conn.execute("DROP TRIGGER IF EXISTS vault_entries_fts_insert")
        conn.execute("DROP TRIGGER IF EXISTS vault_entries_fts_update")
        conn.execute("DROP TRIGGER IF EXISTS vault_entries_fts_delete")
        if _table_exists(conn, "vault_entries_fts"):
            conn.execute("DROP TABLE vault_entries_fts")
        for version in range(max(1, current + 1), DB_VERSION + 1):
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (version, datetime.now(timezone.utc).isoformat()),
            )
        conn.execute(f"PRAGMA user_version = {DB_VERSION}")
        conn.commit()
        return DB_VERSION
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

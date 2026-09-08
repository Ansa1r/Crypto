from __future__ import annotations

import base64
import json
import os
import queue
import shutil
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from threading import RLock

from src.core.config import DEFAULT_DB_PATH
from src.core.session import session_keys
from src.core.state_manager import StateManager
from src.database.migrations import DB_VERSION, migrate_database


DB_PATH = DEFAULT_DB_PATH
DEFAULT_SETTINGS = [
    ("password_min_length", 12, "integer", "Minimum master password length"),
    ("password_require_uppercase", True, "boolean", "Require uppercase letters"),
    ("password_require_lowercase", True, "boolean", "Require lowercase letters"),
    ("password_require_digits", True, "boolean", "Require digits"),
    ("password_require_symbols", True, "boolean", "Require special characters"),
    ("password_check_common", True, "boolean", "Check common passwords"),
    ("auto_lock_timeout", 300, "integer", "Auto-lock timeout in seconds"),
    ("clipboard_timeout", 30, "integer", "Clipboard timeout in seconds"),
    ("inactivity_lock", True, "boolean", "Enable inactivity lock"),
    ("minimize_to_tray", False, "boolean", "Minimize to system tray"),
    ("argon2_time_cost", 3, "integer", "Argon2id time cost"),
    ("argon2_memory_cost", 65536, "integer", "Argon2id memory cost in KiB"),
    ("argon2_parallelism", 4, "integer", "Argon2id parallelism"),
    ("pbkdf2_iterations", 600000, "integer", "PBKDF2 iterations"),
    ("theme", "system", "string", "Application theme"),
    ("backup_enabled", True, "boolean", "Enable automatic backups"),
    ("backup_interval", 86400, "integer", "Backup interval in seconds"),
    ("backup_retention_days", 30, "integer", "Backup retention in days"),
    ("keychain_enabled", True, "boolean", "Enable OS keychain integration"),
    ("fast_unlock_enabled", True, "boolean", "Enable in-memory key cache"),
    ("cache_ttl", 3600, "integer", "Key cache TTL in seconds"),
    ("audit_log_enabled", True, "boolean", "Enable audit logging"),
    ("audit_log_retention_days", 365, "integer", "Audit log retention in days"),
    ("audit_log_max_entries", 10000, "integer", "Maximum audit log entries"),
    ("audit_verify_interval", 86400, "integer", "Audit verification interval in seconds"),
    ("clipboard_notifications", True, "boolean", "Clipboard notifications"),
    ("clipboard_security_level", "basic", "string", "Clipboard security level"),
    ("clipboard_block_suspicious", False, "boolean", "Block clipboard after suspicious activity"),
    ("clipboard_allowed_apps", [], "json", "Allowed clipboard applications"),
    ("security_profile", "standard", "string", "Security profile"),
    ("activity_sensitivity", "medium", "string", "Activity monitor sensitivity"),
    ("panic_exit", False, "boolean", "Exit application in panic mode"),
    ("memory_wipe_passes", 1, "integer", "Secure memory wipe passes"),
    ("start_minimized", False, "boolean", "Start minimized to tray"),
    ("import_max_file_size", 10485760, "integer", "Maximum import size"),
]


class PooledConnection:
    def __init__(self, pool: "SQLiteConnectionPool", conn: sqlite3.Connection):
        self._pool = pool
        self._conn = conn
        self._released = False

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def __enter__(self):
        return self._conn

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            try:
                self._conn.rollback()
            except Exception:
                pass
        self.close()
        return False

    def close(self):
        if not self._released:
            self._released = True
            self._pool.release(self._conn)


class SQLiteConnectionPool:
    def __init__(self, db_path, max_size: int = 4):
        self.db_path = str(Path(db_path).expanduser().resolve())
        self.max_size = max(1, int(max_size))
        self._available: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue(self.max_size)
        self._created = 0
        self._lock = RLock()
        self._closed = False

    def _new_connection(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def acquire(self, timeout: float = 10.0) -> PooledConnection:
        with self._lock:
            if self._closed:
                raise RuntimeError("Database pool is closed")
            try:
                conn = self._available.get_nowait()
                return PooledConnection(self, conn)
            except queue.Empty:
                if self._created < self.max_size:
                    conn = self._new_connection()
                    self._created += 1
                    return PooledConnection(self, conn)
        conn = self._available.get(timeout=timeout)
        return PooledConnection(self, conn)

    def release(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            if self._closed:
                try:
                    conn.close()
                finally:
                    return
            try:
                self._available.put_nowait(conn)
            except queue.Full:
                conn.close()
                self._created = max(0, self._created - 1)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            while True:
                try:
                    self._available.get_nowait().close()
                except queue.Empty:
                    break
            self._created = 0


_POOLS: dict[str, SQLiteConnectionPool] = {}
_POOLS_LOCK = RLock()
_AUTH_FAILURES: dict[str, tuple[int, float]] = {}
_AUTH_LOCK = RLock()
_INITIALIZED_DATABASES: set[str] = set()
_INIT_LOCK = RLock()


def _normalize_path(db_path) -> str:
    if db_path is None:
        db_path = DB_PATH
    return str(Path(db_path).expanduser().resolve())


def _get_pool(db_path) -> SQLiteConnectionPool:
    path = _normalize_path(db_path)
    with _POOLS_LOCK:
        pool = _POOLS.get(path)
        if pool is None:
            pool = SQLiteConnectionPool(path)
            _POOLS[path] = pool
        return pool


def get_connection(db_path=None):
    return _get_pool(db_path).acquire()


def close_pool(db_path=None) -> None:
    path = _normalize_path(db_path)
    with _POOLS_LOCK:
        pool = _POOLS.pop(path, None)
    if pool:
        pool.close()


def close_all_pools() -> None:
    with _POOLS_LOCK:
        pools = list(_POOLS.values())
        _POOLS.clear()
    for pool in pools:
        pool.close()


def _serialize_setting(value, forced_type=None):
    if forced_type:
        value_type = forced_type
    elif isinstance(value, bool):
        value_type = "boolean"
    elif isinstance(value, int):
        value_type = "integer"
    elif isinstance(value, float):
        value_type = "float"
    elif isinstance(value, (dict, list)):
        value_type = "json"
    else:
        value_type = "string"
    if value_type == "boolean":
        return ("true" if bool(value) else "false"), value_type
    if value_type == "json":
        return json.dumps(value, ensure_ascii=False), value_type
    return str(value), value_type


def _deserialize_setting(value, value_type):
    if value is None:
        return None
    if value_type == "boolean":
        return str(value).lower() == "true"
    if value_type == "integer":
        return int(value)
    if value_type == "float":
        return float(value)
    if value_type == "json":
        return json.loads(value)
    return value


def _initialize_default_settings(conn) -> None:
    now = datetime.now().isoformat()
    for key, value, value_type, description in DEFAULT_SETTINGS:
        stored, real_type = _serialize_setting(value, value_type)
        conn.execute(
            "INSERT OR IGNORE INTO settings(setting_key, setting_value, setting_type, updated_at, description, encrypted) VALUES (?, ?, ?, ?, ?, 0)",
            (key, stored, real_type, now, description),
        )


def init_db(db_path=None):
    path = Path(_normalize_path(db_path))
    normalized = str(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _INIT_LOCK:
        needs_init = normalized not in _INITIALIZED_DATABASES or not path.exists()
        if needs_init:
            close_pool(path)
            migrate_database(path)
            with get_connection(path) as conn:
                _initialize_default_settings(conn)
                conn.commit()
            _INITIALIZED_DATABASES.add(normalized)
    return True




def _encrypt_setting_text(text: str, db_path) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = session_keys.get(_normalize_path(db_path))
    if key is None:
        raise ValueError("Vault must be unlocked to store encrypted settings")
    nonce = os.urandom(12)
    payload = nonce + AESGCM(key).encrypt(nonce, text.encode("utf-8"), b"cryptosafe-setting-v1")
    return base64.b64encode(payload).decode("ascii")


def _decrypt_setting_text(text: str, db_path) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = session_keys.get(_normalize_path(db_path))
    if key is None:
        raise ValueError("Vault must be unlocked to read encrypted settings")
    payload = base64.b64decode(text.encode("ascii"))
    return AESGCM(key).decrypt(payload[:12], payload[12:], b"cryptosafe-setting-v1").decode("utf-8")

def get_setting(setting_key, db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT setting_value, setting_type, encrypted FROM settings WHERE setting_key = ?", (setting_key,)).fetchone()
    if not row:
        return None
    value = row["setting_value"]
    if int(row["encrypted"] or 0):
        value = _decrypt_setting_text(value, db_path)
    return _deserialize_setting(value, row["setting_type"])


def set_setting(setting_key, setting_value, setting_type="string", description=None, db_path=None, encrypted=False):
    init_db(db_path)
    value, real_type = _serialize_setting(setting_value, None if setting_type == "string" else setting_type)
    encrypted_flag = 1 if encrypted else 0
    if encrypted_flag:
        value = _encrypt_setting_text(value, db_path)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO settings(setting_key, setting_value, setting_type, updated_at, description, encrypted)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value=excluded.setting_value,
                setting_type=excluded.setting_type,
                updated_at=excluded.updated_at,
                description=COALESCE(excluded.description, settings.description),
                encrypted=excluded.encrypted
            """,
            (setting_key, value, real_type, datetime.now().isoformat(), description, encrypted_flag),
        )
        conn.commit()
    return True


def get_all_settings(db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT setting_key, setting_value, setting_type, encrypted FROM settings ORDER BY setting_key").fetchall()
    result = {}
    for row in rows:
        value = row["setting_value"]
        if int(row["encrypted"] or 0):
            value = _decrypt_setting_text(value, db_path)
        result[row["setting_key"]] = _deserialize_setting(value, row["setting_type"])
    return result


def update_settings(settings_dict, db_path=None):
    params = {
        "argon2_time": int(settings_dict.get("argon2_time_cost", get_setting("argon2_time_cost", db_path) or 3)),
        "argon2_memory": int(settings_dict.get("argon2_memory_cost", get_setting("argon2_memory_cost", db_path) or 65536)),
        "argon2_parallelism": int(settings_dict.get("argon2_parallelism", get_setting("argon2_parallelism", db_path) or 4)),
        "pbkdf2_iterations": int(settings_dict.get("pbkdf2_iterations", get_setting("pbkdf2_iterations", db_path) or 600000)),
    }
    from src.core.crypto.key_derivation import KeyDerivation
    valid, errors = KeyDerivation(params).validate_params()
    if not valid:
        raise ValueError("Invalid cryptographic parameters: " + ", ".join(errors))
    for key, value in settings_dict.items():
        set_setting(key, value, db_path=db_path)
    return True


def get_key_derivation_params(db_path=None):
    return {
        "argon2_time": get_setting("argon2_time_cost", db_path) or 3,
        "argon2_memory": get_setting("argon2_memory_cost", db_path) or 65536,
        "argon2_parallelism": get_setting("argon2_parallelism", db_path) or 4,
        "pbkdf2_iterations": get_setting("pbkdf2_iterations", db_path) or 600000,
    }


def get_password_policy(db_path=None):
    return {
        "min_length": get_setting("password_min_length", db_path) or 12,
        "require_uppercase": get_setting("password_require_uppercase", db_path) is not False,
        "require_lowercase": get_setting("password_require_lowercase", db_path) is not False,
        "require_digits": get_setting("password_require_digits", db_path) is not False,
        "require_symbols": get_setting("password_require_symbols", db_path) is not False,
        "check_common": get_setting("password_check_common", db_path) is not False,
    }


def get_security_settings(db_path=None):
    clipboard_timeout = get_setting("clipboard_timeout", db_path)
    return {
        "auto_lock_timeout": get_setting("auto_lock_timeout", db_path) or 300,
        "clipboard_timeout": 30 if clipboard_timeout is None else clipboard_timeout,
        "inactivity_lock": get_setting("inactivity_lock", db_path) is not False,
        "keychain_enabled": get_setting("keychain_enabled", db_path) is not False,
        "fast_unlock_enabled": get_setting("fast_unlock_enabled", db_path) is not False,
        "cache_ttl": get_setting("cache_ttl", db_path) or 3600,
        "security_profile": get_setting("security_profile", db_path) or "standard",
        "activity_sensitivity": get_setting("activity_sensitivity", db_path) or "medium",
        "panic_exit": bool(get_setting("panic_exit", db_path)),
        "memory_wipe_passes": get_setting("memory_wipe_passes", db_path) or 1,
    }


def get_backup_settings(db_path=None):
    return {
        "backup_enabled": get_setting("backup_enabled", db_path) is not False,
        "backup_interval": get_setting("backup_interval", db_path) or 86400,
        "backup_retention_days": get_setting("backup_retention_days", db_path) or 30,
    }


def get_audit_settings(db_path=None):
    return {
        "audit_log_enabled": get_setting("audit_log_enabled", db_path) is not False,
        "audit_log_retention_days": get_setting("audit_log_retention_days", db_path) or 365,
        "audit_log_max_entries": get_setting("audit_log_max_entries", db_path) or 10000,
        "audit_verify_interval": get_setting("audit_verify_interval", db_path) or 86400,
    }


def _store_auth_record(password: str, db_path=None):
    from src.core.crypto.key_derivation import KeyDerivation
    params = get_key_derivation_params(db_path)
    policy = get_password_policy(db_path)
    kd = KeyDerivation(params)
    kd.update_password_policy(**policy)
    auth_hash, salt = kd.create_auth_hash(password)
    key = kd.derive_encryption_key(password, salt)
    kdf_params = {
        "algorithm": "pbkdf2-hmac-sha256",
        "iterations": kd.pbkdf2_iterations,
        "key_length": 32,
        "salt_length": len(salt),
        "version": 1,
    }
    with get_connection(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM key_store WHERE key_type IN ('auth_hash', 'enc_salt', 'params', 'pbkdf2_salt')")
        conn.execute(
            "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
            ("auth_hash", auth_hash.encode("utf-8"), 1, json.dumps({"algorithm": "argon2id", "version": 1})),
        )
        conn.execute(
            "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
            ("enc_salt", salt, 1, json.dumps({"algorithm": "pbkdf2-hmac-sha256", "version": 1})),
        )
        conn.execute(
            "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
            ("params", json.dumps(kdf_params).encode("utf-8"), 1, json.dumps({"purpose": "encryption_kdf", "version": 1})),
        )
        conn.commit()
    return key


def set_master_password(password, db_path=None):
    db_path = _normalize_path(db_path)
    init_db(db_path)
    key = _store_auth_record(password, db_path)
    ttl = get_setting("cache_ttl", db_path) or 3600
    session_keys.set(db_path, key, ttl)
    return True


def _get_auth_hash(db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT key_data FROM key_store WHERE key_type='auth_hash' ORDER BY version DESC, id DESC LIMIT 1"
        ).fetchone()
    return row["key_data"].decode("utf-8") if row else None


def get_pbkdf2_record(db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        salt_row = conn.execute(
            "SELECT key_data, params FROM key_store WHERE key_type IN ('enc_salt', 'pbkdf2_salt') "
            "ORDER BY CASE key_type WHEN 'enc_salt' THEN 0 ELSE 1 END, version DESC, id DESC LIMIT 1"
        ).fetchone()
        params_row = conn.execute(
            "SELECT key_data FROM key_store WHERE key_type='params' ORDER BY version DESC, id DESC LIMIT 1"
        ).fetchone()
    if not salt_row:
        return None, {}
    params = {}
    if params_row:
        try:
            params = json.loads(bytes(params_row["key_data"]).decode("utf-8"))
        except Exception:
            params = {}
    if not params:
        try:
            params = json.loads(salt_row["params"] or "{}")
        except Exception:
            params = {}
    return bytes(salt_row["key_data"]), params


def get_pbkdf2_salt(db_path=None):
    return get_pbkdf2_record(db_path)[0]


def verify_master_password(password, db_path=None):
    from src.core.crypto.key_derivation import KeyDerivation
    path = _normalize_path(db_path)
    db_path = path
    auth_hash = _get_auth_hash(db_path)
    salt, stored_params = get_pbkdf2_record(db_path)
    if not auth_hash or not salt:
        return False
    params = get_key_derivation_params(db_path)
    params["pbkdf2_iterations"] = int(stored_params.get("iterations", params["pbkdf2_iterations"]))
    kd = KeyDerivation(params)
    valid = kd.verify_password(password, auth_hash)
    if not valid:
        with _AUTH_LOCK:
            count, _ = _AUTH_FAILURES.get(path, (0, 0.0))
            count += 1
            delay = 1 if count <= 2 else 5 if count <= 4 else 30
            _AUTH_FAILURES[path] = (count, time.monotonic() + delay)
        time.sleep(delay)
        return False
    with _AUTH_LOCK:
        _AUTH_FAILURES.pop(path, None)
    key = kd.derive_encryption_key(password, salt)
    session_keys.set(db_path, key, get_setting("cache_ttl", db_path) or 3600)
    return True


def has_master_password(db_path=None):
    return _get_auth_hash(db_path) is not None


class _SessionKeyManager:
    def __init__(self, db_path):
        self.db_path = db_path

    def get_encryption_key(self):
        key = session_keys.get(self.db_path)
        if key is None:
            raise ValueError("Vault is locked")
        return key


def _entry_manager(db_path=None):
    from src.core.vault.entry_manager import EntryManager
    db_path = _normalize_path(db_path)
    return EntryManager(db_path, _SessionKeyManager(db_path))


def add_vault_entry(title, username, password, url, notes, tags, db_path=None):
    data = {
        "title": title,
        "username": username or "",
        "password": password,
        "url": url or "",
        "notes": notes or "",
        "tags": tags or "",
        "category": "General",
    }
    return _entry_manager(db_path).create_entry(data)


def get_vault_entry(entry_id, db_path=None):
    try:
        return _entry_manager(db_path).get_entry(entry_id)
    except ValueError:
        return None


def get_all_vault_entries(db_path=None):
    return _entry_manager(db_path).get_all_entries()


def update_vault_entry(entry_id, title=None, username=None, password=None, url=None, notes=None, tags=None, db_path=None):
    updates = {}
    for key, value in {
        "title": title, "username": username, "password": password,
        "url": url, "notes": notes, "tags": tags,
    }.items():
        if value is not None:
            updates[key] = value
    return _entry_manager(db_path).update_entry(entry_id, updates)


def delete_vault_entry(entry_id, db_path=None):
    return _entry_manager(db_path).delete_entry(entry_id, soft_delete=True)


def fuzzy_match(text, pattern):
    from src.core.vault.search_service import SearchService
    return SearchService._fuzzy(str(text or ""), str(pattern or ""))


def parse_search_query(query):
    from src.core.vault.search_service import SearchService
    return SearchService().parse(query)


def search_vault_entries(search_term, db_path=None):
    return _entry_manager(db_path).search_entries(search_term)


def search_vault_entries_advanced(search_term, field=None, case_sensitive=False, db_path=None):
    query = f'{field}:"{search_term}"' if field else search_term
    return _entry_manager(db_path).search_entries(query)


def update_fts_index(db_path=None):
    return 0


def _pending_audit(action, entry_id=None, details=None, severity="INFO", source="pre-auth", db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO audit_pending(action, timestamp, entry_id, details, severity, source) VALUES (?, ?, ?, ?, ?, ?)",
            (str(action), datetime.now().isoformat(), entry_id, None if details is None else str(details), str(severity).upper(), str(source)),
        )
        conn.commit()
        return cursor.lastrowid


def _flush_pending_audit(logger, db_path=None):
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_pending ORDER BY id ASC").fetchall()
    completed = []
    for row in rows:
        logger.log(
            row["action"], severity=row["severity"], source=row["source"], entry_id=row["entry_id"],
            details={"legacy_details": row["details"]} if row["details"] else {},
        )
        completed.append(int(row["id"]))
    if completed:
        with get_connection(db_path) as conn:
            conn.executemany("DELETE FROM audit_pending WHERE id = ?", [(value,) for value in completed])
            conn.commit()


def add_audit_log(action, entry_id=None, details=None, db_path=None, severity="INFO", source="application"):
    db_path = _normalize_path(db_path)
    if get_setting("audit_log_enabled", db_path) is False:
        return None
    try:
        from src.core.key_manager import KeyManager
        from src.core.audit.audit_logger import AuditLogger
        manager = KeyManager().bind_database(db_path)
        logger = AuditLogger(
            db_path,
            manager,
            max_entries=int(get_setting("audit_log_max_entries", db_path) or 10000),
            retention_days=int(get_setting("audit_log_retention_days", db_path) or 365),
        )
        _flush_pending_audit(logger, db_path)
        payload = details if isinstance(details, dict) else ({"message": str(details)} if details is not None else {})
        return logger.log(str(action), severity=severity, source=source, entry_id=entry_id, details=payload)
    except Exception:
        return _pending_audit(action, entry_id, details, severity, source, db_path)


def get_audit_logs(limit=100, db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        signed = [dict(row) for row in conn.execute(
            "SELECT * FROM audit_log ORDER BY sequence_number DESC LIMIT ?", (int(limit),)
        ).fetchall()]
        remaining = max(0, int(limit) - len(signed))
        if remaining:
            pending = [dict(row) for row in conn.execute(
                "SELECT id, action, timestamp, entry_id, details, severity, source FROM audit_pending ORDER BY id DESC LIMIT ?", (remaining,)
            ).fetchall()]
            for item in pending:
                item.update({"event_type": item["action"], "sequence_number": None, "entry_hash": "", "previous_hash": "", "signature": "", "integrity": "pending"})
            signed.extend(pending)
    return signed


def verify_audit_log(db_path=None, limit=None):
    from src.core.audit.log_verifier import LogVerifier
    return LogVerifier(_normalize_path(db_path)).verify(limit).to_dict()


def backup_db(to_path, db_path=None):
    init_db(db_path)
    destination = Path(to_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(_normalize_path(db_path))
    target = sqlite3.connect(str(destination))
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    return str(destination)


def restore_db(from_path, db_path=None):
    source = Path(from_path)
    if not source.exists():
        raise FileNotFoundError("Backup file not found")
    target = _normalize_path(db_path)
    close_pool(target)
    session_keys.clear(target)
    shutil.copy2(source, target)
    migrate_database(target)
    with _INIT_LOCK:
        _INITIALIZED_DATABASES.add(target)
    return True


def get_db_version(db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])


def reset_settings_to_default(db_path=None):
    init_db(db_path)
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM settings")
        _initialize_default_settings(conn)
        conn.commit()
    return True


def export_settings(db_path=None):
    return json.dumps(get_all_settings(db_path), ensure_ascii=False, indent=2)


def import_settings(settings_json, db_path=None):
    try:
        settings = json.loads(settings_json)
        if not isinstance(settings, dict):
            return False
        return update_settings(settings, db_path)
    except Exception:
        return False


StateManager.register_lock_callback(session_keys.clear_all)

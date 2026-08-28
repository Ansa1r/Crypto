from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any

from src.core.audit.log_signer import LogSigner


REDACTED = "[REDACTED]"
SENSITIVE_NAMES = {
    "password", "master_password", "secret", "token", "encryption_key", "private_key",
    "key", "otp", "totp", "clipboard_content", "plaintext"
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _redact(value: Any, key: str | None = None):
    if key and any(marker in key.lower() for marker in SENSITIVE_NAMES):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_redact(item) for item in value]
    if isinstance(value, bytes):
        return f"<bytes:{len(value)}>"
    if isinstance(value, str) and len(value) > 2048:
        return value[:2048] + "…"
    return value


class AuditLogger:
    def __init__(self, db_path, key_manager=None, event_bus=None, max_entries: int = 10000, retention_days: int = 365):
        self.db_path = str(db_path)
        self.key_manager = key_manager
        self.event_bus = event_bus
        self.max_entries = max(100, int(max_entries))
        self.retention_days = max(1, int(retention_days))
        self._lock = threading.RLock()
        self._subscribed = False
        if event_bus is not None:
            self.subscribe(event_bus)

    def _signer(self) -> LogSigner:
        if self.key_manager is None:
            raise RuntimeError("Audit signing requires an unlocked KeyManager")
        return LogSigner(self.key_manager.get_audit_signing_key())

    @staticmethod
    def _canonical(entry_data: dict) -> bytes:
        return json.dumps(entry_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def subscribe(self, event_bus) -> None:
        if self._subscribed:
            return
        event_bus.subscribe("*", self._on_event, asynchronous=True)
        self._subscribed = True

    def _on_event(self, payload: dict) -> None:
        event_type = str(payload.get("event_type") or "Event")
        if event_type.startswith("Audit"):
            return
        details = {k: v for k, v in payload.items() if k not in {"event_type", "severity", "source", "entry_id", "user_id"}}
        self.log(
            event_type,
            severity=str(payload.get("severity", "INFO")),
            source=str(payload.get("source", "event_bus")),
            user_id=str(payload.get("user_id", "local-user")),
            entry_id=payload.get("entry_id") or payload.get("id"),
            details=details,
        )

    def log(self, event_type: str, severity: str = "INFO", source: str = "application",
            user_id: str = "local-user", entry_id: str | None = None, details: dict | str | None = None) -> int:
        from src.database.db import get_connection, init_db

        init_db(self.db_path)
        severity = str(severity).upper()
        if severity not in {"INFO", "WARN", "ERROR", "CRITICAL"}:
            severity = "INFO"
        safe_details = _redact(details or {})
        if not isinstance(safe_details, dict):
            safe_details = {"message": str(safe_details)}
        signer = self._signer()
        with self._lock, get_connection(self.db_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            last = conn.execute(
                "SELECT sequence_number, entry_hash FROM audit_log ORDER BY sequence_number DESC LIMIT 1"
            ).fetchone()
            previous_hash = last["entry_hash"] if last and last["entry_hash"] else "0" * 64
            sequence_number = int(last["sequence_number"]) + 1 if last else 1
            entry_data = {
                "sequence_number": sequence_number,
                "timestamp": _utc_now(),
                "event_type": str(event_type)[:128],
                "severity": severity,
                "user_id": str(user_id)[:128],
                "source": str(source)[:128],
                "entry_id": None if entry_id is None else str(entry_id)[:128],
                "details": safe_details,
                "previous_hash": previous_hash,
                "key_id": signer.identity.key_id,
            }
            canonical = self._canonical(entry_data)
            entry_hash = hashlib.sha256(canonical).hexdigest()
            signed_payload = canonical + b"|" + entry_hash.encode("ascii")
            signature = signer.sign(signed_payload)
            conn.execute(
                "INSERT OR IGNORE INTO audit_keys(key_id, algorithm, public_key, created_at) VALUES (?, ?, ?, ?)",
                (signer.identity.key_id, signer.identity.algorithm, signer.identity.public_key_b64, _utc_now()),
            )
            cursor = conn.execute(
                """
                INSERT INTO audit_log(
                    sequence_number, id, action, timestamp, entry_id, details, signature,
                    event_type, severity, user_id, source, previous_hash, entry_hash,
                    entry_data, public_key, key_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sequence_number, sequence_number, entry_data["event_type"], entry_data["timestamp"],
                    entry_data["entry_id"], json.dumps(safe_details, ensure_ascii=False, sort_keys=True), signature,
                    entry_data["event_type"], severity, entry_data["user_id"], entry_data["source"],
                    previous_hash, entry_hash, canonical, signer.identity.public_key_b64, signer.identity.key_id,
                ),
            )
            conn.commit()
        self.rotate_if_needed()
        return int(cursor.lastrowid or sequence_number)

    def rotate_if_needed(self) -> None:
        from src.database.db import get_connection
        with self._lock, get_connection(self.db_path) as conn:
            count = int(conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0])
            if count <= self.max_entries:
                return
            remove_count = count - self.max_entries
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY sequence_number ASC LIMIT ?",
                (remove_count,),
            ).fetchall()
            for row in rows:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO audit_log_archive(
                        sequence_number, id, action, timestamp, entry_id, details, signature,
                        event_type, severity, user_id, source, previous_hash, entry_hash,
                        entry_data, public_key, key_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    tuple(row),
                )
            conn.execute(
                "DELETE FROM audit_log WHERE sequence_number IN (SELECT sequence_number FROM audit_log ORDER BY sequence_number ASC LIMIT ?)",
                (remove_count,),
            )
            conn.commit()

    def query(self, limit: int = 50, offset: int = 0, event_type: str | None = None,
              severity: str | None = None, search: str | None = None) -> list[dict]:
        from src.database.db import get_connection, init_db
        init_db(self.db_path)
        clauses = []
        params: list[Any] = []
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if search:
            clauses.append("(event_type LIKE ? OR source LIKE ? OR details LIKE ?)")
            wildcard = f"%{search}%"
            params.extend([wildcard, wildcard, wildcard])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        sql = f"SELECT * FROM audit_log{where} ORDER BY sequence_number DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(1000, int(limit))), max(0, int(offset))])
        with get_connection(self.db_path) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

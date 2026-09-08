from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from urllib.parse import urlparse
from datetime import datetime, timedelta

from src.core.events import EventBus
from src.core.vault.encryption_service import EncryptionService
from src.core.vault.search_service import SearchService


class EntryManager:
    def __init__(self, db_path, key_manager, event_bus: EventBus | None = None):
        self.db_path = db_path
        self.key_manager = key_manager
        self.event_bus = event_bus or EventBus()
        self.encryption = EncryptionService(key_manager)
        self.search_service = SearchService()

    def _connect(self):
        from src.database.db import get_connection
        return get_connection(self.db_path)

    def _prepare(self, data: dict, existing: dict | None = None) -> dict:
        if not isinstance(data, dict):
            raise ValueError("Invalid entry data")
        payload = dict(existing or {})
        payload.update(data)
        title = str(payload.get("title") or "").strip()
        password = str(payload.get("password") or "")
        if not title:
            raise ValueError("Title is required")
        if not password:
            raise ValueError("Password is required")
        payload["title"] = title
        payload["username"] = str(payload.get("username") or "")
        payload["password"] = password
        payload["url"] = str(payload.get("url") or "")
        payload["notes"] = str(payload.get("notes") or "")
        payload["tags"] = payload.get("tags") or ""
        payload["category"] = str(payload.get("category") or "General")
        parsed_url = urlparse(payload["url"]) if payload["url"] else None
        payload["favicon_url"] = f"{parsed_url.scheme}://{parsed_url.netloc}/favicon.ico" if parsed_url and parsed_url.scheme and parsed_url.netloc else ""
        payload.setdefault("totp_secret", None)
        payload.setdefault("sharing_metadata", {})
        return payload

    def _tag_index(self, tags) -> str:
        if isinstance(tags, str):
            values = [item.strip() for item in tags.replace(";", ",").split(",") if item.strip()]
        else:
            values = [str(item).strip() for item in (tags or []) if str(item).strip()]
        key = self.key_manager.get_encryption_key()
        tokens = []
        for value in sorted(set(item.casefold() for item in values)):
            token = hmac.new(key, b"tag-index\0" + value.encode("utf-8"), hashlib.sha256).hexdigest()
            tokens.append(token)
        return ";".join(tokens)

    def create_entry(self, data_dict: dict) -> str:
        payload = self._prepare(data_dict)
        entry_id = str(uuid.uuid4())
        now = datetime.now().isoformat()
        payload["id"] = entry_id
        payload["created_at"] = now
        payload["updated_at"] = now
        payload["version"] = 1
        encrypted = self.encryption.encrypt_entry(payload)
        tags_index = self._tag_index(payload.get("tags"))
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO vault_entries(id, encrypted_data, created_at, updated_at, tags, tags_index) VALUES (?, ?, ?, ?, ?, ?)",
                    (entry_id, encrypted, now, now, tags_index, tags_index),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise RuntimeError("Entry could not be created")
        self.event_bus.publish("EntryCreated", {"entry_id": entry_id})
        return entry_id

    def get_entry(self, entry_id: str) -> dict:
        with self._connect() as conn:
            row = conn.execute("SELECT encrypted_data FROM vault_entries WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            raise ValueError("Entry is unavailable")
        try:
            return self.encryption.decrypt_entry(row["encrypted_data"])
        except Exception:
            raise ValueError("Entry is unavailable")

    def get_all_entries(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT encrypted_data FROM vault_entries ORDER BY updated_at DESC").fetchall()
        entries = []
        for row in rows:
            try:
                entries.append(self.encryption.decrypt_entry(row["encrypted_data"]))
            except Exception:
                continue
        entries.sort(key=lambda item: str(item.get("title", "")).casefold())
        return entries

    def update_entry(self, entry_id: str, data_dict: dict) -> bool:
        try:
            existing = self.get_entry(entry_id)
        except ValueError:
            return False
        payload = self._prepare(data_dict, existing)
        now = datetime.now().isoformat()
        payload["id"] = existing.get("id", entry_id)
        payload["created_at"] = existing.get("created_at", now)
        payload["updated_at"] = now
        payload["version"] = int(existing.get("version", 1)) + 1
        encrypted = self.encryption.encrypt_entry(payload)
        tags_index = self._tag_index(payload.get("tags"))
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "UPDATE vault_entries SET encrypted_data = ?, updated_at = ?, tags = ?, tags_index = ? WHERE id = ?",
                    (encrypted, now, tags_index, tags_index, entry_id),
                )
                if cursor.rowcount != 1:
                    conn.rollback()
                    return False
                conn.commit()
            except Exception:
                conn.rollback()
                raise RuntimeError("Entry could not be updated")
        self.event_bus.publish("EntryUpdated", {"entry_id": entry_id})
        return True

    def delete_entry(self, entry_id: str, soft_delete: bool = True) -> bool:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT encrypted_data FROM vault_entries WHERE id = ?", (entry_id,)).fetchone()
                if row is None:
                    conn.rollback()
                    return False
                if soft_delete:
                    deleted_at = datetime.now()
                    expires_at = (deleted_at + timedelta(days=30)).timestamp()
                    conn.execute(
                        "INSERT OR REPLACE INTO deleted_entries(id, original_id, title, deleted_data, deleted_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (str(uuid.uuid4()), entry_id, "", row["encrypted_data"], deleted_at.isoformat(), expires_at),
                    )
                conn.execute("DELETE FROM vault_entries WHERE id = ?", (entry_id,))
                conn.commit()
            except Exception:
                conn.rollback()
                raise RuntimeError("Entry could not be deleted")
        self.event_bus.publish("EntryDeleted", {"entry_id": entry_id, "soft_delete": soft_delete})
        return True

    def apply_import(self, create_entries: list[dict], update_entries: list[tuple[str, dict]], replace: bool = False) -> dict:
        created_ids = []
        updated_ids = []
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                if replace:
                    conn.execute("DELETE FROM vault_entries")
                for data in create_entries:
                    payload = self._prepare(data)
                    entry_id = str(uuid.uuid4())
                    now = datetime.now().isoformat()
                    payload.update({
                        "id": entry_id,
                        "created_at": now,
                        "updated_at": now,
                        "version": 1,
                    })
                    encrypted = self.encryption.encrypt_entry(payload)
                    tags_index = self._tag_index(payload.get("tags"))
                    conn.execute(
                        "INSERT INTO vault_entries(id, encrypted_data, created_at, updated_at, tags, tags_index) VALUES (?, ?, ?, ?, ?, ?)",
                        (entry_id, encrypted, now, now, tags_index, tags_index),
                    )
                    created_ids.append(entry_id)
                for entry_id, data in update_entries:
                    row = conn.execute(
                        "SELECT encrypted_data FROM vault_entries WHERE id = ?", (entry_id,)
                    ).fetchone()
                    if row is None:
                        raise ValueError("Entry is unavailable")
                    existing = self.encryption.decrypt_entry(row["encrypted_data"])
                    payload = self._prepare(data, existing)
                    now = datetime.now().isoformat()
                    payload.update({
                        "id": existing.get("id", entry_id),
                        "created_at": existing.get("created_at", now),
                        "updated_at": now,
                        "version": int(existing.get("version", 1)) + 1,
                    })
                    encrypted = self.encryption.encrypt_entry(payload)
                    tags_index = self._tag_index(payload.get("tags"))
                    cursor = conn.execute(
                        "UPDATE vault_entries SET encrypted_data = ?, updated_at = ?, tags = ?, tags_index = ? WHERE id = ?",
                        (encrypted, now, tags_index, tags_index, entry_id),
                    )
                    if cursor.rowcount != 1:
                        raise ValueError("Entry is unavailable")
                    updated_ids.append(entry_id)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise RuntimeError("Import could not be applied") from exc
        for entry_id in created_ids:
            self.event_bus.publish("EntryCreated", {"entry_id": entry_id, "source": "import"})
        for entry_id in updated_ids:
            self.event_bus.publish("EntryUpdated", {"entry_id": entry_id, "source": "import"})
        return {"created_ids": created_ids, "updated_ids": updated_ids}

    def search_entries(self, query: str, **filters) -> list[dict]:
        entries = self.get_all_entries()
        return self.search_service.search(entries, query, **filters)

    def cleanup_deleted_entries(self) -> int:
        now = time.time()
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM deleted_entries WHERE expires_at < ?", (now,))
            conn.commit()
            return int(cursor.rowcount)

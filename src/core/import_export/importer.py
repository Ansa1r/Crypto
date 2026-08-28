from __future__ import annotations

import json
import re
import time
from pathlib import Path

from src.core.import_export.formats.bitwarden import BitwardenFormat
from src.core.import_export.formats.csv_format import CSVFormat
from src.core.import_export.formats.lastpass import LastPassFormat
from src.core.import_export.formats.native_json import NativeJSONFormat


class VaultImporter:
    MAX_FILE_SIZE = 10 * 1024 * 1024
    TIMEOUT_SECONDS = 30

    def __init__(self, entry_manager, audit_logger=None, db_path=None):
        self.entry_manager = entry_manager
        self.audit_logger = audit_logger
        self.db_path = db_path or getattr(entry_manager, "db_path", None)

    def _history(self, format_name: str, result: dict, path) -> None:
        if not self.db_path:
            return
        try:
            import hashlib
            from datetime import datetime, timezone
            from src.database.db import get_connection
            target = Path(path)
            checksum = hashlib.sha256(target.read_bytes()).hexdigest()
            with get_connection(self.db_path) as conn:
                conn.execute(
                    "INSERT INTO import_export_history(operation_type, format, encryption_method, entry_count, file_size, checksum, verification_status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    ("import", format_name, "source-dependent", int(result.get("created", 0)) + int(result.get("updated", 0)), target.stat().st_size, checksum, "verified", datetime.now(timezone.utc).isoformat()),
                )
                conn.commit()
        except Exception:
            pass

    @staticmethod
    def sanitize(value: str, max_length: int = 10000) -> str:
        text = str(value or "")[:max_length]
        text = re.sub(r"(?is)<script.*?>.*?</script>", "", text)
        text = re.sub(r"(?i)javascript\s*:", "", text)
        text = "".join(ch for ch in text if ch in "\n\r\t" or ord(ch) >= 32)
        return text

    @classmethod
    def sanitize_entry(cls, entry: dict) -> dict:
        if not isinstance(entry, dict):
            raise ValueError("Invalid entry")
        title = cls.sanitize(entry.get("title", "Untitled"), 512).strip() or "Untitled"
        return {
            "title": title,
            "username": cls.sanitize(entry.get("username", ""), 2048),
            "password": cls.sanitize(entry.get("password", ""), 4096),
            "url": cls.sanitize(entry.get("url", ""), 4096),
            "notes": cls.sanitize(entry.get("notes", ""), 10000),
            "tags": cls.sanitize(entry.get("tags", ""), 2048),
            "category": cls.sanitize(entry.get("category", "General"), 128) or "General",
        }

    def detect_format(self, path) -> str:
        target = Path(path)
        raw = target.read_text(encoding="utf-8-sig", errors="replace")
        stripped = raw.lstrip()
        if stripped.startswith("{"):
            data = json.loads(raw)
            if data.get("cryptosafe_export"):
                return "native-json"
            if "items" in data:
                return "bitwarden-json"
        header = raw.splitlines()[0].lower() if raw.splitlines() else ""
        if all(name in header for name in ("url", "username", "password")) and "extra" in header:
            return "lastpass-csv"
        return "csv"

    def parse(self, path, password: str | None = None, format_name: str | None = None) -> list[dict]:
        target = Path(path)
        if target.stat().st_size > self.MAX_FILE_SIZE:
            raise ValueError("Import file exceeds 10 MB limit")
        text = target.read_text(encoding="utf-8-sig", errors="strict")
        format_name = format_name or self.detect_format(path)
        if format_name == "native-json":
            if not password:
                raise ValueError("Password is required for encrypted import")
            entries = NativeJSONFormat.decrypt(json.loads(text), password)
        elif format_name == "bitwarden-json":
            entries = BitwardenFormat.loads(text)
        elif format_name == "lastpass-csv":
            entries = LastPassFormat.loads(text)
        elif format_name == "csv":
            entries = CSVFormat.loads(text)
        else:
            raise ValueError("Unsupported import format")
        return [self.sanitize_entry(entry) for entry in entries]

    def import_file(self, path, password: str | None = None, format_name: str | None = None,
                    mode: str = "merge", duplicate_policy: str = "skip", dry_run: bool = False) -> dict:
        started = time.monotonic()
        entries = self.parse(path, password, format_name)
        if time.monotonic() - started > self.TIMEOUT_SECONDS:
            raise TimeoutError("Import parsing exceeded 30 seconds")
        existing = self.entry_manager.get_all_entries()
        index = {(str(item.get("title", "")).casefold(), str(item.get("username", "")).casefold()): item for item in existing}
        plan = {"create": [], "update": [], "skip": []}
        for entry in entries:
            key = (entry["title"].casefold(), entry["username"].casefold())
            current = index.get(key)
            if current is None:
                plan["create"].append(entry)
            elif duplicate_policy == "update":
                plan["update"].append((current["id"], entry))
            elif duplicate_policy == "duplicate":
                plan["create"].append(entry)
            else:
                plan["skip"].append(entry)
        if dry_run or mode == "dry-run":
            return {"dry_run": True, "created": len(plan["create"]), "updated": len(plan["update"]), "skipped": len(plan["skip"]), "entries": entries}
        if mode == "replace":
            for item in existing:
                self.entry_manager.delete_entry(item["id"], soft_delete=False)
            plan["create"] = entries
            plan["update"] = []
            plan["skip"] = []
        elif mode != "merge":
            raise ValueError("Import mode must be merge, replace or dry-run")
        for entry in plan["create"]:
            self.entry_manager.create_entry(entry)
        for entry_id, entry in plan["update"]:
            self.entry_manager.update_entry(entry_id, entry)
        resolved_format = format_name or self.detect_format(path)
        result = {"dry_run": False, "created": len(plan["create"]), "updated": len(plan["update"]), "skipped": len(plan["skip"])}
        self._history(resolved_format, result, path)
        if self.audit_logger:
            self.audit_logger.log("VaultImported", source="importer", details={
                "format": resolved_format,
                "created": result["created"], "updated": result["updated"], "skipped": result["skipped"],
            })
        return result

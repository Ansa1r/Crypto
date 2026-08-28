from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from src.core.import_export.formats.bitwarden import BitwardenFormat
from src.core.import_export.formats.csv_format import CSVFormat
from src.core.import_export.formats.lastpass import LastPassFormat
from src.core.import_export.formats.native_json import NativeJSONFormat


class VaultExporter:
    def __init__(self, entry_manager, audit_logger=None, db_path=None):
        self.entry_manager = entry_manager
        self.audit_logger = audit_logger
        self.db_path = db_path or getattr(entry_manager, "db_path", None)

    def _entries(self, entry_ids=None) -> list[dict]:
        entries = self.entry_manager.get_all_entries()
        if entry_ids is None:
            return entries
        wanted = {str(value) for value in entry_ids}
        return [entry for entry in entries if str(entry.get("id")) in wanted]

    def _history(self, operation: str, format_name: str, encryption: str, count: int, path: Path, checksum: str) -> None:
        if self.db_path:
            try:
                from src.database.db import get_connection
                with get_connection(self.db_path) as conn:
                    conn.execute(
                        "INSERT INTO import_export_history(operation_type, format, encryption_method, entry_count, file_size, checksum, verification_status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (operation, format_name, encryption, count, path.stat().st_size, checksum, "verified", datetime.now(timezone.utc).isoformat()),
                    )
                    conn.commit()
            except Exception:
                pass
        if self.audit_logger:
            self.audit_logger.log("VaultExported", source="exporter", details={"format": format_name, "entry_count": count, "encrypted": encryption != "none"})

    def export_native(self, path, password: str, entry_ids=None, include_notes: bool = True,
                      compress: bool = False, key_bits: int = 256) -> str:
        entries = self._entries(entry_ids)
        package = NativeJSONFormat.encrypt(entries, password, include_notes, compress, key_bits)
        target = Path(path)
        target.write_text(json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8")
        checksum = hashlib.sha256(target.read_bytes()).hexdigest()
        self._history("export", "native-json", f"AES-{key_bits}-GCM", len(entries), target, checksum)
        return str(target)

    def export_csv(self, path, entry_ids=None, password: str | None = None, allow_plaintext: bool = False) -> str:
        entries = self._entries(entry_ids)
        text = CSVFormat.dumps(entries)
        target = Path(path)
        if password:
            package = NativeJSONFormat.encrypt([{"csv": text}], password, include_notes=True)
            target.write_text(json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8")
            encryption = "AES-256-GCM"
        elif allow_plaintext:
            target.write_text(text, encoding="utf-8", newline="")
            encryption = "none"
        else:
            raise PermissionError("Plaintext CSV export requires allow_plaintext=True")
        checksum = hashlib.sha256(target.read_bytes()).hexdigest()
        self._history("export", "csv", encryption, len(entries), target, checksum)
        return str(target)

    def export_bitwarden(self, path, entry_ids=None, allow_plaintext: bool = False) -> str:
        if not allow_plaintext:
            raise PermissionError("Bitwarden compatibility export is plaintext; explicit approval is required")
        entries = self._entries(entry_ids)
        target = Path(path)
        target.write_text(BitwardenFormat.dumps(entries), encoding="utf-8")
        checksum = hashlib.sha256(target.read_bytes()).hexdigest()
        self._history("export", "bitwarden-json", "none", len(entries), target, checksum)
        return str(target)

    def export_lastpass(self, path, entry_ids=None, allow_plaintext: bool = False) -> str:
        if not allow_plaintext:
            raise PermissionError("LastPass compatibility export is plaintext; explicit approval is required")
        entries = self._entries(entry_ids)
        target = Path(path)
        target.write_text(LastPassFormat.dumps(entries), encoding="utf-8", newline="")
        checksum = hashlib.sha256(target.read_bytes()).hexdigest()
        self._history("export", "lastpass-csv", "none", len(entries), target, checksum)
        return str(target)

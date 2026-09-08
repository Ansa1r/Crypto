import json

import pytest

from src.core.import_export.exporter import VaultExporter
from src.core.import_export.formats.native_json import NativeJSONFormat
from src.core.import_export.importer import VaultImporter
from src.core.key_manager import KeyManager
from src.core.vault.entry_manager import EntryManager
from src.database.db import close_pool, init_db, set_master_password
from src.core.session import session_keys


def test_export_import_dry_run(tmp_path):
    db = tmp_path / "vault.db"
    init_db(db)
    set_master_password("Strong-Vault!2026", db)
    manager = EntryManager(db, KeyManager().bind_database(db))
    manager.create_entry({"title": "Mail", "username": "max", "password": "secret"})
    path = tmp_path / "vault.json"
    VaultExporter(manager).export_native(path, "ExportPassword!123")
    result = VaultImporter(manager).import_file(path, password="ExportPassword!123", mode="dry-run")
    assert result["dry_run"]
    assert result["skipped"] == 1
    session_keys.clear(db)
    close_pool(db)


def test_replace_import_rolls_back_on_invalid_entry(tmp_path):
    db = tmp_path / "vault.db"
    init_db(db)
    set_master_password("Strong-Vault!2026", db)
    manager = EntryManager(db, KeyManager().bind_database(db))
    manager.create_entry({"title": "Original", "username": "max", "password": "secret"})
    package = NativeJSONFormat.encrypt([
        {"title": "Valid", "password": "secret"},
        {"title": "Invalid", "password": ""},
    ], "ExportPassword!123")
    path = tmp_path / "replace.json"
    path.write_text(json.dumps(package), encoding="utf-8")

    with pytest.raises(RuntimeError):
        VaultImporter(manager).import_file(
            path, password="ExportPassword!123", mode="replace"
        )

    entries = manager.get_all_entries()
    assert [entry["title"] for entry in entries] == ["Original"]
    session_keys.clear(db)
    close_pool(db)

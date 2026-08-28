from src.core.import_export.exporter import VaultExporter
from src.core.import_export.importer import VaultImporter
from src.core.key_manager import KeyManager
from src.core.vault.entry_manager import EntryManager
from src.database.db import init_db, set_master_password


def test_export_import_dry_run(tmp_path):
    db = tmp_path / "vault.db"
    init_db(db)
    set_master_password("StrongMasterPassword!123", db)
    manager = EntryManager(db, KeyManager().bind_database(db))
    manager.create_entry({"title": "Mail", "username": "max", "password": "secret"})
    path = tmp_path / "vault.json"
    VaultExporter(manager).export_native(path, "ExportPassword!123")
    result = VaultImporter(manager).import_file(path, password="ExportPassword!123", mode="dry-run")
    assert result["dry_run"]
    assert result["skipped"] == 1

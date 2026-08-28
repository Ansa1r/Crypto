from src.core.audit.audit_logger import AuditLogger
from src.core.audit.log_verifier import LogVerifier
from src.core.key_manager import KeyManager
from src.database.db import get_connection, init_db, set_master_password


def setup(tmp_path):
    db = tmp_path / "audit.db"
    init_db(db)
    set_master_password("StrongMasterPassword!123", db)
    return db, KeyManager().bind_database(db)


def test_signed_hash_chain_and_redaction(tmp_path):
    db, manager = setup(tmp_path)
    logger = AuditLogger(db, manager)
    logger.log("Login", details={"password": "do-not-store", "status": "ok"})
    logger.log("EntryCreated", entry_id="1", details={"title": "Mail"})
    result = LogVerifier(db).verify()
    assert result.valid
    assert result.checked_entries == 2
    with get_connection(db) as conn:
        details = conn.execute("SELECT details FROM audit_log WHERE sequence_number = 1").fetchone()[0]
    assert "do-not-store" not in details
    assert "[REDACTED]" in details


def test_tampering_is_detected(tmp_path):
    db, manager = setup(tmp_path)
    logger = AuditLogger(db, manager)
    logger.log("A")
    logger.log("B")
    with get_connection(db) as conn:
        conn.execute("UPDATE audit_log SET entry_hash = ? WHERE sequence_number = 1", ("0" * 64,))
        conn.commit()
    result = LogVerifier(db).verify()
    assert not result.valid

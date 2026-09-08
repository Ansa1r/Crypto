import json
from types import SimpleNamespace

import pytest

from src.core.audit.audit_logger import AuditLogger, REDACTED, _redact
from src.core.audit.log_formatters import AuditLogFormatter
from src.core.audit.log_signer import LogSigner
from src.core.audit.log_verifier import LogVerifier, VerificationResult
from src.core.key_manager import KeyManager
from src.database.db import close_pool, get_connection, init_db, set_master_password


def create_audit(tmp_path, name="audit.db"):
    db_path = tmp_path / name
    init_db(db_path)
    set_master_password("Audit-Key!2026", db_path)
    return db_path, AuditLogger(db_path, KeyManager().bind_database(db_path))


def test_redaction_signer_and_subscription(tmp_path):
    assert _redact({"password": "secret", "nested": [{"token": "x"}], "raw": b"abc"}) == {
        "password": REDACTED,
        "nested": [{"token": REDACTED}],
        "raw": "<bytes:3>",
    }
    assert _redact("x" * 3000).endswith("…")
    with pytest.raises(ValueError):
        LogSigner(b"short")
    signer = LogSigner(b"r" * 32)
    signature = signer.sign(b"payload")
    assert LogSigner.verify(b"payload", signature, signer.identity.public_key_b64)
    assert not LogSigner.verify(b"changed", signature, signer.identity.public_key_b64)

    subscriptions = []
    bus = SimpleNamespace(subscribe=lambda *args, **kwargs: subscriptions.append((args, kwargs)))
    db_path, logger = create_audit(tmp_path)
    logger.subscribe(bus)
    logger.subscribe(bus)
    assert len(subscriptions) == 1
    logger._on_event({"event_type": "AuditInternal"})
    logger._on_event({"event_type": "EntryViewed", "id": "1", "password": "hidden", "severity": "warn"})
    result = logger.query(event_type="EntryViewed", severity="warn", search="REDACTED")
    assert len(result) == 1
    assert result[0]["severity"] == "WARN"
    close_pool(db_path)


def test_audit_rotation_query_and_formats(tmp_path):
    db_path, logger = create_audit(tmp_path)
    logger.max_entries = 100
    for index in range(102):
        logger.log("Event", severity="invalid" if index == 0 else "INFO", details="message")
    with get_connection(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 100
        assert conn.execute("SELECT COUNT(*) FROM audit_log_archive").fetchone()[0] == 2
    rows = logger.query(limit=2, offset=-5)
    assert len(rows) == 2
    assert rows[0]["severity"] == "INFO"
    assert LogVerifier(db_path).verify(limit=10).valid

    entry = dict(rows[0])
    entry["entry_data"] = bytes(entry["entry_data"])
    signed = AuditLogFormatter.signed_json([entry], {"scope": "test"})
    assert json.loads(signed)["metadata"] == {"scope": "test"}
    assert "sequence_number" in AuditLogFormatter.csv_text([entry])
    pdf = AuditLogFormatter.pdf_bytes([entry] * 60)
    assert pdf.startswith(b"%PDF")
    json_path = tmp_path / "audit.json"
    csv_path = tmp_path / "audit.csv"
    pdf_path = tmp_path / "audit.pdf"
    assert AuditLogFormatter.write(json_path, [entry], "json") == str(json_path)
    assert AuditLogFormatter.write(csv_path, [entry], "csv") == str(csv_path)
    assert AuditLogFormatter.write(pdf_path, [entry], "pdf") == str(pdf_path)
    with pytest.raises(ValueError):
        AuditLogFormatter.write(tmp_path / "bad", [], "xml")
    close_pool(db_path)


def test_audit_verifier_failure_modes(tmp_path):
    result = VerificationResult(False, 1, 2, "reason")
    assert result.to_dict()["first_invalid_sequence"] == 2

    db_path, logger = create_audit(tmp_path, "chain.db")
    logger.log("One")
    logger.log("Two")
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT entry_data FROM audit_log WHERE sequence_number = 2").fetchone()
        data = json.loads(bytes(row[0]).decode("utf-8"))
        data["previous_hash"] = "f" * 64
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        conn.execute(
            "UPDATE audit_log SET entry_data = ?, entry_hash = ? WHERE sequence_number = 2",
            (canonical, __import__("hashlib").sha256(canonical).hexdigest()),
        )
        conn.commit()
    assert LogVerifier(db_path).verify().reason == "hash chain mismatch"
    close_pool(db_path)

    db_path, logger = create_audit(tmp_path, "genesis.db")
    logger.log("One")
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT entry_data FROM audit_log").fetchone()
        data = json.loads(bytes(row[0]).decode("utf-8"))
        data["previous_hash"] = "1" * 64
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        conn.execute("UPDATE audit_log SET entry_data = ?, entry_hash = ?", (canonical, __import__("hashlib").sha256(canonical).hexdigest()))
        conn.commit()
    assert LogVerifier(db_path).verify().reason == "invalid genesis previous hash"
    close_pool(db_path)

    db_path, logger = create_audit(tmp_path, "signature.db")
    logger.log("One")
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET signature = 'invalid'")
        conn.commit()
    assert LogVerifier(db_path).verify().reason == "signature verification failed"
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_log SET entry_data = X'FF'")
        conn.commit()
    assert "verification error" in LogVerifier(db_path).verify().reason
    close_pool(db_path)


def test_logger_requires_key_manager(tmp_path):
    db_path = tmp_path / "locked.db"
    init_db(db_path)
    logger = AuditLogger(db_path)
    with pytest.raises(RuntimeError):
        logger.log("NoKey")
    close_pool(db_path)

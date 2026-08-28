import json

from src.core.audit.log_formatters import AuditLogFormatter


def test_signed_json_and_csv_export(tmp_path):
    entries = [{
        "sequence_number": 1,
        "timestamp": "2026-01-01T00:00:00Z",
        "event_type": "Test",
        "severity": "INFO",
        "user_id": "local-user",
        "source": "test",
        "entry_id": None,
        "details": "{}",
        "entry_hash": "a",
        "previous_hash": "b",
        "signature": "sig",
        "public_key": "pub",
    }]
    json_path = tmp_path / "audit.json"
    csv_path = tmp_path / "audit.csv"
    AuditLogFormatter.write(json_path, entries, "json")
    AuditLogFormatter.write(csv_path, entries, "csv")
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["cryptosafe_audit_export"] is True
    assert payload["entries"][0]["signature"] == "sig"
    assert "sequence_number" in csv_path.read_text(encoding="utf-8")

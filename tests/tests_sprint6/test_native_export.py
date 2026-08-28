import copy

from src.core.import_export.formats.native_json import NativeJSONFormat


def test_encrypted_export_roundtrip():
    entries = [{"title": "Mail", "username": "max", "password": "secret", "notes": "note"}]
    package = NativeJSONFormat.encrypt(entries, "ExportPassword!123")
    assert "secret" not in str(package)
    restored = NativeJSONFormat.decrypt(package, "ExportPassword!123")
    assert restored == entries


def test_export_tampering_detected():
    package = NativeJSONFormat.encrypt([{"title": "A", "password": "x"}], "ExportPassword!123")
    modified = copy.deepcopy(package)
    modified["integrity"]["hash"] = "0" * 64
    try:
        NativeJSONFormat.decrypt(modified, "ExportPassword!123")
        assert False
    except ValueError:
        assert True

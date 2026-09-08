import json
import sys
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from src.core.import_export.exporter import VaultExporter
from src.core.import_export.formats.bitwarden import BitwardenFormat
from src.core.import_export.formats.csv_format import CSVFormat
from src.core.import_export.formats.lastpass import LastPassFormat
from src.core.import_export.formats.native_json import NativeJSONFormat
from src.core.import_export.importer import VaultImporter
from src.core.import_export.key_exchange import KeyExchangeService
from src.database.db import close_pool, get_connection, init_db


ENTRIES = [{
    "id": "1",
    "title": "Mail",
    "username": "alice",
    "password": "secret",
    "url": "https://example.com",
    "notes": "line one\nline two",
    "tags": "work",
    "category": "General",
}]


class EntryManager:
    def __init__(self, entries=None, db_path=None):
        self.entries = list(entries or [])
        self.db_path = db_path
        self.applied = None

    def get_all_entries(self):
        return list(self.entries)

    def apply_import(self, created, updated, replace=False):
        self.applied = (created, updated, replace)


def test_compatibility_formats_round_trip_and_defaults():
    bitwarden = BitwardenFormat.loads(BitwardenFormat.dumps(ENTRIES))
    assert bitwarden[0]["title"] == "Mail"
    assert bitwarden[0]["url"] == "https://example.com"
    assert BitwardenFormat.loads("[]") == []
    minimal = BitwardenFormat.loads(json.dumps({"items": [{"name": "Only"}]}))
    assert minimal[0]["username"] == ""

    csv_text = CSVFormat.dumps(ENTRIES)
    assert CSVFormat.loads(csv_text)[0]["notes"] == "line one\nline two"
    semicolon = "title;username;password;url;notes;tags;category\nSite;u;p;https://x.io;;;General\n"
    assert CSVFormat.loads(semicolon)[0]["title"] == "Site"
    assert CSVFormat.loads("title\nOnly\n")[0]["title"] == "Only"

    lastpass = LastPassFormat.loads(LastPassFormat.dumps(ENTRIES))
    assert lastpass[0]["category"] == "LastPass"
    assert LastPassFormat.loads("url,username,password,extra,name,grouping,fav\n,,,,,,\n")[0]["title"] == "Untitled"


def test_native_format_validation_and_compression():
    with pytest.raises(ValueError):
        NativeJSONFormat._derive("", b"salt")
    with pytest.raises(ValueError):
        NativeJSONFormat.encrypt([], "Export-Key!2026", key_bits=192)
    package = NativeJSONFormat.encrypt(ENTRIES, "Export-Key!2026", include_notes=False, compress=True, key_bits=128)
    restored = NativeJSONFormat.decrypt(package, "Export-Key!2026")
    assert "notes" not in restored[0]
    invalid = dict(package)
    invalid["cryptosafe_export"] = False
    with pytest.raises(ValueError):
        NativeJSONFormat.decrypt(invalid, "Export-Key!2026")
    invalid = json.loads(json.dumps(package))
    invalid["encryption"]["iterations"] = 1
    with pytest.raises(ValueError):
        NativeJSONFormat.decrypt(invalid, "Export-Key!2026")
    invalid = json.loads(json.dumps(package))
    invalid["integrity"]["hash"] = "0"
    with pytest.raises(ValueError):
        NativeJSONFormat.decrypt(invalid, "Export-Key!2026")
    invalid = json.loads(json.dumps(package))
    invalid["integrity"]["signature"] = "0"
    with pytest.raises(ValueError):
        NativeJSONFormat.decrypt(invalid, "Export-Key!2026")


def test_exporter_all_formats_history_and_selection(tmp_path):
    db_path = tmp_path / "export.db"
    init_db(db_path)
    audit = SimpleNamespace(events=[], log=lambda *args, **kwargs: audit.events.append((args, kwargs)))
    manager = EntryManager(ENTRIES + [{**ENTRIES[0], "id": "2", "title": "Other"}], db_path)
    exporter = VaultExporter(manager, audit, db_path)
    native_path = tmp_path / "vault.json"
    csv_encrypted = tmp_path / "vault.csv.enc"
    csv_plain = tmp_path / "vault.csv"
    bitwarden_path = tmp_path / "bitwarden.json"
    lastpass_path = tmp_path / "lastpass.csv"

    assert exporter.export_native(native_path, "Export-Key!2026", ["1"], compress=True) == str(native_path)
    assert NativeJSONFormat.decrypt(json.loads(native_path.read_text(encoding="utf-8")), "Export-Key!2026")[0]["id"] == "1"
    assert exporter.export_csv(csv_encrypted, password="Export-Key!2026") == str(csv_encrypted)
    assert exporter.export_csv(csv_plain, allow_plaintext=True) == str(csv_plain)
    with pytest.raises(PermissionError):
        exporter.export_csv(tmp_path / "blocked.csv")
    with pytest.raises(PermissionError):
        exporter.export_bitwarden(bitwarden_path)
    with pytest.raises(PermissionError):
        exporter.export_lastpass(lastpass_path)
    exporter.export_bitwarden(bitwarden_path, allow_plaintext=True)
    exporter.export_lastpass(lastpass_path, allow_plaintext=True)
    assert BitwardenFormat.loads(bitwarden_path.read_text(encoding="utf-8"))[0]["title"] == "Mail"
    assert LastPassFormat.loads(lastpass_path.read_text(encoding="utf-8"))[0]["title"] == "Mail"
    with get_connection(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM import_export_history").fetchone()[0] == 5
    assert len(audit.events) == 5
    close_pool(db_path)


def test_importer_detection_parse_plans_and_history(monkeypatch, tmp_path):
    db_path = tmp_path / "import.db"
    init_db(db_path)
    manager = EntryManager(ENTRIES, db_path)
    audit = SimpleNamespace(events=[], log=lambda *args, **kwargs: audit.events.append((args, kwargs)))
    importer = VaultImporter(manager, audit, db_path)
    native = tmp_path / "native.json"
    native.write_text(json.dumps(NativeJSONFormat.encrypt(ENTRIES, "Import-Key!2026")), encoding="utf-8")
    bitwarden = tmp_path / "bitwarden.json"
    bitwarden.write_text(BitwardenFormat.dumps(ENTRIES), encoding="utf-8")
    lastpass = tmp_path / "lastpass.csv"
    lastpass.write_text(LastPassFormat.dumps(ENTRIES), encoding="utf-8")
    csv_path = tmp_path / "plain.csv"
    csv_path.write_text(CSVFormat.dumps(ENTRIES), encoding="utf-8")
    assert importer.detect_format(native) == "native-json"
    assert importer.detect_format(bitwarden) == "bitwarden-json"
    assert importer.detect_format(lastpass) == "lastpass-csv"
    assert importer.detect_format(csv_path) == "csv"
    with pytest.raises(ValueError):
        importer.parse(native)
    assert importer.parse(native, "Import-Key!2026")[0]["title"] == "Mail"
    assert importer.parse(bitwarden)[0]["category"] == "Bitwarden"
    assert importer.parse(lastpass)[0]["category"] == "LastPass"
    assert importer.parse(csv_path)[0]["title"] == "Mail"
    with pytest.raises(ValueError):
        importer.parse(csv_path, format_name="unknown")
    dry = importer.import_file(csv_path, mode="dry-run", duplicate_policy="skip")
    assert dry == {"dry_run": True, "created": 0, "updated": 0, "skipped": 1, "entries": dry["entries"]}
    result = importer.import_file(csv_path, duplicate_policy="update")
    assert result["updated"] == 1
    assert manager.applied[1][0][0] == "1"
    result = importer.import_file(csv_path, duplicate_policy="duplicate")
    assert result["created"] == 1
    result = importer.import_file(csv_path, mode="replace")
    assert manager.applied[2]
    with pytest.raises(ValueError):
        importer.import_file(csv_path, mode="invalid")
    assert audit.events
    with get_connection(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM import_export_history").fetchone()[0] == 3

    assert "alert(1)" not in importer.sanitize("<script>alert(1)</script>javascript:test\x00")
    assert importer.sanitize_entry({"title": " "})["title"] == "Untitled"
    with pytest.raises(ValueError):
        importer.sanitize_entry("bad")
    monkeypatch.setattr(VaultImporter, "MAX_FILE_SIZE", 1)
    with pytest.raises(ValueError):
        importer.parse(csv_path)
    close_pool(db_path)


def test_importer_timeout(monkeypatch, tmp_path):
    path = tmp_path / "entries.csv"
    path.write_text(CSVFormat.dumps(ENTRIES), encoding="utf-8")
    importer = VaultImporter(EntryManager())
    values = iter([0.0, 31.0])
    monkeypatch.setattr("src.core.import_export.importer.time.monotonic", lambda: next(values))
    with pytest.raises(TimeoutError):
        importer.import_file(path)


def test_key_exchange_keys_contacts_and_qr(tmp_path):
    with pytest.raises(ValueError):
        KeyExchangeService.generate_rsa_keypair(1024)
    private_rsa, public_rsa = KeyExchangeService.generate_rsa_keypair()
    private_ec, public_ec = KeyExchangeService.generate_ec_keypair()
    assert private_rsa.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert private_ec.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert KeyExchangeService.fingerprint(public_rsa) == KeyExchangeService.fingerprint(public_rsa.decode("ascii"))

    db_path = tmp_path / "keys.db"
    init_db(db_path)
    service = KeyExchangeService(db_path)
    first = service.save_contact("Alice", "alice@example.com", public_rsa)
    revoked = service.save_contact("Revoked", "old", public_rsa, revoked=True)
    assert [item["id"] for item in service.list_contacts()] == [first]
    assert len(service.list_contacts(include_revoked=True)) == 2
    assert service.revoke_contact_key(first)
    replacement = service.rotate_contact_key(first, public_ec)
    assert replacement != first
    assert not service.revoke_contact_key(99999)
    with pytest.raises(ValueError):
        service.rotate_contact_key(99999, public_ec)
    with pytest.raises(ValueError):
        KeyExchangeService().save_contact("A", "B", public_ec)
    assert KeyExchangeService().list_contacts() == []
    with pytest.raises(ValueError):
        KeyExchangeService().revoke_contact_key(1)
    with pytest.raises(ValueError):
        KeyExchangeService().rotate_contact_key(1, public_ec)

    payload = service.make_qr_payload("entry", "x" * 2000, validity_seconds=1)
    parsed = service.parse_qr_payload(payload)
    assert parsed["type"] == "entry"
    chunks = service.chunk_payload(payload, 128)
    assert service.join_chunks(list(reversed(chunks))) == payload
    assert service.consume_qr_payload(payload)["data"] == "x" * 2000
    with pytest.raises(ValueError):
        service.consume_qr_payload(payload)
    with pytest.raises(ValueError):
        service.join_chunks([])
    with pytest.raises(ValueError):
        service.join_chunks(chunks[:-1])
    tampered = json.loads(chunks[0])
    tampered["checksum"] = "0"
    with pytest.raises(ValueError):
        service.join_chunks([json.dumps(tampered)] + chunks[1:])
    envelope = json.loads(payload)
    envelope["checksum"] = "0"
    with pytest.raises(ValueError):
        service.parse_qr_payload(json.dumps(envelope))
    expired = json.loads(service.make_qr_payload("entry", "x"))
    expired["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    body = {key: value for key, value in expired.items() if key != "checksum"}
    expired["checksum"] = __import__("hashlib").sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    with pytest.raises(ValueError):
        service.parse_qr_payload(json.dumps(expired))
    assert KeyExchangeService().consume_qr_payload(KeyExchangeService.make_qr_payload("text", "data"))["data"] == "data"
    png = service.qr_png("payload", "H")
    assert png.startswith(b"\x89PNG")
    close_pool(db_path)


def test_key_exchange_scanners(monkeypatch, tmp_path):
    class Capture:
        def __init__(self, opened=True, frames=None):
            self.opened = opened
            self.frames = iter(frames or [])
            self.released = False

        def isOpened(self):
            return self.opened

        def read(self):
            return next(self.frames, (False, None))

        def release(self):
            self.released = True

    class Detector:
        def detectAndDecode(self, frame):
            return ("decoded", object(), None) if frame == "qr" else ("", None, None)

    image_path = tmp_path / "qr.png"
    image_path.write_bytes(b"image")
    capture = Capture(True, [(False, None), (True, "qr")])
    cv2 = SimpleNamespace(VideoCapture=lambda index: capture, QRCodeDetector=Detector, imread=lambda path: "qr")
    monkeypatch.setitem(sys.modules, "cv2", cv2)
    assert KeyExchangeService.scan_qr_camera() == "decoded"
    assert capture.released
    assert KeyExchangeService.scan_qr_image(image_path) == "decoded"

    capture = Capture(False)
    cv2.VideoCapture = lambda index: capture
    with pytest.raises(RuntimeError):
        KeyExchangeService.scan_qr_camera()
    assert capture.released
    cv2.imread = lambda path: None
    with pytest.raises(ValueError):
        KeyExchangeService.scan_qr_image(image_path)
    cv2.imread = lambda path: "empty"
    with pytest.raises(ValueError):
        KeyExchangeService.scan_qr_image(image_path)

    capture = Capture(True, [])
    cv2.VideoCapture = lambda index: capture
    values = iter([0.0, 2.0])
    monkeypatch.setitem(sys.modules, "time", SimpleNamespace(monotonic=lambda: next(values)))
    with pytest.raises(TimeoutError):
        KeyExchangeService.scan_qr_camera(timeout_seconds=1)

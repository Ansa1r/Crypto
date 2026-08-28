from src.core.import_export.key_exchange import KeyExchangeService
from src.core.import_export.sharing_service import SharingService
from src.database.db import init_db


ENTRY = {"id": "1", "title": "Mail", "username": "max", "password": "secret"}


def test_password_share_roundtrip():
    service = SharingService()
    package = service.create_password_share(ENTRY, "SharePassword!123", "friend", "read", 1)
    assert service.open_password_share(package, "SharePassword!123")["password"] == "secret"


def test_rsa_and_ec_sharing():
    service = SharingService()
    rsa_private, rsa_public = KeyExchangeService.generate_rsa_keypair()
    rsa_package = service.create_rsa_share(ENTRY, rsa_public, "friend", "read", 1)
    assert service.open_rsa_share(rsa_package, rsa_private)["title"] == "Mail"
    ec_private, ec_public = KeyExchangeService.generate_ec_keypair()
    ec_package = service.create_ec_share(ENTRY, ec_public, "friend", "edit", 1)
    assert service.open_ec_share(ec_package, ec_private)["username"] == "max"


def test_qr_replay_protection(tmp_path):
    db = tmp_path / "qr.db"
    init_db(db)
    service = KeyExchangeService(db)
    payload = service.make_qr_payload("contact", "data", 60)
    assert service.consume_qr_payload(payload)["data"] == "data"
    try:
        service.consume_qr_payload(payload)
        assert False
    except ValueError as exc:
        assert "already" in str(exc).lower()

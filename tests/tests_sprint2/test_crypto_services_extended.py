import json
import time
from types import SimpleNamespace

import pytest

from src.core.crypto import keychain_integration
from src.core.crypto.key_derivation import KeyDerivation, KeyPurpose, KeyType
from src.core.crypto.key_storage import KeyStorage
from src.core.crypto.keychain_integration import KeychainIntegration
from src.core.crypto.mfa_manager import MFAManager
from src.core.crypto.mfa_providers import (
    BackupCodeProvider,
    EmailProvider,
    HOTPProvider,
    MFAConfig,
    MFAStatus,
    MFAType,
    SMSProvider,
    TOTPProvider,
)
from src.core.crypto.multi_key_manager import MultiKeyManager


class MemoryKeyring:
    def __init__(self):
        self.values = {}
        self.name = "Memory"
        self.priority = 1
        self.available = True
        self.backend = SimpleNamespace(get_all_keyring=lambda: [self])

    def get_keyring(self):
        return self

    def set_password(self, service, username, value):
        self.values[(service, username)] = value

    def get_password(self, service, username):
        return self.values.get((service, username))

    def delete_password(self, service, username):
        self.values.pop((service, username), None)


def install_memory_keyring(monkeypatch):
    backend = MemoryKeyring()
    monkeypatch.setattr(keychain_integration.keyring, "get_keyring", backend.get_keyring)
    monkeypatch.setattr(keychain_integration.keyring, "set_password", backend.set_password)
    monkeypatch.setattr(keychain_integration.keyring, "get_password", backend.get_password)
    monkeypatch.setattr(keychain_integration.keyring, "delete_password", backend.delete_password)
    monkeypatch.setattr(keychain_integration.keyring, "backend", backend.backend)
    return backend


def test_keychain_round_trip_and_metadata(monkeypatch):
    backend = install_memory_keyring(monkeypatch)
    store = KeychainIntegration("TestSafe")
    key = bytes(range(32))

    assert store.is_available()
    assert store.get_last_error() is None
    assert store.store_encryption_key("alice", key, {"source": "test"})
    assert store.get_encryption_key("alice") == key
    metadata = store.get_encryption_key_metadata("alice")
    assert metadata["type"] == "encryption_key"
    assert metadata["metadata"] == {"source": "test"}
    assert store.store_master_password_hash("alice", "hash", b"1234567890abcdef", {"time": 1})
    auth = store.get_master_password_hash("alice")
    assert auth["auth_hash"] == "hash"
    assert auth["salt"] == b"1234567890abcdef"
    assert store.store_derived_key_cache("alice", key, 60)
    assert store.get_derived_key_cache("alice") == key
    assert store.store_session_data("alice", {"id": "session"})
    assert store.get_session_data("alice")["id"] == "session"
    assert store.store_salt("alice", b"salt-value-12345")
    assert store.get_salt("alice") == b"salt-value-12345"
    assert store.store_parameters("alice", {"iterations": 100000})
    assert store.get_parameters("alice") == {"iterations": 100000}
    assert store.get_supported_backends() == ["Memory"]
    assert store.get_current_backend() == "Memory"
    assert store.delete_encryption_key("alice")
    assert store.delete_derived_key_cache("alice")
    assert store.delete_credentials("alice")
    assert backend.values == {}


def test_keychain_unavailable_expired_and_errors(monkeypatch):
    backend = install_memory_keyring(monkeypatch)
    store = KeychainIntegration()
    store._available = False
    assert not store.store_encryption_key("user", b"x" * 32)
    assert store.get_encryption_key("user") is None
    assert store.get_encryption_key_metadata("user") is None
    assert not store.store_master_password_hash("user", "hash", b"salt", {})
    assert store.get_master_password_hash("user") is None
    assert not store.store_derived_key_cache("user", b"x" * 32)
    assert store.get_derived_key_cache("user") is None
    assert not store.store_session_data("user", {})
    assert store.get_session_data("user") is None
    assert not store.store_salt("user", b"salt")
    assert store.get_salt("user") is None
    assert not store.store_parameters("user", {})
    assert store.get_parameters("user") is None
    assert not store.delete_credentials("user")
    assert not store.delete_encryption_key("user")
    assert not store.delete_derived_key_cache("user")
    assert store.get_supported_backends() == []
    assert store.get_current_backend() is None

    store._available = True
    backend.values[("CryptoSafe", "user_derived_key")] = json.dumps({"key": "00" * 32, "expires_at": 0})
    assert store.get_derived_key_cache("user") is None
    monkeypatch.setattr(keychain_integration.keyring, "get_password", lambda *args: "not-json")
    assert store.get_encryption_key("user") is None
    assert store.get_last_error()


def test_key_storage_cache_keychain_and_metadata(monkeypatch, tmp_path):
    import keyring
    import src.core.crypto.key_storage as key_storage_module

    values = {}
    monkeypatch.setattr(key_storage_module.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(keyring, "set_password", lambda service, name, value: values.__setitem__((service, name), value))
    monkeypatch.setattr(keyring, "get_password", lambda service, name: values.get((service, name)))
    monkeypatch.setattr(keyring, "delete_password", lambda service, name: values.pop((service, name), None))
    monkeypatch.setattr(keyring, "get_keyring", lambda: SimpleNamespace(priority=1))
    KeyStorage._cache.clear()
    storage = KeyStorage("alice", fallback_dir=tmp_path)
    key = b"k" * 32

    with pytest.raises(ValueError):
        storage.store_encryption_key(b"short")
    assert storage.store_encryption_key(key, use_keychain=True)
    assert storage.get_encryption_key() == key
    storage.clear_cache()
    assert storage.get_encryption_key(from_keychain=True) == key
    assert storage.store_key_for_purpose(KeyPurpose.BACKUP_ENCRYPTION, key, use_keychain=True)
    storage.clear_cache()
    assert storage.get_key_for_purpose(KeyPurpose.BACKUP_ENCRYPTION, from_keychain=True) == key
    assert storage.store_auth_data("hash", b"1234567890abcdef", {"p": 1})
    assert storage.get_auth_data() == ("hash", b"1234567890abcdef", {"p": 1})
    auth_path = tmp_path / ".cryptosafe" / "alice_auth.json"
    auth_path.write_text("bad", encoding="utf-8")
    assert storage.get_auth_data() == (None, None, {})
    auth_path.unlink()
    assert storage.get_auth_data() == (None, None, {})
    storage.store_session_data({"token": "x"})
    assert storage.get_session_data() == {"token": "x"}
    storage.store_session_data({})
    assert storage.get_session_data() is None
    assert storage.is_keychain_available()
    assert storage.get_keychain_info()["available"]
    assert not storage.get_storage_status()["using_plaintext_fallback"]
    storage.set_inactivity_timeout(9)
    storage.set_cache_options(False, 2)
    assert storage.get_encryption_key() is None
    storage.enable_keychain(False)
    assert not storage.is_keychain_available()
    storage.set_username("")
    assert storage.username == "default"
    storage.clear()
    storage.clear_all()


def test_key_storage_expiry_and_keyring_failure(monkeypatch, tmp_path):
    import keyring
    import src.core.crypto.key_storage as key_storage_module

    monkeypatch.setattr(key_storage_module.Path, "home", lambda: tmp_path)
    KeyStorage._cache.clear()
    storage = KeyStorage("alice", fallback_dir=tmp_path)
    storage.cache_ttl = 1
    storage._put_cache("encryption", b"x" * 32)
    name = storage._cache_name("encryption")
    buffer, _, ttl = storage._cache[name]
    storage._cache[name] = (buffer, time.monotonic() - 2, ttl)
    assert storage._get_cache("encryption") is None
    monkeypatch.setattr(keyring, "set_password", lambda *args: (_ for _ in ()).throw(RuntimeError("no keyring")))
    monkeypatch.setattr(keyring, "get_password", lambda *args: (_ for _ in ()).throw(RuntimeError("no keyring")))
    monkeypatch.setattr(keyring, "delete_password", lambda *args: (_ for _ in ()).throw(RuntimeError("no keyring")))
    assert not storage._keychain_set("name", b"x" * 32)
    assert storage._keychain_get("name") is None
    storage._keychain_delete("name")
    storage.enable_keychain(False)
    assert not storage._keychain_set("name", b"x" * 32)
    assert storage._keychain_get("name") is None


def test_totp_hotp_and_lockout(monkeypatch):
    now = 2_000_000_000.0
    monkeypatch.setattr("src.core.crypto.mfa_providers.time.time", lambda: now)
    totp = TOTPProvider(MFAConfig(MFAType.TOTP, True, max_attempts=2, lockout_duration=10))
    secret = totp.generate_secret()
    token = totp._get_totp_token(secret, int(now / 30))
    assert totp.verify_code(token)
    assert not totp.verify_code("000000")
    assert not totp.verify_code("000000")
    assert totp.check_lockout()
    monkeypatch.setattr("src.core.crypto.mfa_providers.time.time", lambda: now + 11)
    assert not totp.check_lockout()
    assert totp.config.failed_attempts == 0
    assert totp.get_setup_data()["type"] == "totp"

    hotp = HOTPProvider(MFAConfig(MFAType.HOTP, True))
    hotp_secret = hotp.generate_secret()
    hotp_token = hotp._get_hotp_token(hotp_secret, 0)
    assert hotp.verify_code(hotp_token)
    assert hotp.config.counter == 1
    assert not hotp.verify_code("999999")
    assert hotp.get_setup_data()["type"] == "hotp"


def test_backup_sms_and_email_providers(monkeypatch):
    backup = BackupCodeProvider(MFAConfig(MFAType.BACKUP_CODE, True))
    assert len(json.loads(backup.generate_secret())) == 10
    setup = backup.get_setup_data()
    code = setup["backup_codes"][0].lower()
    assert backup.verify_code(f" {code} ")
    assert not backup.verify_code(code)
    empty = BackupCodeProvider(MFAConfig(MFAType.BACKUP_CODE, True, backup_codes=[]))
    assert not empty.verify_code("none")

    sent_sms = []
    sms_sender = SimpleNamespace(send=lambda number, message: sent_sms.append((number, message)))
    sms = SMSProvider(MFAConfig(MFAType.SMS, True, phone_number="+100000000"), sms_sender)
    assert sms.generate_secret() == "+100000000"
    sms_code = sms.send_code()
    assert sent_sms and sms.verify_code(sms_code)
    sms_code = sms.send_code()
    assert not sms.verify_code("000000" if sms_code != "000000" else "111111")
    sms._pending_expiry = 0
    assert not sms.verify_code(sms_code)
    assert sms.get_setup_data()["type"] == "sms"
    with pytest.raises(ValueError):
        SMSProvider(MFAConfig(MFAType.SMS, True)).generate_secret()
    with pytest.raises(ValueError):
        SMSProvider(MFAConfig(MFAType.SMS, True)).send_code()

    sent_email = []
    email_sender = SimpleNamespace(send=lambda *args: sent_email.append(args))
    email = EmailProvider(MFAConfig(MFAType.EMAIL, True, email="a@example.com"), email_sender)
    assert email.generate_secret() == "a@example.com"
    email_code = email.send_code()
    assert sent_email and email.verify_code(email_code)
    email_code = email.send_code()
    assert not email.verify_code("000000" if email_code != "000000" else "111111")
    email._pending_expiry = 0
    assert not email.verify_code(email_code)
    assert email.get_setup_data()["type"] == "email"
    with pytest.raises(ValueError):
        EmailProvider(MFAConfig(MFAType.EMAIL, True)).generate_secret()
    with pytest.raises(ValueError):
        EmailProvider(MFAConfig(MFAType.EMAIL, True)).send_code()


def test_mfa_manager_complete_verify_backup_and_hooks(monkeypatch):
    saved = []
    manager = MFAManager()
    monkeypatch.setattr(manager, "_save_config", lambda value: saved.append(value))
    setup = manager.enable_mfa(MFAType.TOTP)
    assert manager.get_setup_status()["has_pending_setup"]
    code = manager._pending_provider._get_totp_token(setup["secret"])
    assert manager.complete_setup(code)
    assert manager.get_mfa_status()["status"] == MFAStatus.ENABLED.value
    assert manager._providers["totp"]["mfa_type"] == "totp"
    assert manager.verify_mfa(manager._create_provider(MFAType.TOTP, manager._providers["totp"])._get_totp_token(setup["secret"]))[0]
    assert not manager.verify_mfa("bad")[0]
    codes = manager.generate_backup_codes()
    assert len(codes) == 10
    used_code = codes[0]
    assert manager.verify_backup_code(used_code)
    assert not manager.verify_backup_code(used_code)
    assert saved
    hooks = manager.get_hooks()
    assert hooks["pre_login"]({}) == (True, "MFA required")
    assert hooks["post_login"]({})[0]
    assert hooks["pre_unlock"]({}) == (True, "MFA verification required for unlock")
    assert hooks["post_unlock"]({})[0]
    assert not hooks["on_failed_attempt"]({"failed_attempts": 3})[0]
    assert hooks["on_failed_attempt"]({"failed_attempts": 1})[0]
    manager.disable_mfa()
    assert manager.verify_mfa("anything") == (True, "MFA not enabled")
    assert manager.get_setup_status() == {"has_pending_setup": False}
    assert manager._pre_login_hook({}) == (True, "No MFA required")
    assert manager._pre_unlock_hook({}) == (True, "No MFA required for unlock")


def test_mfa_manager_storage_and_provider_edges(monkeypatch):
    manager = MFAManager("vault.db")
    monkeypatch.setattr(manager, "_load_config", lambda: {
        "enabled": True,
        "active_provider": "hotp",
        "providers": {"hotp": {"mfa_type": "hotp", "secret": "A"}},
    })
    manager.load_from_storage()
    assert manager.get_mfa_status()["active_provider"] == "hotp"
    manager._active_provider = "missing"
    assert manager.verify_mfa("x") == (False, "No active MFA provider")
    manager._providers = {}
    assert not manager.verify_backup_code("x")
    manager._pending_setup = None
    assert not manager.verify_setup("x")
    assert not manager.complete_setup("x")
    with pytest.raises(ValueError):
        manager._create_provider(MFAType.SECURITY_KEY, {})
    monkeypatch.setattr(manager, "_load_config", lambda: {"enabled": False})
    manager.load_from_storage()
    assert not manager.get_mfa_status()["enabled"]


def test_multi_key_manager_caches_stores_and_describes(monkeypatch):
    derivation = KeyDerivation({"argon2_time": 1, "argon2_memory": 8192, "argon2_parallelism": 1, "pbkdf2_iterations": 100000})
    manager = MultiKeyManager(derivation, "user")
    stored = {}
    manager._key_storage = SimpleNamespace(
        store_key_for_purpose=lambda purpose, key, salt, use_keychain: stored.update({purpose: key}) or True,
        get_key_for_purpose=lambda purpose: stored.get(purpose),
        clear_cache=lambda: stored.clear(),
    )
    master = b"m" * 32
    salt = b"s" * 16
    first = manager.derive_and_cache_key(master, KeyPurpose.VAULT_ENCRYPTION, salt)
    assert manager.derive_and_cache_key(master, KeyPurpose.VAULT_ENCRYPTION, salt) == first
    assert manager.derive_and_cache_key(master, KeyPurpose.TOTP_GENERATION, salt) != first
    generated = manager.derive_and_store_key(master, KeyPurpose.BACKUP_ENCRYPTION, use_keychain=False)
    assert manager.get_stored_key(KeyPurpose.BACKUP_ENCRYPTION) == generated
    assert len(manager.get_available_key_types()) == len(KeyType)
    assert len(manager.get_key_purposes()) == len(KeyPurpose)
    assert manager._get_purpose_description(None) == "Unknown purpose"
    assert manager._get_key_type_for_purpose(None) is KeyType.ENCRYPTION
    buffers = list(manager._key_cache.values())
    manager.clear_key_cache()
    assert manager._key_cache == {}
    assert all(buffer.read() == b"\x00" * len(buffer) for buffer in buffers)

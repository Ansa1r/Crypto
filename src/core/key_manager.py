from __future__ import annotations

import json
import secrets
import shutil
import tempfile
from pathlib import Path

from src.core.crypto.authentication import AuthenticationService
from src.core.crypto.key_derivation import KeyDerivation, KeyPurpose
from src.core.crypto.key_storage import KeyStorage
from src.core.session import session_keys


class _RawKeyManager:
    def __init__(self, key: bytes):
        self._key = key

    def get_encryption_key(self) -> bytes:
        return self._key


class KeyManager:
    def __init__(self, config=None, username: str = "default", fallback_dir=None):
        if isinstance(config, str) and username == "default":
            username, config = config, None
        self.config = config
        self.username = username
        self.key_derivation = KeyDerivation(config or {})
        self.key_storage = KeyStorage(username, fallback_dir=fallback_dir)
        self.authentication = AuthenticationService(self.key_derivation)
        self._db_path = None
        self._use_keychain = False
        self._encryption_service = None
        self._fast_unlock_enabled = True
        self._reencryption_state = {
            "is_running": False,
            "is_paused": False,
            "processed_count": 0,
            "failed_count": 0,
            "total_entries": 0,
            "failed_entries": [],
            "current_entry_title": "",
            "backup_exists": False,
            "backup_path": None,
        }

    def bind_database(self, db_path) -> "KeyManager":
        self._db_path = str(Path(db_path).expanduser().resolve())
        return self

    def initialize_vault(self, master_password: str, use_keychain: bool = False, store_in_keychain: bool = True):
        auth_hash, salt = self.key_derivation.create_auth_hash(master_password)
        key = self.key_derivation.derive_encryption_key(master_password, salt)
        use_keychain = bool(use_keychain and store_in_keychain and self.key_storage.is_keychain_available())
        self.key_storage.store_encryption_key(key, use_keychain=use_keychain)
        self.key_storage.store_auth_data(auth_hash, salt, {"algorithm": "pbkdf2-hmac-sha256"}, use_keychain)
        return auth_hash, salt

    def login(self, master_password: str, stored_auth_hash: str, encryption_salt: bytes | None = None,
              use_keychain: bool = False) -> bool:
        salt = encryption_salt
        if salt is None and self._db_path:
            from src.database.db import get_pbkdf2_salt
            salt = get_pbkdf2_salt(self._db_path)
        if salt is None:
            _, salt, _ = self.key_storage.get_auth_data()
        valid, key = self.authentication.verify_master_password(master_password, stored_auth_hash, salt)
        if not valid:
            return False
        if key is not None:
            self.key_storage.store_encryption_key(key, use_keychain=use_keychain)
            if self._db_path:
                session_keys.set(self._db_path, key, self.key_storage.cache_ttl)
        return True

    def get_encryption_key(self) -> bytes:
        if self._db_path:
            key = session_keys.get(self._db_path)
            if key is not None:
                return key
        key = self.key_storage.get_encryption_key(use_keychain=self._use_keychain)
        if key is None:
            raise ValueError("Vault is locked")
        return key

    def get_key_for_purpose(self, purpose: KeyPurpose, salt: bytes | None = None) -> bytes:
        cached = self.key_storage.get_key_for_purpose(purpose, use_keychain=self._use_keychain)
        if cached:
            return cached
        master_key = self.get_encryption_key()
        if salt is None:
            salt = b"CryptoSafe-purpose-salt-v1"
        key = self.key_derivation.derive_key_for_purpose(master_key, purpose, salt)
        self.key_storage.store_key_for_purpose(purpose, key, use_keychain=False)
        return key

    def clear_keys(self) -> None:
        if self._db_path:
            session_keys.clear(self._db_path)
        self.key_storage.clear_cache()

    def lock(self) -> None:
        self.clear_keys()

    def logout(self, clear_keychain: bool = False, clear_cache: bool = True, clear_fallback: bool = False, reason=None) -> None:
        self.clear_keys()
        if clear_keychain:
            self.key_storage.clear_keychain()

    def enable_keychain(self, enabled: bool) -> None:
        self._use_keychain = bool(enabled)
        self.key_storage.enable_keychain(enabled)

    def enable_fast_unlock(self, enabled: bool) -> None:
        self._fast_unlock_enabled = bool(enabled)
        self.key_storage.cache_enabled = bool(enabled)
        if not enabled:
            self.key_storage.clear_cache()

    def set_cache_options(self, enabled: bool, ttl: int = 3600, ttl_seconds: int | None = None) -> None:
        self.key_storage.set_cache_options(enabled, ttl_seconds if ttl_seconds is not None else ttl)

    def change_password(self, current_password: str, new_password: str, stored_auth_hash: str, db_path,
                        use_keychain: bool = False, cache_key: bool = True,
                        progress_callback=None, pause_check_callback=None):
        from src.database.db import close_pool, get_key_derivation_params, get_pbkdf2_record
        from src.core.vault.encryption_service import EncryptionService

        self.bind_database(db_path)
        params = get_key_derivation_params(db_path)
        current_kd = KeyDerivation(params)
        if not current_kd.verify_password(current_password, stored_auth_hash):
            return False, "Current master password is incorrect"
        old_salt, stored_kdf_params = get_pbkdf2_record(db_path)
        if not old_salt:
            return False, "Encryption salt is unavailable"
        if secrets.compare_digest(current_password.encode("utf-8"), new_password.encode("utf-8")):
            return False, "New master password must be different from the current password"
        current_kd.pbkdf2_iterations = int(stored_kdf_params.get("iterations", current_kd.pbkdf2_iterations))
        old_key = current_kd.derive_encryption_key(current_password, old_salt)
        new_kd = KeyDerivation(params)
        valid, errors = new_kd.validate_password_strength(new_password)
        if not valid:
            return False, "New master password does not meet security requirements: " + "; ".join(errors)
        new_auth_hash, new_salt = new_kd.create_auth_hash(new_password)
        new_key = new_kd.derive_encryption_key(new_password, new_salt)
        backup_path = str(Path(tempfile.gettempdir()) / (Path(db_path).name + ".before_password_change.bak"))
        close_pool(db_path)
        shutil.copy2(db_path, backup_path)
        self._reencryption_state.update({
            "is_running": True,
            "processed_count": 0,
            "failed_count": 0,
            "total_entries": 0,
            "failed_entries": [],
            "backup_exists": True,
            "backup_path": backup_path,
        })
        old_service = EncryptionService(_RawKeyManager(old_key))
        new_service = EncryptionService(_RawKeyManager(new_key))
        import sqlite3
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON")
            rows = conn.execute("SELECT id, encrypted_data FROM vault_entries").fetchall()
            self._reencryption_state["total_entries"] = len(rows)
            conn.execute("BEGIN IMMEDIATE")
            for index, row in enumerate(rows, 1):
                if pause_check_callback:
                    pause_check_callback()
                payload = old_service.decrypt_entry(row["encrypted_data"])
                self._reencryption_state["current_entry_title"] = str(payload.get("title", ""))
                encrypted = new_service.encrypt_entry(payload)
                conn.execute("UPDATE vault_entries SET encrypted_data = ? WHERE id = ?", (encrypted, row["id"]))
                self._reencryption_state["processed_count"] = index
                if progress_callback:
                    progress_callback(index, len(rows), "Re-encrypting vault", index, 0)
            current_version = conn.execute(
                "SELECT COALESCE(MAX(version), 0) FROM key_store WHERE key_type IN ('auth_hash', 'enc_salt', 'params', 'pbkdf2_salt')"
            ).fetchone()[0]
            new_version = int(current_version) + 1
            kdf_params = {
                "algorithm": "pbkdf2-hmac-sha256",
                "iterations": new_kd.pbkdf2_iterations,
                "key_length": 32,
                "salt_length": len(new_salt),
                "version": new_version,
            }
            conn.execute("DELETE FROM key_store WHERE key_type IN ('auth_hash', 'enc_salt', 'params', 'pbkdf2_salt')")
            conn.execute(
                "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
                ("auth_hash", new_auth_hash.encode("utf-8"), new_version, json.dumps({"algorithm": "argon2id", "version": new_version})),
            )
            conn.execute(
                "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
                ("enc_salt", new_salt, new_version, json.dumps({"algorithm": "pbkdf2-hmac-sha256", "version": new_version})),
            )
            conn.execute(
                "INSERT INTO key_store(key_type, key_data, version, params) VALUES (?, ?, ?, ?)",
                ("params", json.dumps(kdf_params).encode("utf-8"), new_version, json.dumps({"purpose": "encryption_kdf", "version": new_version})),
            )
            conn.commit()
            close_pool(db_path)
            session_keys.set(db_path, new_key, self.key_storage.cache_ttl)
            self._reencryption_state["is_running"] = False
            return True, f"Master password changed successfully. Re-encrypted {len(rows)} entries."
        except Exception:
            conn.rollback()
            self._reencryption_state["is_running"] = False
            self._reencryption_state["failed_count"] += 1
            return False, "Password change failed. The database transaction was rolled back."
        finally:
            conn.close()

    def rollback_reencryption(self, db_path):
        from src.database.db import close_pool
        backup = self._reencryption_state.get("backup_path")
        if not backup or not Path(backup).exists():
            return False, "Backup is unavailable"
        try:
            close_pool(db_path)
            shutil.copy2(backup, db_path)
            session_keys.clear(db_path)
            self._reencryption_state["backup_exists"] = False
            return True, "Vault restored from backup"
        except Exception:
            return False, "Rollback failed"

    def get_reencryption_state(self) -> dict:
        return dict(self._reencryption_state)


    def set_encryption_service(self, encryption_service) -> None:
        self._encryption_service = encryption_service

    def get_encryption_service(self):
        if self._encryption_service is None:
            from src.core.crypto.aes_gcm import AES256GCMEncryptionService
            self._encryption_service = AES256GCMEncryptionService(self)
        return self._encryption_service

    def fast_unlock(self) -> bool:
        if not self._fast_unlock_enabled:
            return False
        key = self.key_storage.get_encryption_key(from_keychain=True)
        if key is None:
            return False
        if self._db_path:
            session_keys.set(self._db_path, key, self.key_storage.cache_ttl)
        return True

    def login_from_storage(self, use_cache: bool = True) -> bool:
        return self.fast_unlock() if use_cache else False

    def get_audit_signing_key(self):
        return self.get_key_for_purpose(KeyPurpose.AUDIT_LOG_SIGNING)

    def get_sharing_key(self):
        return self.get_key_for_purpose(KeyPurpose.SECURE_SHARING)

    def get_backup_key(self):
        return self.get_key_for_purpose(KeyPurpose.BACKUP_ENCRYPTION)

    def get_session_key(self):
        return self.get_key_for_purpose(KeyPurpose.SESSION_KEY)

    def lock_vault(self, reason=None, details: str | None = None) -> bool:
        self.clear_keys()
        return True

    def unlock_vault(self) -> bool:
        return self.get_encryption_key() is not None

    def is_vault_locked(self) -> bool:
        try:
            return self.get_encryption_key() is None
        except Exception:
            return True

    def is_locked(self) -> bool:
        return self.is_vault_locked()

    def update_activity(self) -> None:
        self.authentication.touch()

    def on_window_minimized(self) -> None:
        self.clear_keys()

    def on_window_background(self) -> None:
        self.clear_keys()

    def on_system_sleep(self) -> None:
        self.clear_keys()

    def on_screen_lock(self) -> None:
        self.clear_keys()

    def configure_auto_lock(self, enabled=None, timeout=None, lock_on_minimize=None, lock_on_background=None,
                            lock_on_system_sleep=None, lock_on_screen_lock=None):
        if timeout is not None:
            self.key_storage.set_inactivity_timeout(timeout)
        return True

    def get_auto_lock_status(self) -> dict:
        return {"locked": self.is_vault_locked(), "timeout": self.key_storage.cache_ttl}

    def get_lock_history(self, limit: int = 10) -> list:
        return []

    def is_keychain_available(self) -> bool:
        return self.key_storage.is_keychain_available()

    def get_keychain_error(self):
        return self.key_storage.get_keychain_error()

    def get_keychain_info(self) -> dict:
        return self.key_storage.get_keychain_info()

    def get_storage_status(self) -> dict:
        return self.key_storage.get_storage_status()

    def set_username(self, username: str) -> None:
        self.username = username or "default"
        self.key_storage.set_username(self.username)

    def get_session_info(self):
        return self.authentication.session_info()

    def is_using_fallback(self) -> bool:
        return not self.key_storage.is_keychain_available()

    def get_available_key_types(self) -> list[dict]:
        from src.core.crypto.key_derivation import KeyType
        return [self.key_derivation.get_key_info(item) for item in KeyType]

    def get_key_purposes(self) -> list[dict]:
        return [{"name": item.value, "value": item.value} for item in KeyPurpose]

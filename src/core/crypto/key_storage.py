from __future__ import annotations

import json
import time
from pathlib import Path
from threading import RLock

from src.core.crypto.secure_memory import SecureBuffer


class KeyStorage:
    _cache: dict[str, tuple[SecureBuffer, float, int]] = {}
    _lock = RLock()

    def __init__(self, username: str = "default", fallback_dir=None, auto_lock_manager=None, service_name: str = "CryptoSafe"):
        self.username = username or "default"
        self.service_name = service_name
        self.auto_lock_manager = auto_lock_manager
        self.use_keychain = True
        self.key_timestamp = None
        self._session_data = None
        self._keychain_error = None
        self.keychain_enabled = True
        self.cache_enabled = True
        self.cache_ttl = 3600
        self._metadata_dir = Path.home() / ".cryptosafe"
        self.fallback_dir = Path(fallback_dir).expanduser() if fallback_dir else self._metadata_dir
        self._metadata_dir.mkdir(parents=True, exist_ok=True)

    def _cache_name(self, purpose: str) -> str:
        return f"{self.username}:{purpose}"

    def _get_fallback_path(self, key_type: str) -> Path:
        return self.fallback_dir / f"{self.username}_{key_type}.json"

    def _put_cache(self, purpose: str, key: bytes) -> None:
        if not self.cache_enabled:
            return
        name = self._cache_name(purpose)
        with self._lock:
            old = self._cache.pop(name, None)
            if old:
                old[0].wipe()
            self._cache[name] = (SecureBuffer(key), time.monotonic(), max(1, int(self.cache_ttl)))

    def _get_cache(self, purpose: str) -> bytes | None:
        name = self._cache_name(purpose)
        with self._lock:
            item = self._cache.get(name)
            if item is None:
                return None
            buffer, touched, ttl = item
            if time.monotonic() - touched >= ttl:
                buffer.wipe()
                self._cache.pop(name, None)
                return None
            self._cache[name] = (buffer, time.monotonic(), ttl)
            return buffer.read()

    def _keychain_set(self, name: str, key: bytes) -> bool:
        if not self.keychain_enabled or self.username == "default":
            return False
        try:
            import keyring
            keyring.set_password(self.service_name, name, key.hex())
            return True
        except Exception:
            return False

    def _keychain_get(self, name: str) -> bytes | None:
        if not self.keychain_enabled or self.username == "default":
            return None
        try:
            import keyring
            value = keyring.get_password(self.service_name, name)
            return bytes.fromhex(value) if value else None
        except Exception:
            return None

    def _keychain_delete(self, name: str) -> None:
        try:
            import keyring
            keyring.delete_password(self.service_name, name)
        except Exception:
            pass

    def store_encryption_key(self, key: bytes, use_keychain: bool = False, cache_key: bool = True, store_in_keychain: bool | None = None) -> bool:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("Encryption key must be 32 bytes")
        if cache_key:
            self._put_cache("encryption", key)
        if store_in_keychain is not None:
            use_keychain = bool(use_keychain and store_in_keychain)
        if use_keychain:
            if not self._keychain_set(f"{self.username}:encryption", key):
                self._keychain_error = "OS keychain is unavailable"
        self.key_timestamp = time.time()
        return True

    def get_encryption_key(self, use_keychain: bool = False, from_keychain: bool | None = None) -> bytes | None:
        if from_keychain is not None:
            use_keychain = bool(from_keychain)
        key = self._get_cache("encryption")
        if key is not None:
            return key
        if use_keychain:
            key = self._keychain_get(f"{self.username}:encryption")
            if key:
                self._put_cache("encryption", key)
            return key
        return None

    def delete_encryption_key(self) -> None:
        self.clear_cache()
        self._keychain_delete(f"{self.username}:encryption")

    def store_key_for_purpose(self, purpose, key: bytes, use_keychain: bool = False) -> bool:
        purpose_name = getattr(purpose, "value", str(purpose))
        self._put_cache(purpose_name, key)
        if use_keychain:
            self._keychain_set(f"{self.username}:{purpose_name}", key)
        return True

    def get_key_for_purpose(self, purpose, use_keychain: bool = False, from_keychain: bool | None = None) -> bytes | None:
        if from_keychain is not None:
            use_keychain = bool(from_keychain)
        purpose_name = getattr(purpose, "value", str(purpose))
        key = self._get_cache(purpose_name)
        if key is not None:
            return key
        if use_keychain:
            key = self._keychain_get(f"{self.username}:{purpose_name}")
            if key:
                self._put_cache(purpose_name, key)
            return key
        return None

    def store_auth_data(self, auth_hash: str, salt: bytes, params=None, use_keychain: bool = False) -> bool:
        path = self._metadata_dir / f"{self.username}_auth.json"
        payload = {"auth_hash": auth_hash, "salt": salt.hex(), "params": params or {}}
        path.write_text(json.dumps(payload), encoding="utf-8")
        return True

    def get_auth_data(self):
        path = self._metadata_dir / f"{self.username}_auth.json"
        if not path.exists():
            return None, None, {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            return payload.get("auth_hash"), bytes.fromhex(payload.get("salt", "")), payload.get("params", {})
        except Exception:
            return None, None, {}

    def clear_cache(self) -> None:
        prefix = f"{self.username}:"
        with self._lock:
            keys = [name for name in self._cache if name.startswith(prefix)]
            items = [self._cache.pop(name) for name in keys]
        for buffer, _, _ in items:
            buffer.wipe()


    def clear(self) -> None:
        self.clear_cache()

    def clear_all(self) -> None:
        self.clear_cache()

    def set_cache_options(self, enabled: bool, ttl: int = 3600) -> None:
        self.cache_enabled = bool(enabled)
        self.cache_ttl = max(1, int(ttl))
        if not self.cache_enabled:
            self.clear_cache()

    def enable_keychain(self, enabled: bool) -> None:
        self.keychain_enabled = bool(enabled)

    def get_storage_info(self) -> dict:
        return {
            "keychain_enabled": self.keychain_enabled,
            "cache_enabled": self.cache_enabled,
            "cache_ttl": self.cache_ttl,
            "plaintext_key_fallback": False,
        }


    def is_keychain_available(self) -> bool:
        if not self.keychain_enabled:
            return False
        try:
            import keyring
            backend = keyring.get_keyring()
            priority = getattr(backend, "priority", 0)
            return bool(priority and priority > 0)
        except Exception as exc:
            self._keychain_error = str(exc)
            return False

    def get_keychain_error(self):
        return self._keychain_error

    def get_keychain_info(self) -> dict:
        return {
            "available": self.is_keychain_available(),
            "enabled": self.keychain_enabled,
            "service": self.service_name,
            "username": self.username,
        }

    def get_storage_status(self) -> dict:
        status = self.get_storage_info()
        status.update({
            "keychain_available": self.is_keychain_available(),
            "using_plaintext_fallback": False,
        })
        return status

    def set_username(self, username: str) -> None:
        self.clear_cache()
        self.username = username or "default"

    def set_inactivity_timeout(self, timeout: int) -> None:
        self.cache_ttl = max(1, int(timeout))

    def clear_keychain(self) -> None:
        self._keychain_delete(f"{self.username}:encryption")

    def clear_encryption_key_from_keychain(self) -> None:
        self._keychain_delete(f"{self.username}:encryption")

    def clear_all_fallback_data(self) -> None:
        paths = [
            self._get_fallback_path("enc_key"),
            self._get_fallback_path("auth_data"),
            self._get_fallback_path("session_data"),
            self._metadata_dir / f"{self.username}_auth.json",
        ]
        if self.fallback_dir.exists():
            paths.extend(self.fallback_dir.glob(f"{self.username}_key_*.json"))
        for path in set(paths):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                continue

    def store_session_data(self, session_data: dict) -> None:
        self._session_data = dict(session_data or {})

    def get_session_data(self):
        return dict(self._session_data) if self._session_data else None

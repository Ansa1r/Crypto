from __future__ import annotations

import time
from threading import RLock

from src.core.crypto.key_derivation import KeyDerivation


class AuthenticationService:
    def __init__(self, key_derivation: KeyDerivation | None = None):
        self.key_derivation = key_derivation or KeyDerivation()
        self._failed_attempts = 0
        self._blocked_until = 0.0
        self._lock = RLock()
        self._login_time = None
        self._last_activity = None

    def verify_master_password(self, password: str, stored_auth_hash: str, encryption_salt: bytes | None = None):
        with self._lock:
            now = time.monotonic()
            if now < self._blocked_until:
                return False, None
            valid = self.key_derivation.verify_password(password, stored_auth_hash)
            if not valid:
                self._failed_attempts += 1
                delay = 1 if self._failed_attempts <= 2 else 5 if self._failed_attempts <= 4 else 30
                self._blocked_until = time.monotonic() + delay
                return False, None
            self._failed_attempts = 0
            self._blocked_until = 0.0
            self._login_time = time.time()
            self._last_activity = self._login_time
            key = None
            if encryption_salt is not None:
                key = self.key_derivation.derive_encryption_key(password, encryption_salt)
            return True, key

    def authenticate(self, password: str, stored_auth_hash: str, encryption_salt: bytes):
        return self.verify_master_password(password, stored_auth_hash, encryption_salt)

    def touch(self) -> None:
        with self._lock:
            if self._login_time is not None:
                self._last_activity = time.time()

    def session_info(self) -> dict:
        with self._lock:
            return {
                "login_time": self._login_time,
                "last_activity": self._last_activity,
                "failed_attempts": self._failed_attempts,
                "remaining_delay": max(0.0, self._blocked_until - time.monotonic()),
            }

    def remaining_delay(self) -> float:
        with self._lock:
            return max(0.0, self._blocked_until - time.monotonic())

    def reset_attempts(self) -> None:
        with self._lock:
            self._failed_attempts = 0
            self._blocked_until = 0.0


    def update_activity(self) -> None:
        self.touch()

    def logout(self) -> None:
        with self._lock:
            self._login_time = None
            self._last_activity = None
            self._failed_attempts = 0
            self._blocked_until = 0.0

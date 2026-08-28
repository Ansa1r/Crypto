from __future__ import annotations

from abc import ABC, abstractmethod


class EncryptionService(ABC):
    def __init__(self, key_manager):
        if key_manager is None:
            raise ValueError("KeyManager is required")
        self.key_manager = key_manager

    def get_encryption_key(self) -> bytes:
        key = self.key_manager.get_encryption_key()
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("Encryption key is unavailable")
        return key

    @abstractmethod
    def encrypt(self, data: bytes) -> bytes:
        raise NotImplementedError

    @abstractmethod
    def decrypt(self, encrypted_data: bytes) -> bytes:
        raise NotImplementedError

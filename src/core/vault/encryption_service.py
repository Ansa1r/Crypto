from __future__ import annotations

import json

from src.core.crypto.aes_gcm import AES256GCMEncryptionService


class EncryptionService:
    def __init__(self, key_manager):
        self.key_manager = key_manager
        self._crypto = AES256GCMEncryptionService(key_manager)

    def encrypt_entry(self, entry_data: dict) -> bytes:
        if not isinstance(entry_data, dict):
            raise TypeError("Entry data must be a dictionary")
        plaintext = json.dumps(entry_data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return self._crypto.encrypt(plaintext)

    def decrypt_entry(self, encrypted_data: bytes) -> dict:
        plaintext = self._crypto.decrypt(bytes(encrypted_data))
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid encrypted entry")
        return data

    def encrypt_bytes(self, data: bytes) -> bytes:
        return self._crypto.encrypt(data)

    def decrypt_bytes(self, data: bytes) -> bytes:
        return self._crypto.decrypt(data)

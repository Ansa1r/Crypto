from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class NativeJSONFormat:
    VERSION = "1.0"
    ITERATIONS = 100000

    @staticmethod
    def _derive(password: str, salt: bytes, length: int = 32, iterations: int = ITERATIONS) -> bytes:
        if not password:
            raise ValueError("Export password is required")
        return PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            iterations=int(iterations),
        ).derive(password.encode("utf-8"))

    @classmethod
    def encrypt(cls, entries: list[dict], password: str, include_notes: bool = True,
                compress: bool = False, key_bits: int = 256, metadata: dict | None = None) -> dict:
        if key_bits not in {128, 256}:
            raise ValueError("Encryption strength must be 128 or 256 bits")
        clean_entries = []
        for entry in entries:
            item = dict(entry)
            if not include_notes:
                item.pop("notes", None)
            clean_entries.append(item)
        plaintext = json.dumps(clean_entries, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if compress:
            plaintext = gzip.compress(plaintext)
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = cls._derive(password, salt, key_bits // 8)
        header = {
            "version": cls.VERSION,
            "cryptosafe_export": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "CryptoSafe Manager",
            "entry_count": len(clean_entries),
            "compression": "gzip" if compress else "none",
            "metadata": metadata or {},
            "encryption": {
                "algorithm": f"AES-{key_bits}-GCM",
                "key_derivation": "PBKDF2-SHA256",
                "iterations": cls.ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "nonce": base64.b64encode(nonce).decode("ascii"),
            },
        }
        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
        digest = hashlib.sha256(ciphertext).hexdigest()
        signature = hmac.new(key, aad + ciphertext + digest.encode("ascii"), hashlib.sha256).hexdigest()
        return {
            **header,
            "payload": base64.b64encode(ciphertext).decode("ascii"),
            "integrity": {"hash": digest, "signature": signature, "algorithm": "HMAC-SHA256"},
        }

    @classmethod
    def decrypt(cls, package: dict, password: str) -> list[dict]:
        if not isinstance(package, dict) or package.get("cryptosafe_export") is not True:
            raise ValueError("Not a CryptoSafe encrypted export")
        encryption = package.get("encryption") or {}
        iterations = int(encryption.get("iterations", cls.ITERATIONS))
        if iterations < 100000 or iterations > 5_000_000:
            raise ValueError("Unsafe or invalid PBKDF2 iteration count")
        algorithm = str(encryption.get("algorithm", "AES-256-GCM"))
        key_bits = 128 if "128" in algorithm else 256
        salt = base64.b64decode(encryption["salt"], validate=True)
        nonce = base64.b64decode(encryption["nonce"], validate=True)
        ciphertext = base64.b64decode(package["payload"], validate=True)
        header = {k: v for k, v in package.items() if k not in {"payload", "integrity"}}
        aad = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        key = cls._derive(password, salt, key_bits // 8, iterations)
        integrity = package.get("integrity") or {}
        digest = hashlib.sha256(ciphertext).hexdigest()
        if not hmac.compare_digest(digest, str(integrity.get("hash", ""))):
            raise ValueError("Export integrity hash mismatch")
        expected_sig = hmac.new(key, aad + ciphertext + digest.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, str(integrity.get("signature", ""))):
            raise ValueError("Export signature verification failed")
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
        if package.get("compression") == "gzip":
            plaintext = gzip.decompress(plaintext)
        entries = json.loads(plaintext.decode("utf-8"))
        if not isinstance(entries, list):
            raise ValueError("Invalid export payload")
        return entries

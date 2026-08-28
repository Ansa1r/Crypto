from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


@dataclass(frozen=True)
class SigningIdentity:
    algorithm: str
    key_id: str
    public_key_b64: str


class LogSigner:
    def __init__(self, root_key: bytes):
        if not isinstance(root_key, (bytes, bytearray)) or len(root_key) < 16:
            raise ValueError("A secure root key is required for audit signing")
        seed = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"CryptoSafe-Audit-v1",
            info=b"audit-signing",
        ).derive(bytes(root_key))
        self._private_key = Ed25519PrivateKey.from_private_bytes(seed)
        public_raw = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.identity = SigningIdentity(
            algorithm="Ed25519",
            key_id=hashlib.sha256(public_raw).hexdigest()[:24],
            public_key_b64=base64.b64encode(public_raw).decode("ascii"),
        )

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._private_key.sign(payload)).decode("ascii")

    @staticmethod
    def verify(payload: bytes, signature_b64: str, public_key_b64: str) -> bool:
        try:
            public_raw = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
            signature = base64.b64decode(signature_b64.encode("ascii"), validate=True)
            Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, payload)
            return True
        except Exception:
            return False

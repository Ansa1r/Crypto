from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def _now():
    return datetime.now(timezone.utc)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"), validate=True)


class SharingService:
    def __init__(self, audit_logger=None, db_path=None):
        self.audit_logger = audit_logger
        self.db_path = db_path

    @staticmethod
    def _metadata(entry_id: str | None, recipient: str, permissions: str, expiration_days: int, method: str) -> dict:
        days = int(expiration_days)
        if not 1 <= days <= 30:
            raise ValueError("Expiration must be between 1 and 30 days")
        created = _now()
        return {
            "share_id": str(uuid.uuid4()),
            "entry_id": entry_id,
            "recipient": str(recipient or "unknown")[:256],
            "permissions": permissions if permissions in {"read", "edit"} else "read",
            "created_at": created.isoformat(),
            "expires_at": (created + timedelta(days=days)).isoformat(),
            "encryption_method": method,
        }

    @staticmethod
    def _serialize(entry: dict) -> bytes:
        allowed = {"title", "username", "password", "url", "notes", "tags", "category"}
        clean = {key: entry.get(key, "") for key in allowed}
        return json.dumps(clean, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def _validate_expiry(metadata: dict) -> None:
        expires = datetime.fromisoformat(str(metadata["expires_at"]))
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if _now() > expires:
            raise ValueError("Shared package has expired")

    def create_password_share(self, entry: dict, password: str, recipient: str = "", permissions: str = "read",
                              expiration_days: int = 1) -> dict:
        metadata = self._metadata(entry.get("id"), recipient, permissions, expiration_days, "password")
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000).derive(password.encode("utf-8"))
        aad = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(key).encrypt(nonce, self._serialize(entry), aad)
        package = {
            "cryptosafe_share": True,
            "version": "1.0",
            "metadata": metadata,
            "kdf": {"algorithm": "PBKDF2-SHA256", "iterations": 100000, "salt": _b64(salt)},
            "cipher": {"algorithm": "AES-256-GCM", "nonce": _b64(nonce)},
            "payload": _b64(ciphertext),
        }
        package["checksum"] = hashlib.sha256(json.dumps(package, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self._record(package)
        return package

    def open_password_share(self, package: dict, password: str) -> dict:
        self._check_package(package)
        metadata = package["metadata"]
        self._validate_expiry(metadata)
        salt = _unb64(package["kdf"]["salt"])
        iterations = int(package["kdf"]["iterations"])
        if iterations != 100000:
            raise ValueError("Unsupported share KDF parameters")
        key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(password.encode("utf-8"))
        nonce = _unb64(package["cipher"]["nonce"])
        aad = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
        plaintext = AESGCM(key).decrypt(nonce, _unb64(package["payload"]), aad)
        return json.loads(plaintext.decode("utf-8"))

    def create_rsa_share(self, entry: dict, recipient_public_key_pem: bytes | str, recipient: str = "",
                         permissions: str = "read", expiration_days: int = 1) -> dict:
        if isinstance(recipient_public_key_pem, str):
            recipient_public_key_pem = recipient_public_key_pem.encode("utf-8")
        public_key = serialization.load_pem_public_key(recipient_public_key_pem)
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
            raise ValueError("Recipient RSA public key must be at least 2048 bits")
        metadata = self._metadata(entry.get("id"), recipient, permissions, expiration_days, "rsa-oaep")
        data_key = os.urandom(32)
        nonce = os.urandom(12)
        aad = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(data_key).encrypt(nonce, self._serialize(entry), aad)
        wrapped = public_key.encrypt(
            data_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        package = {
            "cryptosafe_share": True,
            "version": "1.0",
            "metadata": metadata,
            "key_exchange": {"algorithm": "RSA-OAEP-SHA256", "wrapped_key": _b64(wrapped)},
            "cipher": {"algorithm": "AES-256-GCM", "nonce": _b64(nonce)},
            "payload": _b64(ciphertext),
        }
        package["checksum"] = hashlib.sha256(json.dumps(package, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self._record(package)
        return package

    def open_rsa_share(self, package: dict, private_key_pem: bytes | str, private_key_password: bytes | None = None) -> dict:
        self._check_package(package)
        self._validate_expiry(package["metadata"])
        if isinstance(private_key_pem, str):
            private_key_pem = private_key_pem.encode("utf-8")
        private_key = serialization.load_pem_private_key(private_key_pem, password=private_key_password)
        data_key = private_key.decrypt(
            _unb64(package["key_exchange"]["wrapped_key"]),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        aad = json.dumps(package["metadata"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        plaintext = AESGCM(data_key).decrypt(_unb64(package["cipher"]["nonce"]), _unb64(package["payload"]), aad)
        return json.loads(plaintext.decode("utf-8"))

    def create_ec_share(self, entry: dict, recipient_public_key_pem: bytes | str, recipient: str = "",
                        permissions: str = "read", expiration_days: int = 1) -> dict:
        if isinstance(recipient_public_key_pem, str):
            recipient_public_key_pem = recipient_public_key_pem.encode("utf-8")
        public_key = serialization.load_pem_public_key(recipient_public_key_pem)
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(public_key.curve, ec.SECP256R1):
            raise ValueError("Recipient EC key must use P-256")
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        shared = ephemeral.exchange(ec.ECDH(), public_key)
        salt = os.urandom(16)
        data_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"cryptosafe-share-ecies-v1").derive(shared)
        nonce = os.urandom(12)
        metadata = self._metadata(entry.get("id"), recipient, permissions, expiration_days, "ecdh-p256")
        aad = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ciphertext = AESGCM(data_key).encrypt(nonce, self._serialize(entry), aad)
        ephemeral_public = ephemeral.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        package = {
            "cryptosafe_share": True,
            "version": "1.0",
            "metadata": metadata,
            "key_exchange": {"algorithm": "ECDH-P256-HKDF-SHA256", "ephemeral_public_key": ephemeral_public.decode("ascii"), "salt": _b64(salt)},
            "cipher": {"algorithm": "AES-256-GCM", "nonce": _b64(nonce)},
            "payload": _b64(ciphertext),
        }
        package["checksum"] = hashlib.sha256(json.dumps(package, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self._record(package)
        return package

    def open_ec_share(self, package: dict, private_key_pem: bytes | str, private_key_password: bytes | None = None) -> dict:
        self._check_package(package)
        self._validate_expiry(package["metadata"])
        if isinstance(private_key_pem, str):
            private_key_pem = private_key_pem.encode("utf-8")
        private_key = serialization.load_pem_private_key(private_key_pem, password=private_key_password)
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("EC private key required")
        ephemeral_public = serialization.load_pem_public_key(package["key_exchange"]["ephemeral_public_key"].encode("ascii"))
        shared = private_key.exchange(ec.ECDH(), ephemeral_public)
        data_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=_unb64(package["key_exchange"]["salt"]), info=b"cryptosafe-share-ecies-v1").derive(shared)
        aad = json.dumps(package["metadata"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        plaintext = AESGCM(data_key).decrypt(_unb64(package["cipher"]["nonce"]), _unb64(package["payload"]), aad)
        return json.loads(plaintext.decode("utf-8"))

    @staticmethod
    def _check_package(package: dict) -> None:
        if not isinstance(package, dict) or package.get("cryptosafe_share") is not True:
            raise ValueError("Invalid CryptoSafe share package")
        supplied = str(package.get("checksum", ""))
        clone = dict(package)
        clone.pop("checksum", None)
        calculated = hashlib.sha256(json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if not supplied or supplied != calculated:
            raise ValueError("Share package checksum mismatch")

    def _record(self, package: dict) -> None:
        metadata = package["metadata"]
        if self.db_path:
            try:
                from src.database.db import get_connection
                with get_connection(self.db_path) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO shared_entries(shared_id, original_entry_id, encryption_method, recipient_info, permissions, shared_at, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (metadata["share_id"], metadata.get("entry_id"), metadata["encryption_method"], metadata["recipient"], metadata["permissions"], metadata["created_at"], metadata["expires_at"], "active"),
                    )
                    conn.commit()
            except Exception:
                pass
        if self.audit_logger:
            self.audit_logger.log("EntryShared", source="sharing_service", entry_id=metadata.get("entry_id"), details={
                "share_id": metadata["share_id"], "method": metadata["encryption_method"], "permissions": metadata["permissions"], "expires_at": metadata["expires_at"]
            })

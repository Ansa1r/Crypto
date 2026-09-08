from __future__ import annotations

import base64
import secrets
from enum import Enum
from typing import Dict, Tuple

from argon2 import PasswordHasher, Type
from argon2.low_level import hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from src.core.crypto.parameter_validator import ParameterValidator
from src.core.crypto.password_validator import PasswordValidator


class KeyType(Enum):
    ENCRYPTION = "encryption"
    AUTHENTICATION = "authentication"
    AUDIT_SIGNING = "audit_signing"
    SHARING = "sharing"
    TOTP = "totp"
    BACKUP = "backup"
    SESSION = "session"


class KeyPurpose(Enum):
    VAULT_ENCRYPTION = "vault_encryption"
    MASTER_AUTH = "master_auth"
    AUDIT_LOG_SIGNING = "audit_log_signing"
    AUDIT_LOG_VERIFICATION = "audit_log_verification"
    EXPORT_ENCRYPTION = "export_encryption"
    SECURE_SHARING = "secure_sharing"
    TOTP_GENERATION = "totp_generation"
    BACKUP_ENCRYPTION = "backup_encryption"
    SESSION_KEY = "session_key"


class KeyDerivation:
    _DUMMY_SALT = b"CryptoSafeDummy1"
    _DUMMY_DIGEST = b"\x00" * 32

    def __init__(self, config=None):
        config = config or {}
        self.argon2_time = int(config.get("argon2_time", config.get("argon2_time_cost", 3)))
        self.argon2_memory = int(config.get("argon2_memory", config.get("argon2_memory_cost", 65536)))
        self.argon2_parallelism = int(config.get("argon2_parallelism", 4))
        self.pbkdf2_iterations = int(config.get("pbkdf2_iterations", 600000))
        if self.pbkdf2_iterations < 100000:
            self.pbkdf2_iterations = 100000
        self.password_validator = PasswordValidator()
        self.parameter_validator = ParameterValidator()
        self._rebuild_hasher()

    def _rebuild_hasher(self) -> None:
        self.auth_hasher = PasswordHasher(
            time_cost=self.argon2_time,
            memory_cost=self.argon2_memory,
            parallelism=self.argon2_parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )

    def update_settings(self, config):
        self.argon2_time = int(config.get("argon2_time", config.get("argon2_time_cost", self.argon2_time)))
        self.argon2_memory = int(config.get("argon2_memory", config.get("argon2_memory_cost", self.argon2_memory)))
        self.argon2_parallelism = int(config.get("argon2_parallelism", self.argon2_parallelism))
        self.pbkdf2_iterations = max(100000, int(config.get("pbkdf2_iterations", self.pbkdf2_iterations)))
        valid, errors = self.parameter_validator.validate_combined_params(
            self.argon2_time, self.argon2_memory, self.argon2_parallelism, self.pbkdf2_iterations
        )
        if not valid:
            raise ValueError(f"Invalid parameters: {', '.join(errors)}")
        self._rebuild_hasher()

    def update_password_policy(self, min_length=12, require_uppercase=True, require_lowercase=True, require_digits=True,
                               require_symbols=True, check_common=True):
        self.password_validator.min_length = int(min_length)
        self.password_validator.require_uppercase = bool(require_uppercase)
        self.password_validator.require_lowercase = bool(require_lowercase)
        self.password_validator.require_digits = bool(require_digits)
        self.password_validator.require_symbols = bool(require_symbols)
        if hasattr(self.password_validator, "check_common"):
            self.password_validator.check_common = bool(check_common)

    def validate_password_strength(self, password: str) -> tuple:
        return self.password_validator.validate(password)

    def get_password_strength(self, password: str) -> int:
        return int(self.password_validator.get_strength_score(password))

    def create_auth_hash(self, password: str):
        valid, errors = self.validate_password_strength(password)
        if not valid:
            raise ValueError(f"Password does not meet requirements: {', '.join(errors)}")
        return self.auth_hasher.hash(password), secrets.token_bytes(16)

    @staticmethod
    def _decode_argon2_value(value: str) -> bytes:
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)

    def _run_dummy_verification(self, password: str) -> None:
        actual = hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=self._DUMMY_SALT,
            time_cost=self.argon2_time,
            memory_cost=self.argon2_memory,
            parallelism=self.argon2_parallelism,
            hash_len=len(self._DUMMY_DIGEST),
            type=Type.ID,
            version=19,
        )
        secrets.compare_digest(actual, self._DUMMY_DIGEST)

    def verify_password(self, password: str, stored_hash: str) -> bool:
        password = password if isinstance(password, str) else str(password or "")
        try:
            parts = stored_hash.split("$")
            if len(parts) != 6 or parts[0] or parts[1] != "argon2id":
                raise ValueError("Invalid Argon2id hash format")
            version = int(parts[2].split("=", 1)[1])
            params = dict(item.split("=", 1) for item in parts[3].split(","))
            if version not in {16, 19} or set(params) != {"m", "t", "p"}:
                raise ValueError("Unsupported Argon2id parameters")
            time_cost = int(params["t"])
            memory_cost = int(params["m"])
            parallelism = int(params["p"])
            valid, _ = self.parameter_validator.validate_argon2_params(
                time_cost, memory_cost, parallelism
            )
            if not valid:
                raise ValueError("Unsafe Argon2id parameters")
            salt = self._decode_argon2_value(parts[4])
            expected = self._decode_argon2_value(parts[5])
            if not 8 <= len(salt) <= 64 or not 16 <= len(expected) <= 64:
                raise ValueError("Invalid Argon2id hash lengths")
            actual = hash_secret_raw(
                secret=password.encode("utf-8"),
                salt=salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=len(expected),
                type=Type.ID,
                version=version,
            )
            return secrets.compare_digest(actual, expected)
        except Exception:
            self._run_dummy_verification(password)
            return False

    def derive_encryption_key(self, password: str, salt: bytes) -> bytes:
        if not isinstance(salt, bytes) or len(salt) < 16:
            raise ValueError("PBKDF2 salt must contain at least 16 bytes")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.pbkdf2_iterations,
        )
        return kdf.derive(password.encode("utf-8"))

    def _hkdf(self, master_key: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(master_key)

    def derive_key_for_purpose(self, master_key: bytes, purpose: KeyPurpose, salt: bytes, context: bytes = None) -> bytes:
        labels = {
            KeyPurpose.VAULT_ENCRYPTION: b"vault_encryption",
            KeyPurpose.MASTER_AUTH: b"master_auth",
            KeyPurpose.AUDIT_LOG_SIGNING: b"audit_log_signing",
            KeyPurpose.AUDIT_LOG_VERIFICATION: b"audit_log_verification",
            KeyPurpose.EXPORT_ENCRYPTION: b"export_encryption",
            KeyPurpose.SECURE_SHARING: b"secure_sharing",
            KeyPurpose.TOTP_GENERATION: b"totp_generation",
            KeyPurpose.BACKUP_ENCRYPTION: b"backup_encryption",
            KeyPurpose.SESSION_KEY: b"session_key",
        }
        if purpose not in labels:
            raise ValueError("Unknown key purpose")
        length = 20 if purpose is KeyPurpose.TOTP_GENERATION else 32
        return self._hkdf(master_key, salt, context or labels[purpose], length)

    def derive_key_with_label(self, master_key: bytes, label: str, salt: bytes) -> bytes:
        return self._hkdf(master_key, salt, label.encode("utf-8"), 32)

    def derive_multiple_keys(self, master_key: bytes, salt: bytes, purposes: list) -> Dict[str, bytes]:
        result = {}
        for purpose in purposes:
            if isinstance(purpose, KeyPurpose):
                result[purpose.value] = self.derive_key_for_purpose(master_key, purpose, salt)
            else:
                result[str(purpose)] = self.derive_key_with_label(master_key, str(purpose), salt)
        return result

    def get_key_info(self, key_type: KeyType) -> Dict:
        algorithms = {
            KeyType.ENCRYPTION: ("AES-256-GCM", 32),
            KeyType.AUTHENTICATION: ("Argon2id", 32),
            KeyType.AUDIT_SIGNING: ("HMAC-SHA256", 32),
            KeyType.SHARING: ("AES-256-GCM", 32),
            KeyType.TOTP: ("HMAC-SHA1", 20),
            KeyType.BACKUP: ("AES-256-GCM", 32),
            KeyType.SESSION: ("AES-256-GCM", 32),
        }
        if key_type not in algorithms:
            return {}
        algorithm, length = algorithms[key_type]
        return {"name": key_type.value, "length": length, "algorithm": algorithm}

    def validate_params(self) -> tuple:
        if self.parameter_validator:
            return self.parameter_validator.validate_combined_params(
                self.argon2_time, self.argon2_memory, self.argon2_parallelism, self.pbkdf2_iterations
            )
        return True, []

    def get_current_params(self) -> dict:
        return {
            "argon2_time": self.argon2_time,
            "argon2_memory": self.argon2_memory,
            "argon2_parallelism": self.argon2_parallelism,
            "pbkdf2_iterations": self.pbkdf2_iterations,
        }

    def get_estimated_derivation_time(self) -> int:
        if self.parameter_validator and hasattr(self.parameter_validator, "estimate_derivation_time"):
            return self.parameter_validator.estimate_derivation_time(
                self.argon2_time, self.argon2_memory, self.argon2_parallelism, self.pbkdf2_iterations
            )
        return 0

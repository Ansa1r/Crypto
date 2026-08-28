from __future__ import annotations

import base64
import hashlib
import secrets
from enum import Enum
from typing import Dict, Tuple

from argon2 import PasswordHasher, Type
from argon2.low_level import hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    from src.core.crypto.password_validator import PasswordValidator
except Exception:
    PasswordValidator = None

try:
    from src.core.crypto.parameter_validator import ParameterValidator
except Exception:
    ParameterValidator = None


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


class _FallbackPasswordValidator:
    COMMON = {
        "password", "password123", "qwerty", "qwerty123", "admin", "letmein",
        "welcome", "123456789", "1234567890", "iloveyou"
    }

    def __init__(self):
        self.min_length = 12
        self.require_uppercase = True
        self.require_lowercase = True
        self.require_digits = True
        self.require_symbols = True

    def validate(self, password: str):
        errors = []
        if len(password) < self.min_length:
            errors.append(f"Password must contain at least {self.min_length} characters")
        if self.require_uppercase and not any(char.isupper() for char in password):
            errors.append("Password must contain an uppercase letter")
        if self.require_lowercase and not any(char.islower() for char in password):
            errors.append("Password must contain a lowercase letter")
        if self.require_digits and not any(char.isdigit() for char in password):
            errors.append("Password must contain a digit")
        if self.require_symbols and not any(not char.isalnum() for char in password):
            errors.append("Password must contain a special character")
        if password.lower() in self.COMMON:
            errors.append("Password is too common")
        return not errors, errors

    def get_strength_score(self, password: str) -> int:
        score = 0
        score += len(password) >= 12
        score += len(password) >= 16
        score += any(char.isupper() for char in password) and any(char.islower() for char in password)
        score += any(char.isdigit() for char in password) and any(not char.isalnum() for char in password)
        return min(int(score), 4)

    @staticmethod
    def get_strength_label(score: int) -> str:
        labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
        return labels[max(0, min(4, int(score)))]


class KeyDerivation:
    def __init__(self, config=None):
        config = config or {}
        self.argon2_time = int(config.get("argon2_time", config.get("argon2_time_cost", 3)))
        self.argon2_memory = int(config.get("argon2_memory", config.get("argon2_memory_cost", 65536)))
        self.argon2_parallelism = int(config.get("argon2_parallelism", 4))
        self.pbkdf2_iterations = int(config.get("pbkdf2_iterations", 600000))
        if self.pbkdf2_iterations < 100000:
            self.pbkdf2_iterations = 100000
        self.password_validator = PasswordValidator() if PasswordValidator else _FallbackPasswordValidator()
        self.parameter_validator = ParameterValidator() if ParameterValidator else None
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
        if self.parameter_validator:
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

    def verify_password(self, password: str, stored_hash: str) -> bool:
        try:
            parts = stored_hash.split("$")
            if len(parts) < 6 or parts[1] != "argon2id":
                secrets.compare_digest(hashlib.sha256(password.encode()).digest(), secrets.token_bytes(32))
                return False
            version = int(parts[2].split("=", 1)[1])
            params = dict(item.split("=", 1) for item in parts[3].split(","))
            salt = base64.b64decode(parts[4] + "=" * (-len(parts[4]) % 4))
            expected = base64.b64decode(parts[5] + "=" * (-len(parts[5]) % 4))
            actual = hash_secret_raw(
                secret=password.encode("utf-8"),
                salt=salt,
                time_cost=int(params["t"]),
                memory_cost=int(params["m"]),
                parallelism=int(params["p"]),
                hash_len=len(expected),
                type=Type.ID,
                version=version,
            )
            return secrets.compare_digest(actual, expected)
        except Exception:
            dummy = hashlib.sha256(password.encode("utf-8", errors="ignore")).digest()
            secrets.compare_digest(dummy, secrets.token_bytes(len(dummy)))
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

from __future__ import annotations

import os
from pathlib import Path
from typing import Any


BASE_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_PATH = BASE_DIR / "cryptosafe.db"


class Config:
    DEFAULTS = {
        "database_path": str(DEFAULT_DB_PATH),
        "environment": "production",
        "argon2_time_cost": 3,
        "argon2_memory_cost": 65536,
        "argon2_parallelism": 4,
        "pbkdf2_iterations": 600000,
        "password_min_length": 12,
        "cache_ttl": 3600,
        "clipboard_timeout": 15,
    }

    def __init__(self, overrides: dict[str, Any] | None = None):
        self._values = dict(self.DEFAULTS)
        self._load_environment()
        if overrides:
            self._values.update(overrides)

    def _load_environment(self) -> None:
        mapping = {
            "CRYPTOSAFE_DB_PATH": ("database_path", str),
            "CRYPTOSAFE_ENV": ("environment", str),
            "CRYPTOSAFE_ARGON2_TIME": ("argon2_time_cost", int),
            "CRYPTOSAFE_ARGON2_MEMORY": ("argon2_memory_cost", int),
            "CRYPTOSAFE_ARGON2_PARALLELISM": ("argon2_parallelism", int),
            "CRYPTOSAFE_PBKDF2_ITERATIONS": ("pbkdf2_iterations", int),
            "CRYPTOSAFE_CACHE_TTL": ("cache_ttl", int),
        }
        for env_name, (key, converter) in mapping.items():
            value = os.getenv(env_name)
            if value is not None:
                self._values[key] = converter(value)

    def get(self, key: str, default: Any = None) -> Any:
        return self._values.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._values[key] = value

    @property
    def database_path(self) -> Path:
        return Path(self._values["database_path"]).expanduser().resolve()

    @property
    def environment(self) -> str:
        return str(self._values["environment"])

    def as_dict(self) -> dict[str, Any]:
        return dict(self._values)


config = Config()


class ConfigManager(Config):
    def __init__(self, overrides: dict[str, Any] | None = None):
        super().__init__(overrides)
        self.base_dir = BASE_DIR
        self.db_path = self.database_path

    def get_database_path(self) -> Path:
        return self.database_path

    def is_production(self) -> bool:
        return self.environment == "production"

from __future__ import annotations

import time
from pathlib import Path
from threading import RLock

from src.core.crypto.secure_memory import SecureBuffer


class SessionKeyCache:
    def __init__(self):
        self._items: dict[str, tuple[SecureBuffer, float, int]] = {}
        self._lock = RLock()

    @staticmethod
    def _normalize(db_path) -> str:
        return str(Path(db_path).expanduser().resolve())

    def set(self, db_path, key: bytes, ttl: int = 3600) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("Encryption key must be 32 bytes")
        path = self._normalize(db_path)
        with self._lock:
            old = self._items.pop(path, None)
            if old:
                old[0].wipe()
            self._items[path] = (SecureBuffer(key), time.monotonic(), max(1, int(ttl)))

    def get(self, db_path) -> bytes | None:
        path = self._normalize(db_path)
        with self._lock:
            item = self._items.get(path)
            if item is None:
                return None
            buffer, touched, ttl = item
            if time.monotonic() - touched >= ttl:
                buffer.wipe()
                self._items.pop(path, None)
                return None
            self._items[path] = (buffer, time.monotonic(), ttl)
            return buffer.read()

    def clear(self, db_path) -> None:
        path = self._normalize(db_path)
        with self._lock:
            item = self._items.pop(path, None)
            if item:
                item[0].wipe()

    def clear_all(self) -> None:
        with self._lock:
            values = list(self._items.values())
            self._items.clear()
        for buffer, _, _ in values:
            buffer.wipe()

    def contains(self, db_path) -> bool:
        return self.get(db_path) is not None


session_keys = SessionKeyCache()

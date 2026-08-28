from __future__ import annotations

from threading import RLock
from typing import Callable


class StateManager:
    _callbacks: list[Callable[[], None]] = []
    _callbacks_lock = RLock()

    def __init__(self):
        self._is_locked = True
        self.current_user = None
        self.clipboard_data = None
        self.clipboard_timer = None
        self.inactivity_timer = None

    @classmethod
    def register_lock_callback(cls, callback: Callable[[], None]) -> None:
        with cls._callbacks_lock:
            if callback not in cls._callbacks:
                cls._callbacks.append(callback)

    @classmethod
    def unregister_lock_callback(cls, callback: Callable[[], None]) -> None:
        with cls._callbacks_lock:
            cls._callbacks = [item for item in cls._callbacks if item is not callback]

    @property
    def is_locked(self) -> bool:
        return self._is_locked

    @is_locked.setter
    def is_locked(self, value: bool) -> None:
        new_value = bool(value)
        self._is_locked = new_value
        if new_value:
            with self._callbacks_lock:
                callbacks = list(self._callbacks)
            for callback in callbacks:
                try:
                    callback()
                except Exception:
                    continue

    def lock(self) -> None:
        self.is_locked = True
        self.current_user = None
        self.clipboard_data = None

    def unlock(self, user: str | None = None) -> None:
        self._is_locked = False
        self.current_user = user

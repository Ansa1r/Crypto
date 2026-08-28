from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

from src.core.clipboard.clipboard_monitor import ClipboardMonitor
from src.core.clipboard.platform_adapter import create_platform_adapter
from src.core.security.memory_guard import ProtectedBuffer


@dataclass(frozen=True)
class ClipboardStatus:
    active: bool
    data_type: str | None = None
    source_entry_id: str | None = None
    remaining_seconds: float = 0.0
    blocked: bool = False
    suspicious: bool = False


class ClipboardService:
    def __init__(self, adapter=None, event_bus=None, state_manager=None, settings_getter=None,
                 timeout_seconds: int = 30, monitor: ClipboardMonitor | None = None):
        self.adapter = adapter or create_platform_adapter()
        self.event_bus = event_bus
        self.state_manager = state_manager
        self.settings_getter = settings_getter
        self._timeout = int(timeout_seconds)
        self._lock = threading.RLock()
        self._timer = None
        self._warning_timer = None
        self._buffer: ProtectedBuffer | None = None
        self._data_type = None
        self._source_entry_id = None
        self._expires_at = 0.0
        self._observers: list[Callable[[ClipboardStatus], None]] = []
        self._blocked = False
        self._suspicious = False
        self._ephemeral = None
        self.monitor = monitor or ClipboardMonitor(self.adapter)
        self.monitor.configure(self._on_external_change, self._on_suspicious_access)

    def start(self) -> None:
        self.monitor.start()

    def stop(self) -> None:
        self.clear(reason="service-stop")
        self.monitor.stop()

    def add_observer(self, callback: Callable[[ClipboardStatus], None]) -> None:
        if callable(callback) and callback not in self._observers:
            self._observers.append(callback)

    def remove_observer(self, callback) -> None:
        self._observers = [item for item in self._observers if item is not callback]

    def _publish(self, event_type: str, payload: dict) -> None:
        if self.event_bus:
            self.event_bus.publish(event_type, payload)

    def _notify(self) -> None:
        status = self.status()
        for callback in list(self._observers):
            try:
                callback(status)
            except Exception:
                continue

    def _configured_timeout(self) -> int:
        timeout = self._timeout
        if self.settings_getter:
            try:
                value = self.settings_getter("clipboard_timeout")
                if value is not None:
                    timeout = int(value)
            except Exception:
                pass
        if timeout == 0:
            return 0
        return min(300, max(5, timeout))

    def set_timeout(self, seconds: int | None) -> None:
        value = 0 if seconds is None else int(seconds)
        if value != 0 and not 5 <= value <= 300:
            raise ValueError("Clipboard timeout must be 0 or between 5 and 300 seconds")
        self._timeout = value

    def block_future_copies(self, blocked: bool = True) -> None:
        self._blocked = bool(blocked)
        self._notify()

    def copy_text(self, data: str, data_type: str = "password", source_entry_id: str | None = None,
                  ephemeral: bool = False) -> bool:
        if self.state_manager is not None and getattr(self.state_manager, "is_locked", False):
            raise PermissionError("Vault is locked")
        if self._blocked:
            raise PermissionError("Clipboard copies are blocked after suspicious activity")
        if not isinstance(data, str):
            raise TypeError("Clipboard data must be text")
        if len(data.encode("utf-8")) > 1024 * 1024:
            raise ValueError("Clipboard payload is too large")
        with self._lock:
            self.clear(reason="replaced", publish=False)
            self._buffer = ProtectedBuffer(data.encode("utf-8"))
            self._data_type = str(data_type or "text")[:32]
            self._source_entry_id = None if source_entry_id is None else str(source_entry_id)
            timeout = self._configured_timeout()
            if ephemeral:
                self._ephemeral = self._buffer.read().decode("utf-8", errors="replace")
            else:
                plaintext = self._buffer.read().decode("utf-8", errors="replace")
                if not self.adapter.copy_text(plaintext):
                    self._destroy_buffer()
                    raise RuntimeError("Failed to copy data to clipboard")
                self.monitor.mark_internal_write(plaintext)
            self._expires_at = 0.0 if timeout == 0 else time.monotonic() + timeout
            if timeout:
                self._timer = threading.Timer(timeout, self._on_timeout)
                self._timer.daemon = True
                self._timer.start()
                if timeout > 5:
                    self._warning_timer = threading.Timer(timeout - 5, self._on_warning)
                    self._warning_timer.daemon = True
                    self._warning_timer.start()
            payload = {
                "data_type": self._data_type,
                "source_entry_id": self._source_entry_id,
                "timeout": timeout,
                "ephemeral": bool(ephemeral),
            }
            self._publish("ClipboardCopied", payload)
            self._notify()
            return True

    def copy_password(self, password: str, entry_id: str | None = None) -> bool:
        return self.copy_text(password, "password", entry_id)

    def copy_username(self, username: str, entry_id: str | None = None) -> bool:
        return self.copy_text(username, "username", entry_id)

    def get_ephemeral(self) -> str | None:
        return self._ephemeral

    def _on_warning(self) -> None:
        self._publish("ClipboardClearWarning", {"remaining_seconds": 5, "source_entry_id": self._source_entry_id})
        self._notify()

    def _on_timeout(self) -> None:
        self.clear(reason="timeout")

    def _on_external_change(self, info: dict) -> None:
        with self._lock:
            if self._buffer is None:
                return
            self._suspicious = True
            self._publish("ClipboardExternalChange", {"source_entry_id": self._source_entry_id})
            self.clear(reason="external-change")

    def _on_suspicious_access(self, info: dict) -> None:
        with self._lock:
            if self._buffer is None:
                return
            self._suspicious = True
            self._publish("ClipboardSuspiciousAccess", {
                "source_entry_id": self._source_entry_id,
                "source": info.get("source", "unknown"),
            })
            remaining = max(0.0, self._expires_at - time.monotonic()) if self._expires_at else 0.0
            if remaining > 5:
                if self._timer:
                    self._timer.cancel()
                self._expires_at = time.monotonic() + 5
                self._timer = threading.Timer(5, self._on_timeout)
                self._timer.daemon = True
                self._timer.start()
            self._notify()

    def clear(self, reason: str = "manual", publish: bool = True) -> bool:
        with self._lock:
            for timer in (self._timer, self._warning_timer):
                if timer:
                    timer.cancel()
            self._timer = None
            self._warning_timer = None
            had_content = self._buffer is not None or self._ephemeral is not None
            try:
                self.adapter.clear()
                self.monitor.mark_internal_write("")
                success = True
            except Exception:
                success = False
            self._destroy_buffer()
            self._ephemeral = None
            old_entry_id = self._source_entry_id
            self._data_type = None
            self._source_entry_id = None
            self._expires_at = 0.0
            if publish and had_content:
                self._publish("ClipboardCleared", {"reason": reason, "source_entry_id": old_entry_id, "success": success})
            self._notify()
            return success

    def _destroy_buffer(self) -> None:
        if self._buffer:
            try:
                self._buffer.wipe()
            finally:
                self._buffer = None

    def status(self) -> ClipboardStatus:
        with self._lock:
            remaining = max(0.0, self._expires_at - time.monotonic()) if self._expires_at else 0.0
            return ClipboardStatus(
                active=self._buffer is not None,
                data_type=self._data_type,
                source_entry_id=self._source_entry_id,
                remaining_seconds=remaining,
                blocked=self._blocked,
                suspicious=self._suspicious,
            )

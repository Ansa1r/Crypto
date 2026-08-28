from __future__ import annotations

import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable


@dataclass
class PanicResult:
    activated_at: str
    clipboard_cleared: bool
    memory_wiped: bool
    vault_locked: bool
    exit_requested: bool


class PanicMode:
    def __init__(self, key_manager=None, clipboard_service=None, memory_guard=None, state_manager=None,
                 audit_logger=None, hide_windows: Callable[[], None] | None = None,
                 exit_callback: Callable[[], None] | None = None):
        self.key_manager = key_manager
        self.clipboard_service = clipboard_service
        self.memory_guard = memory_guard
        self.state_manager = state_manager
        self.audit_logger = audit_logger
        self.hide_windows = hide_windows
        self.exit_callback = exit_callback
        self._lock = threading.RLock()
        self.active = False

    def activate(self, reason: str = "manual", exit_application: bool = False) -> PanicResult:
        with self._lock:
            self.active = True
            if self.audit_logger:
                try:
                    self.audit_logger.log(
                        "PanicModeActivated", severity="CRITICAL", source="panic_mode",
                        details={"reason": reason, "exit_requested": bool(exit_application)},
                    )
                except Exception:
                    pass
            clipboard_cleared = False
            memory_wiped = False
            vault_locked = False
            try:
                if self.clipboard_service:
                    clipboard_cleared = bool(self.clipboard_service.clear(reason="panic"))
            except Exception:
                clipboard_cleared = False
            try:
                if self.memory_guard:
                    self.memory_guard.wipe_all()
                    memory_wiped = True
            except Exception:
                memory_wiped = False
            try:
                if self.key_manager:
                    self.key_manager.lock()
                if self.state_manager is not None:
                    self.state_manager.is_locked = True
                    self.state_manager.current_user = None
                vault_locked = True
            except Exception:
                vault_locked = False
            if self.hide_windows:
                try:
                    self.hide_windows()
                except Exception:
                    pass
            result = PanicResult(
                activated_at=datetime.now(timezone.utc).isoformat(),
                clipboard_cleared=clipboard_cleared,
                memory_wiped=memory_wiped,
                vault_locked=vault_locked,
                exit_requested=bool(exit_application),
            )
            if exit_application and self.exit_callback:
                try:
                    self.exit_callback()
                except Exception:
                    pass
            return result

    def recover(self) -> None:
        self.active = False

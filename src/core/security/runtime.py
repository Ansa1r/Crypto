from __future__ import annotations

import threading
from datetime import datetime, timezone

from src.core.audit.audit_logger import AuditLogger
from src.core.audit.log_verifier import LogVerifier
from src.core.clipboard.clipboard_service import ClipboardService
from src.core.key_manager import KeyManager
from src.core.security.activity_monitor import ActivityMonitor
from src.core.security.memory_guard import MemoryGuard
from src.core.security.panic_mode import PanicMode


class SecurityRuntime:
    def __init__(self, db_path, state_manager, event_bus, hide_windows=None, exit_callback=None):
        self.db_path = str(db_path)
        self.state_manager = state_manager
        self.event_bus = event_bus
        self.key_manager = KeyManager().bind_database(self.db_path)
        self.memory_guard = MemoryGuard()
        self.audit_logger = AuditLogger(self.db_path, self.key_manager, event_bus=event_bus)
        self.clipboard = ClipboardService(
            event_bus=event_bus,
            state_manager=state_manager,
            settings_getter=self._get_setting,
            timeout_seconds=self._get_int_setting("clipboard_timeout", 30),
        )
        self.activity_monitor = ActivityMonitor(
            timeout_seconds=int(self._get_setting("auto_lock_timeout") or 300),
            sensitivity=str(self._get_setting("activity_sensitivity") or "medium"),
            on_timeout=self._on_auto_lock,
        )
        self.panic_mode = PanicMode(
            key_manager=self.key_manager,
            clipboard_service=self.clipboard,
            memory_guard=self.memory_guard,
            state_manager=state_manager,
            audit_logger=self.audit_logger,
            hide_windows=hide_windows,
            exit_callback=exit_callback,
        )
        self._lock_callback_registered = False
        self._running = False
        self._verify_timer = None
        self.on_lock = None
        self._state_lock_callback_ref = self._state_lock_callback
        self._inactivity_lock_enabled = self._get_setting("inactivity_lock") is not False

    def _get_setting(self, key):
        from src.database.db import get_setting
        return get_setting(key, self.db_path)

    def _get_int_setting(self, key, default):
        value = self._get_setting(key)
        return int(default if value is None else value)

    def start(self):
        if self._running:
            return
        self.clipboard.start()
        if self._inactivity_lock_enabled:
            self.activity_monitor.start()
        if not self._lock_callback_registered:
            self.state_manager.register_lock_callback(self._state_lock_callback_ref)
            self._lock_callback_registered = True
        self._running = True
        self._verify_and_schedule()

    def stop(self):
        if not self._running:
            return
        if self._verify_timer:
            self._verify_timer.cancel()
            self._verify_timer = None
        try:
            self.activity_monitor.stop()
        finally:
            self.clipboard.stop()
            self.memory_guard.wipe_all()
            if self._lock_callback_registered:
                self.state_manager.unregister_lock_callback(self._state_lock_callback_ref)
                self._lock_callback_registered = False
            self._running = False


    def _record_integrity_alert(self, result) -> None:
        try:
            from src.database.db import get_connection
            with get_connection(self.db_path) as conn:
                conn.execute(
                    "INSERT INTO security_alerts(alert_type, severity, details, created_at) VALUES (?, ?, ?, ?)",
                    ("audit-integrity", "CRITICAL", str(result.reason or "audit verification failed"), datetime.now(timezone.utc).isoformat()),
                )
                conn.commit()
        except Exception:
            pass
        if self.event_bus:
            try:
                self.event_bus.publish("AuditTamperingDetected", {
                    "severity": "CRITICAL",
                    "first_invalid_sequence": result.first_invalid_sequence,
                    "reason": result.reason,
                })
            except Exception:
                pass

    def _verify_and_schedule(self) -> None:
        if not self._running:
            return
        try:
            result = self.verify_audit(limit=1000)
            if not result.valid:
                self._record_integrity_alert(result)
        except Exception:
            pass
        interval = int(self._get_setting("audit_verify_interval") or 86400)
        interval = max(3600, min(7 * 86400, interval))
        self._verify_timer = threading.Timer(interval, self._verify_and_schedule)
        self._verify_timer.daemon = True
        self._verify_timer.start()

    def reload_settings(self):
        timeout = self._get_int_setting("auto_lock_timeout", 300)
        sensitivity = str(self._get_setting("activity_sensitivity") or "medium")
        self.activity_monitor.configure(timeout_seconds=timeout, sensitivity=sensitivity)
        self.clipboard.set_timeout(self._get_int_setting("clipboard_timeout", 30))
        self._inactivity_lock_enabled = self._get_setting("inactivity_lock") is not False
        if self._running:
            if self._inactivity_lock_enabled:
                self.activity_monitor.start()
                self.activity_monitor.resume()
            else:
                self.activity_monitor.stop()

    def record_activity(self, source="user"):
        self.activity_monitor.record_activity(source)

    def _state_lock_callback(self):
        self.clipboard.clear(reason="vault-lock")
        self.memory_guard.wipe_all()
        self.key_manager.clear_keys()

    def _on_auto_lock(self):
        if not self._inactivity_lock_enabled:
            return
        try:
            self.audit_logger.log("AutoLockTriggered", source="activity_monitor", details={"reason": "inactivity"})
        except Exception:
            pass
        self.state_manager.lock()
        if callable(self.on_lock):
            try:
                self.on_lock()
            except Exception:
                pass

    def lock(self, reason="manual"):
        try:
            self.audit_logger.log("VaultLocked", source="security_runtime", details={"reason": str(reason)})
        except Exception:
            pass
        self.state_manager.lock()

    def unlock_completed(self):
        self.panic_mode.recover()
        if self._inactivity_lock_enabled:
            self.activity_monitor.resume()
        self.record_activity("unlock")

    def verify_audit(self, limit=None):
        return LogVerifier(self.db_path).verify(limit)

    def panic(self, reason="hotkey"):
        exit_requested = bool(self._get_setting("panic_exit"))
        return self.panic_mode.activate(reason=reason, exit_application=exit_requested)

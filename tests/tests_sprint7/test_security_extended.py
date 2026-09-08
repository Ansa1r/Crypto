from types import SimpleNamespace

import pytest

from src.core.crypto.secure_memory import SecureBuffer, SecureMemory
from src.core.security import activity_monitor, runtime
from src.core.security.activity_monitor import ActivityMonitor
from src.core.security.memory_guard import MemoryGuard, ProtectedBuffer
from src.core.security.panic_mode import PanicMode
from src.core.security.runtime import SecurityRuntime
from src.core.security.security_profiles import SecurityProfileManager
from src.core.security.side_channel_protection import SideChannelProtection
from src.core.state_manager import StateManager
from src.database.db import close_pool, get_connection, init_db


def test_secure_memory_and_memory_guard_edges(monkeypatch):
    with pytest.raises(TypeError):
        SecureBuffer("text")
    empty = SecureBuffer(b"")
    empty.wipe()
    assert len(empty) == 0
    buffer = SecureMemory.protect(bytearray(b"secret"))
    assert bytes(buffer) == b"secret"
    assert SecureMemory.unprotect(buffer) == b"secret"
    assert SecureMemory.unprotect(bytearray(b"plain")) == b"plain"
    with pytest.raises(TypeError):
        SecureMemory.unprotect("bad")
    mutable = bytearray(b"value")
    SecureMemory.wipe(mutable)
    assert mutable == bytearray(len(mutable))
    SecureMemory.wipe(buffer)
    buffer._try_unlock_pages()

    guard = MemoryGuard()
    guarded = guard.protect(memoryview(b"guarded"))
    assert guarded.size == 7
    assert isinstance(guarded.locked, bool)
    with guarded as entered:
        assert entered.read() == b"guarded"
    assert guarded.wiped
    with pytest.raises(ValueError):
        guarded.read()
    guarded.wipe()
    empty_guarded = ProtectedBuffer(b"")
    assert empty_guarded.size == 1
    guard.wipe(empty_guarded, passes=99)
    values = bytearray(b"abc")
    guard.zero_bytearray(values)
    assert values == b"\x00\x00\x00"
    guard.zero_bytearray(bytearray())
    with pytest.raises(TypeError):
        guard.zero_bytearray(b"abc")


def test_side_channel_all_operations(monkeypatch):
    assert SideChannelProtection.constant_time_compare("same", "same")
    assert SideChannelProtection.constant_time_compare(b"same", b"same")
    assert not SideChannelProtection.constant_time_digest_compare("one", "two")
    assert SideChannelProtection.constant_time_digest_compare(b"one", b"one")
    assert SideChannelProtection.verify_token("token", "token")
    SideChannelProtection.random_delay(False)
    sleeps = []
    monkeypatch.setattr("src.core.security.side_channel_protection.secrets.randbelow", lambda value: value - 1)
    monkeypatch.setattr("src.core.security.side_channel_protection.time.sleep", sleeps.append)
    SideChannelProtection.random_delay(True, 2)
    assert sleeps == [0.002]
    SideChannelProtection.random_delay(True, 0)


def test_activity_monitor_configuration_and_windows_hint(monkeypatch):
    with pytest.raises(ValueError):
        ActivityMonitor(59)
    monitor = ActivityMonitor(60, sensitivity="invalid")
    assert monitor.sensitivity == "medium"
    with pytest.raises(ValueError):
        monitor.configure(timeout_seconds=30000)
    with pytest.raises(ValueError):
        monitor.configure(sensitivity="invalid")
    monitor.configure(timeout_seconds=120, sensitivity="high")
    monitor.record_activity("mouse")
    assert monitor.seconds_idle() >= 0
    monitor.pause()
    assert monitor._paused
    monitor.resume()
    assert not monitor._paused
    monkeypatch.setattr(activity_monitor.platform, "system", lambda: "Linux")
    assert not monitor.session_lock_hint()
    monkeypatch.setattr(activity_monitor.platform, "system", lambda: "Windows")
    monkeypatch.setattr(activity_monitor.ctypes if hasattr(activity_monitor, "ctypes") else activity_monitor, "windll", SimpleNamespace(), raising=False)
    assert isinstance(monitor.session_lock_hint(), bool)


def test_security_profile_validation_and_rollback():
    values = {"auto_lock_timeout": 300, "clipboard_timeout": 30}
    manager = SecurityProfileManager(values.get, lambda key, value: values.__setitem__(key, value))
    with pytest.raises(ValueError):
        manager.preview("unknown")
    valid, errors = manager.validate({"auto_lock_timeout": 1, "clipboard_timeout": 1})
    assert not valid and len(errors) == 2
    valid, errors = manager.validate({
        "auto_lock_timeout": 60,
        "clipboard_timeout": 0,
        "clipboard_security_level": "paranoid",
    })
    assert not valid and "Paranoid" in errors[0]

    calls = []

    def failing_set(key, value):
        calls.append((key, value))
        if key == "clipboard_timeout" and value == 15:
            raise RuntimeError("save")
        values[key] = value

    manager = SecurityProfileManager(values.get, failing_set)
    with pytest.raises(RuntimeError):
        manager.apply("enhanced")
    assert calls


def test_panic_mode_success_and_failures():
    calls = []
    audit = SimpleNamespace(log=lambda *args, **kwargs: calls.append("audit"))
    clipboard = SimpleNamespace(clear=lambda **kwargs: True)
    memory = SimpleNamespace(wipe_all=lambda: calls.append("memory"))
    keys = SimpleNamespace(lock=lambda: calls.append("keys"))
    state = StateManager()
    panic = PanicMode(keys, clipboard, memory, state, audit, lambda: calls.append("hide"), lambda: calls.append("exit"))
    result = panic.activate("test", exit_application=True)
    assert result.clipboard_cleared and result.memory_wiped and result.vault_locked and result.exit_requested
    assert {"audit", "memory", "keys", "hide", "exit"}.issubset(calls)
    panic.recover()
    assert not panic.active

    def fail(*args, **kwargs):
        raise RuntimeError("failure")

    panic = PanicMode(
        SimpleNamespace(lock=fail),
        SimpleNamespace(clear=fail),
        SimpleNamespace(wipe_all=fail),
        StateManager(),
        SimpleNamespace(log=fail),
        fail,
        fail,
    )
    result = panic.activate(exit_application=True)
    assert not result.clipboard_cleared
    assert not result.memory_wiped
    assert not result.vault_locked


class RuntimeClipboard:
    def __init__(self, **kwargs):
        self.timeout = kwargs["timeout_seconds"]
        self.calls = []

    def start(self):
        self.calls.append("start")

    def stop(self):
        self.calls.append("stop")

    def clear(self, reason="manual"):
        self.calls.append(("clear", reason))
        return True

    def set_timeout(self, value):
        self.timeout = value


class RuntimeActivity:
    def __init__(self, **kwargs):
        self.configuration = kwargs
        self.calls = []

    def start(self):
        self.calls.append("start")

    def stop(self):
        self.calls.append("stop")

    def configure(self, **kwargs):
        self.configuration.update(kwargs)

    def record_activity(self, source):
        self.calls.append(("activity", source))

    def resume(self):
        self.calls.append("resume")


class RuntimeKeyManager:
    def bind_database(self, path):
        self.db_path = path
        return self

    def clear_keys(self):
        self.cleared = True


class RuntimeAudit:
    def __init__(self, *args, **kwargs):
        self.events = []

    def log(self, *args, **kwargs):
        self.events.append((args, kwargs))


class RuntimePanic:
    def __init__(self, **kwargs):
        self.calls = []

    def recover(self):
        self.calls.append("recover")

    def activate(self, **kwargs):
        self.calls.append(kwargs)
        return kwargs


class RuntimeTimer:
    def __init__(self, interval, callback):
        self.interval = interval
        self.callback = callback
        self.daemon = False
        self.started = False
        self.cancelled = False

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


def test_security_runtime_full_lifecycle(monkeypatch, tmp_path):
    db_path = tmp_path / "runtime.db"
    init_db(db_path)
    settings = {
        "clipboard_timeout": 0,
        "auto_lock_timeout": 60,
        "activity_sensitivity": "high",
        "inactivity_lock": True,
        "audit_verify_interval": 10,
        "panic_exit": True,
    }
    monkeypatch.setattr("src.database.db.get_setting", lambda key, path=None: settings.get(key))
    monkeypatch.setattr(runtime, "KeyManager", RuntimeKeyManager)
    monkeypatch.setattr(runtime, "AuditLogger", RuntimeAudit)
    monkeypatch.setattr(runtime, "ClipboardService", RuntimeClipboard)
    monkeypatch.setattr(runtime, "ActivityMonitor", RuntimeActivity)
    monkeypatch.setattr(runtime, "MemoryGuard", lambda: SimpleNamespace(wipe_all=lambda: None))
    monkeypatch.setattr(runtime, "PanicMode", RuntimePanic)
    monkeypatch.setattr(runtime.threading, "Timer", RuntimeTimer)
    verification = SimpleNamespace(valid=True, checked_entries=0)
    monkeypatch.setattr(runtime, "LogVerifier", lambda path: SimpleNamespace(verify=lambda limit=None: verification))
    state = StateManager()
    bus = SimpleNamespace(publish=lambda *args: None)
    instance = SecurityRuntime(db_path, state, bus)
    assert instance.clipboard.timeout == 0
    instance.start()
    instance.start()
    assert instance._running
    assert instance._verify_timer.started
    instance.record_activity("keyboard")
    instance.unlock_completed()
    assert instance.lock("manual") is None
    state.is_locked = False
    instance._on_auto_lock()
    assert state.is_locked
    assert instance.panic("shortcut")["exit_application"]
    assert instance.verify_audit() is verification
    instance._state_lock_callback()
    assert instance.key_manager.cleared
    instance.reload_settings()
    instance.stop()
    instance.stop()
    assert not instance._running
    close_pool(db_path)


def test_security_runtime_integrity_alert(monkeypatch, tmp_path):
    db_path = tmp_path / "alert.db"
    init_db(db_path)
    instance = SecurityRuntime.__new__(SecurityRuntime)
    instance.db_path = str(db_path)
    published = []
    instance.event_bus = SimpleNamespace(publish=lambda *args: published.append(args))
    result = SimpleNamespace(reason="tampered", first_invalid_sequence=3)
    instance._record_integrity_alert(result)
    with get_connection(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM security_alerts").fetchone()[0] == 1
    assert published[0][0] == "AuditTamperingDetected"
    instance._inactivity_lock_enabled = False
    instance._on_auto_lock()
    close_pool(db_path)

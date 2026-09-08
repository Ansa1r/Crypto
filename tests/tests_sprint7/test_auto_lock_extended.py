from types import SimpleNamespace

from src.core.crypto import auto_lock_manager
from src.core.crypto.auto_lock_manager import AutoLockManager, LockReason


class FakeTimer:
    instances = []

    def __init__(self, interval, callback):
        self.interval = interval
        self.callback = callback
        self.daemon = False
        self.started = False
        self.cancelled = False
        self.instances.append(self)

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


def test_auto_lock_lifecycle_and_triggers(monkeypatch):
    FakeTimer.instances.clear()
    clock = {"value": 1000.0}
    monkeypatch.setattr(auto_lock_manager.threading, "Timer", FakeTimer)
    monkeypatch.setattr(auto_lock_manager.time, "time", lambda: clock["value"])
    key_manager = SimpleNamespace(calls=0)
    key_manager.logout = lambda clear_cache=True: setattr(key_manager, "calls", key_manager.calls + int(clear_cache))
    manager = AutoLockManager(key_manager, {
        "inactivity_timeout": 10,
        "lock_on_minimize": True,
        "lock_on_background": True,
        "lock_on_system_sleep": True,
        "lock_on_screen_lock": True,
    })
    events = []
    manager.register_listener("*", lambda event, data: events.append((event, data)))
    manager.register_listener("locked", lambda event, data: (_ for _ in ()).throw(RuntimeError("listener")))
    assert FakeTimer.instances[-1].started
    clock["value"] = 1011.0
    manager._check_inactivity()
    assert manager.is_locked()
    assert key_manager.calls == 1
    assert events[-1][0] == "locked"
    assert not manager.lock()
    assert manager.unlock()
    assert not manager.unlock()
    assert events[-1][0] == "unlocked"

    manager.on_window_minimized()
    assert manager.get_lock_history(1)[0]["reason"] == LockReason.MINIMIZE.value
    manager.unlock()
    manager.on_window_background()
    manager.unlock()
    manager.on_system_sleep()
    manager.unlock()
    manager.on_screen_lock()
    assert manager.get_lock_history(1)[0]["reason"] == LockReason.SCREEN_LOCK.value
    status = manager.get_status()
    assert status["total_lock_events"] == 5
    assert status["lock_on_minimize"]
    manager.start()
    assert manager._running
    manager.stop()
    assert not manager._running
    assert manager._lock_timer.cancelled


def test_auto_lock_activity_reschedule_and_configuration(monkeypatch):
    FakeTimer.instances.clear()
    clock = {"value": 100.0}
    monkeypatch.setattr(auto_lock_manager.threading, "Timer", FakeTimer)
    monkeypatch.setattr(auto_lock_manager.time, "time", lambda: clock["value"])
    manager = AutoLockManager(config={"inactivity_timeout": 20})
    first_timer = manager._lock_timer
    clock["value"] = 105.0
    manager._check_inactivity()
    assert manager._lock_timer.interval == 15
    active_timer = manager._lock_timer
    manager.update_activity()
    assert active_timer.cancelled
    assert not first_timer.cancelled
    manager.on_activity_detected()
    manager.update_config({
        "auto_lock_enabled": False,
        "inactivity_timeout": 30,
        "lock_on_minimize": False,
        "lock_on_background": False,
        "lock_on_system_sleep": False,
        "lock_on_screen_lock": False,
    })
    manager._check_inactivity()
    manager.on_window_minimized()
    manager.on_window_background()
    manager.on_system_sleep()
    manager.on_screen_lock()
    assert not manager.is_locked()
    manager.lock(LockReason.MANUAL)
    manager.on_activity_detected()
    assert manager.is_locked()


def test_auto_lock_history_is_bounded(monkeypatch):
    monkeypatch.setattr(auto_lock_manager.threading, "Timer", FakeTimer)
    manager = AutoLockManager(config={"auto_lock_enabled": False})
    for _ in range(105):
        manager._is_locked = False
        manager.lock(LockReason.TIMEOUT)
    assert len(manager._lock_history) == 100

from src.core.security.memory_guard import MemoryGuard
from src.core.security.panic_mode import PanicMode
from src.core.security.runtime import SecurityRuntime
from src.core.security.security_profiles import SecurityProfileManager
from src.core.state_manager import StateManager


class FakeClipboard:
    def __init__(self):
        self.cleared = False
    def clear(self, reason="manual"):
        self.cleared = True
        return True


class FakeKeyManager:
    def __init__(self):
        self.locked = False
    def lock(self):
        self.locked = True


def test_security_profiles_apply():
    values = {"auto_lock_timeout": 300, "clipboard_timeout": 30}
    manager = SecurityProfileManager(values.get, lambda key, value: values.__setitem__(key, value))
    plan = manager.apply("paranoid")
    assert plan["profile"] == "paranoid"
    assert values["auto_lock_timeout"] == 60
    assert values["clipboard_timeout"] == 5
    assert values["security_profile"] == "paranoid"


def test_panic_mode_locks_and_clears():
    state = StateManager()
    state.is_locked = False
    clipboard = FakeClipboard()
    keys = FakeKeyManager()
    panic = PanicMode(keys, clipboard, MemoryGuard(), state)
    result = panic.activate("test")
    assert result.vault_locked
    assert state.is_locked
    assert clipboard.cleared
    assert keys.locked


def test_bound_lock_callback_can_be_removed():
    state = StateManager()

    class Listener:
        def __init__(self):
            self.calls = 0

        def lock(self):
            self.calls += 1

    listener = Listener()
    state.register_lock_callback(listener.lock)
    state.unregister_lock_callback(listener.lock)
    state.lock()
    assert listener.calls == 0


def test_runtime_respects_disabled_inactivity_and_zero_clipboard():
    class Activity:
        def __init__(self):
            self.started = 0
            self.resumed = 0
            self.stopped = 0

        def configure(self, **kwargs):
            self.configuration = kwargs

        def start(self):
            self.started += 1

        def resume(self):
            self.resumed += 1

        def stop(self):
            self.stopped += 1

    class Clipboard:
        def set_timeout(self, value):
            self.timeout = value

    settings = {
        "auto_lock_timeout": 300,
        "activity_sensitivity": "medium",
        "clipboard_timeout": 0,
        "inactivity_lock": False,
    }
    runtime = SecurityRuntime.__new__(SecurityRuntime)
    runtime._get_setting = settings.get
    runtime.activity_monitor = Activity()
    runtime.clipboard = Clipboard()
    runtime._running = True
    runtime.reload_settings()

    assert runtime.clipboard.timeout == 0
    assert runtime.activity_monitor.stopped == 1

    settings["inactivity_lock"] = True
    runtime.reload_settings()

    assert runtime.activity_monitor.started == 1
    assert runtime.activity_monitor.resumed == 1

from src.core.security.memory_guard import MemoryGuard
from src.core.security.panic_mode import PanicMode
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

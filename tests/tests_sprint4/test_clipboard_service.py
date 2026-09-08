from src.core.clipboard.clipboard_service import ClipboardService
from src.core.state_manager import StateManager


class FakeAdapter:
    def __init__(self):
        self.text = ""
        self.token = 0

    def copy_text(self, text):
        self.text = text
        self.token += 1
        return True

    def clear(self):
        self.text = ""
        self.token += 1
        return True

    def read_text(self):
        return self.text

    def change_token(self):
        return self.token


def unlocked_state():
    state = StateManager()
    state.is_locked = False
    return state


def test_copy_and_clear_password():
    adapter = FakeAdapter()
    service = ClipboardService(adapter=adapter, state_manager=unlocked_state(), timeout_seconds=30)
    service.copy_password("secret-value", "entry-1")
    assert adapter.text == "secret-value"
    assert service.status().active
    assert service.clear("test") is True
    assert adapter.text == ""
    assert not service.status().active


def test_locked_vault_blocks_copy():
    adapter = FakeAdapter()
    state = StateManager()
    state.is_locked = True
    service = ClipboardService(adapter=adapter, state_manager=state)
    try:
        service.copy_password("secret")
        assert False
    except PermissionError:
        assert adapter.text == ""


def test_timeout_validation():
    service = ClipboardService(adapter=FakeAdapter(), state_manager=unlocked_state())
    service.set_timeout(5)
    service.set_timeout(300)
    service.set_timeout(None)
    assert service._configured_timeout() == 0


def test_bound_observer_can_be_removed():
    service = ClipboardService(adapter=FakeAdapter(), state_manager=unlocked_state())

    class Observer:
        def __init__(self):
            self.calls = 0

        def update(self, status):
            self.calls += 1

    observer = Observer()
    service.add_observer(observer.update)
    service.remove_observer(observer.update)
    service.copy_password("secret")
    assert observer.calls == 0
    service.clear()

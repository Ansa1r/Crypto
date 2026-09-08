import sys
from types import SimpleNamespace

import pytest

from src.core.clipboard import platform_adapter
from src.core.clipboard.clipboard_monitor import ClipboardMonitor
from src.core.clipboard.clipboard_service import ClipboardService
from src.core.clipboard.platform_adapter import (
    ClipboardAdapter,
    LinuxClipboardAdapter,
    MacOSClipboardAdapter,
    PyperclipAdapter,
    WindowsClipboardAdapter,
)
from src.core.state_manager import StateManager


class Adapter:
    def __init__(self):
        self.text = ""
        self.token = 0
        self.fail_copy = False
        self.fail_clear = False

    def copy_text(self, text):
        if self.fail_copy:
            return False
        self.text = text
        self.token += 1
        return True

    def clear(self):
        if self.fail_clear:
            raise RuntimeError("clear")
        self.text = ""
        self.token += 1
        return True

    def read_text(self):
        return self.text

    def change_token(self):
        return self.token


class Timer:
    def __init__(self, interval, callback):
        self.interval = interval
        self.callback = callback
        self.daemon = False
        self.cancelled = False
        self.started = False

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


def unlocked_state():
    state = StateManager()
    state.is_locked = False
    return state


def test_clipboard_service_branches(monkeypatch):
    monkeypatch.setattr("src.core.clipboard.clipboard_service.threading.Timer", Timer)
    adapter = Adapter()
    events = []
    bus = SimpleNamespace(publish=lambda name, payload: events.append((name, payload)))
    service = ClipboardService(adapter, bus, unlocked_state(), lambda key: 12, timeout_seconds=30)
    statuses = []
    service.add_observer(statuses.append)
    service.add_observer(lambda status: (_ for _ in ()).throw(RuntimeError("observer")))
    service.start()
    assert service.copy_username("alice", "entry")
    assert service.status().remaining_seconds > 0
    service._on_warning()
    assert events[-1][0] == "ClipboardClearWarning"
    service._on_suspicious_access({"source": "test"})
    assert service.status().suspicious
    assert service._timer.interval == 5
    service._on_timeout()
    assert not service.status().active
    assert statuses

    assert service.copy_text("ephemeral", ephemeral=True)
    assert service.get_ephemeral() == "ephemeral"
    service._on_external_change({})
    assert not service.status().active
    service.block_future_copies()
    with pytest.raises(PermissionError):
        service.copy_text("blocked")
    service.block_future_copies(False)
    with pytest.raises(TypeError):
        service.copy_text(123)
    with pytest.raises(ValueError):
        service.copy_text("x" * (1024 * 1024 + 1))
    with pytest.raises(ValueError):
        service.set_timeout(4)
    service.set_timeout(300)
    service.settings_getter = lambda key: (_ for _ in ()).throw(RuntimeError("setting"))
    assert service._configured_timeout() == 300
    service.stop()


def test_clipboard_service_copy_and_clear_failures(monkeypatch):
    monkeypatch.setattr("src.core.clipboard.clipboard_service.threading.Timer", Timer)
    adapter = Adapter()
    service = ClipboardService(adapter, state_manager=unlocked_state(), timeout_seconds=5)
    adapter.fail_copy = True
    with pytest.raises(RuntimeError):
        service.copy_password("secret")
    adapter.fail_copy = False
    assert service.copy_password("secret")
    adapter.fail_clear = True
    assert not service.clear()
    service._on_external_change({})
    service._on_suspicious_access({})
    service._destroy_buffer()


def test_pyperclip_and_base_adapter(monkeypatch):
    values = {"text": None}
    fake = SimpleNamespace(
        copy=lambda value: values.__setitem__("text", value),
        paste=lambda: values["text"],
    )
    monkeypatch.setitem(sys.modules, "pyperclip", fake)
    adapter = PyperclipAdapter()
    assert adapter.copy_text("value")
    assert adapter.read_text() == "value"
    assert adapter.change_token() == hash("value")
    assert adapter.clear()
    values["text"] = None
    assert adapter.read_text() == ""

    class Broken(ClipboardAdapter):
        def copy_text(self, text):
            return False

        def clear(self):
            return False

        def read_text(self):
            raise RuntimeError("read")

    assert Broken().change_token() is None


def test_windows_clipboard_adapter(monkeypatch):
    state = {"text": None, "closed": 0}
    fake = SimpleNamespace(
        CF_UNICODETEXT=13,
        OpenClipboard=lambda: None,
        EmptyClipboard=lambda: state.__setitem__("text", None),
        SetClipboardData=lambda kind, text: state.__setitem__("text", text),
        CloseClipboard=lambda: state.__setitem__("closed", state["closed"] + 1),
        IsClipboardFormatAvailable=lambda kind: state["text"] is not None,
        GetClipboardData=lambda kind: state["text"],
    )
    monkeypatch.setitem(sys.modules, "win32clipboard", fake)
    monkeypatch.setitem(sys.modules, "win32con", SimpleNamespace(CF_UNICODETEXT=13))
    adapter = WindowsClipboardAdapter()
    assert adapter.copy_text("hello")
    assert adapter.read_text() == "hello"
    assert adapter.clear()
    assert adapter.read_text() == ""
    assert state["closed"] == 4
    assert isinstance(adapter.change_token(), int) or adapter.change_token() is None


def test_macos_clipboard_adapter(monkeypatch):
    class Board:
        def __init__(self):
            self.text = None
            self.count = 1

        def clearContents(self):
            self.text = None
            self.count += 1

        def setString_forType_(self, text, kind):
            self.text = text
            self.count += 1
            return True

        def stringForType_(self, kind):
            return self.text

        def changeCount(self):
            return self.count

    board = Board()
    pasteboard = SimpleNamespace(generalPasteboard=lambda: board)
    monkeypatch.setitem(sys.modules, "AppKit", SimpleNamespace(NSPasteboard=pasteboard, NSPasteboardTypeString="text"))
    adapter = MacOSClipboardAdapter()
    assert adapter.copy_text("hello")
    assert adapter.read_text() == "hello"
    assert adapter.change_token() == board.count
    assert adapter.clear()
    assert adapter.read_text() == ""


@pytest.mark.parametrize(
    ("wayland", "xclip", "xsel", "expected"),
    [(True, None, None, "wl-copy"), (False, "/bin/xclip", None, "/bin/xclip"), (False, None, "/bin/xsel", "/bin/xsel")],
)
def test_linux_clipboard_backends(monkeypatch, wayland, xclip, xsel, expected):
    monkeypatch.setenv("WAYLAND_DISPLAY", "display" if wayland else "")
    tools = {
        "wl-copy": "wl-copy" if wayland else None,
        "wl-paste": "wl-paste" if wayland else None,
        "xclip": xclip,
        "xsel": xsel,
    }
    monkeypatch.setattr(platform_adapter.shutil, "which", tools.get)
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=b"clipboard")

    monkeypatch.setattr(platform_adapter.subprocess, "run", run)
    adapter = LinuxClipboardAdapter()
    assert adapter.copy_text("hello")
    assert calls[-1][0][0] == expected
    assert adapter.read_text() == "clipboard"
    assert adapter.clear()


def test_linux_backend_missing_and_factory(monkeypatch):
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(platform_adapter.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError):
        LinuxClipboardAdapter()

    sentinel = object()
    monkeypatch.setattr(platform_adapter, "WindowsClipboardAdapter", lambda: sentinel)
    monkeypatch.setattr(platform_adapter.platform, "system", lambda: "Windows")
    assert platform_adapter.create_platform_adapter() is sentinel
    monkeypatch.setattr(platform_adapter, "WindowsClipboardAdapter", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(platform_adapter, "PyperclipAdapter", lambda: sentinel)
    assert platform_adapter.create_platform_adapter() is sentinel
    assert platform_adapter.create_platform_adapter(prefer_native=False) is sentinel


def test_clipboard_monitor_changes_and_lifecycle(monkeypatch):
    adapter = Adapter()
    monitor = ClipboardMonitor(adapter, poll_interval=0.01)
    suspicious = []
    external = []
    assert monitor.configure(external.append, suspicious.append) is monitor
    monitor.report_external_access("manual")
    assert suspicious[-1]["source"] == "manual"
    monitor.mark_internal_write("secret")
    assert monitor._expected_hash == monitor._digest("secret")
    monitor.start()
    monitor.start()
    monitor.stop()
    monitor.report_external_access()

    class StopSequence:
        def __init__(self):
            self.calls = 0

        def wait(self, interval):
            self.calls += 1
            return self.calls > 3

    class SequenceAdapter(Adapter):
        def __init__(self):
            super().__init__()
            self.tokens = iter([0, 0, 1, 2])
            self.text = "different"

        def change_token(self):
            return next(self.tokens)

    sequence = SequenceAdapter()
    monitor = ClipboardMonitor(sequence)
    monitor._stop = StopSequence()
    monitor._expected_token = 1
    monitor._expected_hash = monitor._digest("secret")
    monitor.configure(external.append, suspicious.append)
    monitor._run()
    assert external

    sequence = SequenceAdapter()
    sequence.text = "secret"
    monitor = ClipboardMonitor(sequence)
    monitor._stop = StopSequence()
    monitor._expected_token = 99
    monitor._expected_hash = monitor._digest("secret")
    monitor.configure(external.append, suspicious.append)
    monitor._run()
    assert any(item["source"] == "clipboard-sequence-change" for item in suspicious)

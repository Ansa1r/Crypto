from src.core.clipboard.clipboard_monitor import ClipboardMonitor


class FakeAdapter:
    def __init__(self):
        self.text = ""
        self.token = 0

    def read_text(self):
        return self.text

    def change_token(self):
        return self.token


def test_monitor_marks_internal_write():
    adapter = FakeAdapter()
    monitor = ClipboardMonitor(adapter)
    adapter.text = "secret"
    adapter.token = 7
    monitor.mark_internal_write("secret")
    assert monitor._expected_token == 7
    assert monitor._expected_hash

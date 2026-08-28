import time

from src.core.security.activity_monitor import ActivityMonitor


def test_activity_monitor_timeout_callback():
    called = []
    monitor = ActivityMonitor(60, lambda: called.append(True), "high")
    monitor._last_activity = time.monotonic() - 61
    monitor.start()
    time.sleep(0.7)
    monitor.stop()
    assert called == [True]

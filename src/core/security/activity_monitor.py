from __future__ import annotations

import platform
import threading
import time
from typing import Callable


class ActivityMonitor:
    SENSITIVITY = {"low": 2.0, "medium": 1.0, "high": 0.5}

    def __init__(self, timeout_seconds: int = 300, on_timeout: Callable[[], None] | None = None,
                 sensitivity: str = "medium"):
        self.timeout_seconds = self._validate_timeout(timeout_seconds)
        self.on_timeout = on_timeout
        self.sensitivity = sensitivity if sensitivity in self.SENSITIVITY else "medium"
        self._last_activity = time.monotonic()
        self._stop = threading.Event()
        self._thread = None
        self._paused = False
        self._lock = threading.RLock()
        self._timed_out = False

    @staticmethod
    def _validate_timeout(seconds: int) -> int:
        value = int(seconds)
        if not 60 <= value <= 8 * 60 * 60:
            raise ValueError("Auto-lock timeout must be between 60 and 28800 seconds")
        return value

    def configure(self, timeout_seconds: int | None = None, sensitivity: str | None = None) -> None:
        with self._lock:
            if timeout_seconds is not None:
                self.timeout_seconds = self._validate_timeout(timeout_seconds)
            if sensitivity is not None:
                if sensitivity not in self.SENSITIVITY:
                    raise ValueError("Sensitivity must be low, medium or high")
                self.sensitivity = sensitivity

    def record_activity(self, source: str = "user") -> None:
        with self._lock:
            self._last_activity = time.monotonic()
            self._timed_out = False

    def seconds_idle(self) -> float:
        with self._lock:
            return max(0.0, time.monotonic() - self._last_activity)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="cryptosafe-activity-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False
        self.record_activity("resume")

    def _run(self) -> None:
        while not self._stop.wait(self.SENSITIVITY[self.sensitivity]):
            if self._paused or self._timed_out:
                continue
            if self.seconds_idle() >= self.timeout_seconds:
                self._timed_out = True
                if self.on_timeout:
                    try:
                        self.on_timeout()
                    except Exception:
                        pass

    @staticmethod
    def session_lock_hint() -> bool:
        if platform.system() != "Windows":
            return False
        try:
            import ctypes
            DESKTOP_SWITCHDESKTOP = 0x0100
            desk = ctypes.windll.user32.OpenInputDesktop(0, False, DESKTOP_SWITCHDESKTOP)
            if not desk:
                return True
            ctypes.windll.user32.CloseDesktop(desk)
            return False
        except Exception:
            return False

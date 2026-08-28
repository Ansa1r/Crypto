from __future__ import annotations

import hashlib
import threading
import time
from typing import Callable


class ClipboardMonitor:
    def __init__(self, adapter, poll_interval: float = 0.75):
        self.adapter = adapter
        self.poll_interval = max(0.25, float(poll_interval))
        self._stop = threading.Event()
        self._thread = None
        self._expected_token = None
        self._expected_hash = None
        self._on_external_change: Callable[[dict], None] | None = None
        self._on_suspicious_access: Callable[[dict], None] | None = None

    @staticmethod
    def _digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()

    def configure(self, on_external_change=None, on_suspicious_access=None):
        self._on_external_change = on_external_change
        self._on_suspicious_access = on_suspicious_access
        return self

    def mark_internal_write(self, plaintext: str | None = None) -> None:
        self._expected_token = self.adapter.change_token()
        self._expected_hash = None if plaintext is None else self._digest(plaintext)

    def report_external_access(self, source: str = "unknown") -> None:
        if self._on_suspicious_access:
            self._on_suspicious_access({"source": source, "detected_at": time.time()})

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="cryptosafe-clipboard-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _run(self) -> None:
        last_token = self.adapter.change_token()
        while not self._stop.wait(self.poll_interval):
            try:
                token = self.adapter.change_token()
                if token == last_token:
                    continue
                last_token = token
                if token == self._expected_token:
                    continue
                text = self.adapter.read_text()
                current_hash = self._digest(text)
                if self._expected_hash and current_hash == self._expected_hash:
                    self.report_external_access("clipboard-sequence-change")
                    continue
                if self._on_external_change:
                    self._on_external_change({"token": token, "changed_at": time.time()})
            except Exception:
                continue

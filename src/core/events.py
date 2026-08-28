from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from threading import RLock
from typing import Any, Callable


AUDIT_STUB_RECORDS: list[dict[str, Any]] = []
EventHandler = Callable[[dict[str, Any]], None]


class EventBus:
    def __init__(self, max_workers: int = 2):
        self._handlers: dict[str, list[tuple[EventHandler, bool]]] = defaultdict(list)
        self._lock = RLock()
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cryptosafe-events")
        self.subscribe("*", default_audit_handler)

    def subscribe(self, event_type: str, handler: EventHandler, asynchronous: bool = False) -> None:
        if not event_type or not callable(handler):
            raise ValueError("Invalid event subscription")
        with self._lock:
            item = (handler, bool(asynchronous))
            if item not in self._handlers[event_type]:
                self._handlers[event_type].append(item)

    def unsubscribe(self, event_type: str, handler: EventHandler) -> None:
        with self._lock:
            self._handlers[event_type] = [item for item in self._handlers.get(event_type, []) if item[0] is not handler]

    def publish(self, event_type: str, data: dict[str, Any] | None = None) -> None:
        payload = dict(data or {})
        payload.setdefault("event_type", event_type)
        with self._lock:
            handlers = list(self._handlers.get(event_type, [])) + list(self._handlers.get("*", []))
        for handler, asynchronous in handlers:
            if asynchronous:
                self._executor.submit(self._safe_call, handler, payload)
            else:
                self._safe_call(handler, payload)

    def publish_async(self, event_type: str, data: dict[str, Any] | None = None) -> None:
        payload = dict(data or {})
        payload.setdefault("event_type", event_type)
        with self._lock:
            handlers = list(self._handlers.get(event_type, [])) + list(self._handlers.get("*", []))
        for handler, _ in handlers:
            self._executor.submit(self._safe_call, handler, payload)

    @staticmethod
    def _safe_call(handler: EventHandler, payload: dict[str, Any]) -> None:
        try:
            handler(dict(payload))
        except Exception:
            return

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)


def default_audit_handler(event: dict[str, Any]) -> None:
    AUDIT_STUB_RECORDS.append(dict(event))
    if len(AUDIT_STUB_RECORDS) > 1000:
        del AUDIT_STUB_RECORDS[:-1000]


def get_audit_stub_records() -> list[dict[str, Any]]:
    return [dict(item) for item in AUDIT_STUB_RECORDS]

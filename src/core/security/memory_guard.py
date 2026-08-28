from __future__ import annotations

import ctypes
import platform
import threading
import weakref


class ProtectedBuffer:
    def __init__(self, data: bytes | bytearray | memoryview):
        raw = bytes(data)
        self._size = max(1, len(raw))
        self._buffer = ctypes.create_string_buffer(self._size)
        self._address = ctypes.addressof(self._buffer)
        self._locked = False
        self._wiped = False
        if raw:
            ctypes.memmove(self._address, raw, len(raw))
        self._lock_pages()

    def _lock_pages(self) -> None:
        try:
            system = platform.system()
            if system == "Windows":
                self._locked = bool(ctypes.windll.kernel32.VirtualLock(ctypes.c_void_p(self._address), ctypes.c_size_t(self._size)))
            else:
                libc = ctypes.CDLL(None)
                self._locked = libc.mlock(ctypes.c_void_p(self._address), ctypes.c_size_t(self._size)) == 0
            try:
                if system == "Linux":
                    libc = ctypes.CDLL(None)
                    MADV_DONTDUMP = 16
                    libc.madvise(ctypes.c_void_p(self._address), ctypes.c_size_t(self._size), MADV_DONTDUMP)
            except Exception:
                pass
        except Exception:
            self._locked = False

    @property
    def size(self) -> int:
        return self._size

    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def wiped(self) -> bool:
        return self._wiped

    def read(self) -> bytes:
        if self._wiped:
            raise ValueError("Secure buffer has been wiped")
        return ctypes.string_at(self._address, self._size)

    def wipe(self, passes: int = 1) -> None:
        if self._wiped:
            return
        passes = max(1, min(3, int(passes)))
        for _ in range(passes):
            ctypes.memset(ctypes.c_void_p(self._address), 0, self._size)
        self._unlock_pages()
        self._wiped = True

    def _unlock_pages(self) -> None:
        if not self._locked:
            return
        try:
            if platform.system() == "Windows":
                ctypes.windll.kernel32.VirtualUnlock(ctypes.c_void_p(self._address), ctypes.c_size_t(self._size))
            else:
                ctypes.CDLL(None).munlock(ctypes.c_void_p(self._address), ctypes.c_size_t(self._size))
        except Exception:
            pass
        self._locked = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.wipe()
        return False

    def __del__(self):
        try:
            self.wipe()
        except Exception:
            pass


class MemoryGuard:
    def __init__(self):
        self._buffers = weakref.WeakSet()
        self._lock = threading.RLock()

    def protect(self, data: bytes | bytearray | memoryview | str) -> ProtectedBuffer:
        if isinstance(data, str):
            data = data.encode("utf-8")
        buffer = ProtectedBuffer(data)
        with self._lock:
            self._buffers.add(buffer)
        return buffer

    def wipe(self, buffer: ProtectedBuffer, passes: int = 1) -> None:
        buffer.wipe(passes=passes)

    def wipe_all(self) -> None:
        with self._lock:
            buffers = list(self._buffers)
        for buffer in buffers:
            try:
                buffer.wipe()
            except Exception:
                continue

    @staticmethod
    def zero_bytearray(value: bytearray) -> None:
        if not isinstance(value, bytearray):
            raise TypeError("Expected bytearray")
        if not value:
            return
        view = (ctypes.c_ubyte * len(value)).from_buffer(value)
        ctypes.memset(ctypes.addressof(view), 0, len(value))

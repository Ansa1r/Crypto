from __future__ import annotations

import ctypes
import os
from threading import RLock


class SecureBuffer:
    def __init__(self, data: bytes | bytearray):
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("SecureBuffer requires bytes-like data")
        self._buffer = bytearray(data)
        self._lock = RLock()
        self._locked = False
        self._address = None
        self._try_lock_pages()

    def _try_lock_pages(self) -> None:
        if not self._buffer:
            return
        try:
            address = ctypes.addressof(ctypes.c_char.from_buffer(self._buffer))
            length = len(self._buffer)
            if os.name == "nt":
                result = ctypes.windll.kernel32.VirtualLock(ctypes.c_void_p(address), ctypes.c_size_t(length))
            else:
                libc = ctypes.CDLL(None)
                result = libc.mlock(ctypes.c_void_p(address), ctypes.c_size_t(length))
            self._locked = bool(result)
            self._address = address
        except Exception:
            self._locked = False
            self._address = None

    def read(self) -> bytes:
        with self._lock:
            return bytes(self._buffer)

    def wipe(self) -> None:
        with self._lock:
            if not self._buffer:
                return
            for pattern in (0xA5, 0x5A, 0x00):
                for index in range(len(self._buffer)):
                    self._buffer[index] = pattern
            self._try_unlock_pages()

    def _try_unlock_pages(self) -> None:
        if not self._locked or self._address is None or not self._buffer:
            return
        try:
            length = len(self._buffer)
            if os.name == "nt":
                ctypes.windll.kernel32.VirtualUnlock(ctypes.c_void_p(self._address), ctypes.c_size_t(length))
            else:
                libc = ctypes.CDLL(None)
                libc.munlock(ctypes.c_void_p(self._address), ctypes.c_size_t(length))
        except Exception:
            pass
        finally:
            self._locked = False
            self._address = None

    def __bytes__(self) -> bytes:
        return self.read()

    def __len__(self) -> int:
        return len(self._buffer)

    def __del__(self):
        try:
            self.wipe()
        except Exception:
            pass


class SecureMemory:
    @staticmethod
    def protect(data: bytes | bytearray) -> SecureBuffer:
        return SecureBuffer(data)

    @staticmethod
    def unprotect(data: SecureBuffer | bytes | bytearray) -> bytes:
        if isinstance(data, SecureBuffer):
            return data.read()
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        raise TypeError("Unsupported secure memory object")

    @staticmethod
    def wipe(data) -> None:
        if isinstance(data, SecureBuffer):
            data.wipe()
        elif isinstance(data, bytearray):
            for pattern in (0xA5, 0x5A, 0x00):
                for index in range(len(data)):
                    data[index] = pattern

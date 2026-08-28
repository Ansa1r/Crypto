from __future__ import annotations

import os
import platform
import shutil
import subprocess
from abc import ABC, abstractmethod


class ClipboardAdapter(ABC):
    @abstractmethod
    def copy_text(self, text: str) -> bool:
        raise NotImplementedError

    @abstractmethod
    def clear(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def read_text(self) -> str:
        raise NotImplementedError

    def change_token(self):
        try:
            return hash(self.read_text())
        except Exception:
            return None


class PyperclipAdapter(ClipboardAdapter):
    def __init__(self):
        import pyperclip
        self.pyperclip = pyperclip

    def copy_text(self, text: str) -> bool:
        self.pyperclip.copy(str(text))
        return True

    def clear(self) -> bool:
        self.pyperclip.copy("")
        return True

    def read_text(self) -> str:
        value = self.pyperclip.paste()
        return "" if value is None else str(value)


class WindowsClipboardAdapter(ClipboardAdapter):
    def __init__(self):
        import win32clipboard
        self.win32clipboard = win32clipboard
        try:
            import win32con
            self.cf_unicode = win32con.CF_UNICODETEXT
        except Exception:
            self.cf_unicode = win32clipboard.CF_UNICODETEXT

    def _open(self):
        self.win32clipboard.OpenClipboard()

    def copy_text(self, text: str) -> bool:
        try:
            self._open()
            self.win32clipboard.EmptyClipboard()
            self.win32clipboard.SetClipboardData(self.cf_unicode, str(text))
            return True
        finally:
            try:
                self.win32clipboard.CloseClipboard()
            except Exception:
                pass

    def clear(self) -> bool:
        try:
            self._open()
            self.win32clipboard.EmptyClipboard()
            return True
        finally:
            try:
                self.win32clipboard.CloseClipboard()
            except Exception:
                pass

    def read_text(self) -> str:
        try:
            self._open()
            if not self.win32clipboard.IsClipboardFormatAvailable(self.cf_unicode):
                return ""
            value = self.win32clipboard.GetClipboardData(self.cf_unicode)
            return "" if value is None else str(value)
        finally:
            try:
                self.win32clipboard.CloseClipboard()
            except Exception:
                pass

    def change_token(self):
        try:
            import ctypes
            return int(ctypes.windll.user32.GetClipboardSequenceNumber())
        except Exception:
            return super().change_token()


class MacOSClipboardAdapter(ClipboardAdapter):
    def __init__(self):
        from AppKit import NSPasteboard, NSPasteboardTypeString
        self.NSPasteboard = NSPasteboard
        self.NSPasteboardTypeString = NSPasteboardTypeString
        self.board = NSPasteboard.generalPasteboard()

    def copy_text(self, text: str) -> bool:
        self.board.clearContents()
        return bool(self.board.setString_forType_(str(text), self.NSPasteboardTypeString))

    def clear(self) -> bool:
        self.board.clearContents()
        return True

    def read_text(self) -> str:
        value = self.board.stringForType_(self.NSPasteboardTypeString)
        return "" if value is None else str(value)

    def change_token(self):
        try:
            return int(self.board.changeCount())
        except Exception:
            return super().change_token()


class LinuxClipboardAdapter(ClipboardAdapter):
    def __init__(self):
        self._wayland = bool(os.environ.get("WAYLAND_DISPLAY")) and shutil.which("wl-copy") and shutil.which("wl-paste")
        self._xclip = shutil.which("xclip")
        self._xsel = shutil.which("xsel")
        if not self._wayland and not self._xclip and not self._xsel:
            raise RuntimeError("No native Linux clipboard backend available")

    def copy_text(self, text: str) -> bool:
        raw = str(text).encode("utf-8")
        if self._wayland:
            subprocess.run(["wl-copy", "--type", "text/plain"], input=raw, check=True, timeout=2)
        elif self._xclip:
            subprocess.run([self._xclip, "-selection", "clipboard"], input=raw, check=True, timeout=2)
        else:
            subprocess.run([self._xsel, "--clipboard", "--input"], input=raw, check=True, timeout=2)
        return True

    def clear(self) -> bool:
        return self.copy_text("")

    def read_text(self) -> str:
        if self._wayland:
            proc = subprocess.run(["wl-paste", "--no-newline"], capture_output=True, check=False, timeout=2)
        elif self._xclip:
            proc = subprocess.run([self._xclip, "-selection", "clipboard", "-o"], capture_output=True, check=False, timeout=2)
        else:
            proc = subprocess.run([self._xsel, "--clipboard", "--output"], capture_output=True, check=False, timeout=2)
        return proc.stdout.decode("utf-8", errors="replace")


def create_platform_adapter(prefer_native: bool = True) -> ClipboardAdapter:
    system = platform.system()
    if prefer_native:
        try:
            if system == "Windows":
                return WindowsClipboardAdapter()
            if system == "Darwin":
                return MacOSClipboardAdapter()
            if system == "Linux":
                return LinuxClipboardAdapter()
        except Exception:
            pass
    return PyperclipAdapter()

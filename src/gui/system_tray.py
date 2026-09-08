from __future__ import annotations

from PyQt6.QtCore import QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import QLineEdit, QMenu, QSystemTrayIcon, QWidgetAction


class CryptoSafeSystemTray(QSystemTrayIcon):
    clipboardStatusChanged = pyqtSignal(object)

    def __init__(self, window, runtime, parent=None):
        super().__init__(self._state_icon(False), parent or window)
        self.window = window
        self.runtime = runtime
        self._locked = False
        self._busy_phase = False
        self._busy_timer = QTimer(self)
        self._busy_timer.timeout.connect(self._animate_busy)
        self.setToolTip("CryptoSafe Manager — Unlocked")

        menu = QMenu()
        self.status_action = QAction("Status: Unlocked", menu)
        self.status_action.setEnabled(False)
        menu.addAction(self.status_action)

        search_action = QWidgetAction(menu)
        self.quick_search = QLineEdit()
        self.quick_search.setPlaceholderText("Quick search...")
        self.quick_search.returnPressed.connect(self._run_search)
        search_action.setDefaultWidget(self.quick_search)
        menu.addAction(search_action)

        show_action = QAction("Show CryptoSafe", menu)
        show_action.triggered.connect(self.show_window)
        menu.addAction(show_action)
        lock_action = QAction("Lock Vault", menu)
        lock_action.triggered.connect(window.lock_vault)
        menu.addAction(lock_action)

        self.clipboard_action = QAction("Clipboard: empty", menu)
        self.clipboard_action.setEnabled(False)
        menu.addAction(self.clipboard_action)
        clear_action = QAction("Clear Clipboard", menu)
        clear_action.triggered.connect(lambda: runtime.clipboard.clear(reason="tray"))
        menu.addAction(clear_action)

        panic_action = QAction("Panic Mode", menu)
        panic_action.triggered.connect(lambda: window.activate_panic_mode("tray"))
        menu.addAction(panic_action)
        settings_action = QAction("Settings", menu)
        settings_action.triggered.connect(window.show_settings)
        menu.addAction(settings_action)
        menu.addSeparator()
        exit_action = QAction("Exit", menu)
        exit_action.triggered.connect(window.close)
        menu.addAction(exit_action)
        self.setContextMenu(menu)
        self.activated.connect(self._activated)
        self.clipboardStatusChanged.connect(self._clipboard_status)
        self._clipboard_observer = self.clipboardStatusChanged.emit
        runtime.clipboard.add_observer(self._clipboard_observer)

    @staticmethod
    def _state_icon(locked: bool, busy: bool = False) -> QIcon:
        pixmap = QPixmap(24, 24)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        if busy:
            color = QColor(245, 158, 11)
        elif locked:
            color = QColor(220, 38, 38)
        else:
            color = QColor(22, 163, 74)
        painter.setBrush(color)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawEllipse(2, 2, 20, 20)
        painter.end()
        return QIcon(pixmap)

    def _activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self.show_window()

    def _run_search(self):
        query = self.quick_search.text().strip()
        self.show_window()
        if hasattr(self.window, "search_box"):
            self.window.search_box.setText(query)
            self.window.search_box.setFocus()

    def _clipboard_status(self, status):
        if status.active:
            seconds = int(round(status.remaining_seconds))
            label = status.data_type or "data"
            self.clipboard_action.setText(f"Clipboard: {label} ({seconds}s)")
        else:
            self.clipboard_action.setText("Clipboard: empty")

    def shutdown(self):
        self._busy_timer.stop()
        self.runtime.clipboard.remove_observer(self._clipboard_observer)
        self.hide()

    def show_window(self):
        self.window.showNormal()
        self.window.raise_()
        self.window.activateWindow()

    def update_state(self, locked: bool):
        self._locked = bool(locked)
        self.status_action.setText("Status: Locked" if locked else "Status: Unlocked")
        self.setToolTip("CryptoSafe Manager — Locked" if locked else "CryptoSafe Manager — Unlocked")
        self.setIcon(self._state_icon(self._locked))

    def set_busy(self, busy: bool):
        if busy:
            self._busy_timer.start(350)
        else:
            self._busy_timer.stop()
            self.setIcon(self._state_icon(self._locked))

    def _animate_busy(self):
        self._busy_phase = not self._busy_phase
        self.setIcon(self._state_icon(self._locked, busy=self._busy_phase))

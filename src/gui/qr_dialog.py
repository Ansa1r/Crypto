from __future__ import annotations

from pathlib import Path

from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QPixmap
from PyQt6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
)

from src.core.import_export.key_exchange import KeyExchangeService


class QRCodeDialog(QDialog):
    def __init__(self, parent=None, payload: str = "", refresh_factory=None, clipboard_service=None):
        super().__init__(parent)
        self.payload = payload
        self.refresh_factory = refresh_factory
        self.clipboard_service = clipboard_service
        self.chunks = KeyExchangeService.chunk_payload(payload) if payload else []
        self.index = 0
        self.setWindowTitle("CryptoSafe QR Code")
        self.setMinimumSize(620, 720)
        root = QVBoxLayout(self)
        self.info = QLabel()
        root.addWidget(self.info)
        self.image = QLabel()
        self.image.setMinimumSize(500, 500)
        self.image.setScaledContents(False)
        root.addWidget(self.image, 1)
        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(100)
        root.addWidget(self.details)
        buttons = QHBoxLayout()
        self.prev_btn = QPushButton("Previous")
        self.next_btn = QPushButton("Next")
        copy_btn = QPushButton("Copy Payload")
        save_btn = QPushButton("Save PNG")
        close_btn = QPushButton("Close")
        buttons.addWidget(self.prev_btn)
        buttons.addWidget(self.next_btn)
        buttons.addStretch()
        buttons.addWidget(copy_btn)
        buttons.addWidget(save_btn)
        buttons.addWidget(close_btn)
        root.addLayout(buttons)
        self.prev_btn.clicked.connect(self.previous)
        self.next_btn.clicked.connect(self.next)
        copy_btn.clicked.connect(self.copy_payload)
        save_btn.clicked.connect(self.save_png)
        close_btn.clicked.connect(self.close)
        self._refresh_timer = QTimer(self)
        if callable(refresh_factory):
            self._refresh_timer.timeout.connect(self.refresh_payload)
            self._refresh_timer.start(4 * 60 * 1000)
        self.render()

    def render(self):
        if not self.chunks:
            self.image.clear()
            return
        current = self.chunks[self.index]
        png = KeyExchangeService.qr_png(current, "M")
        pixmap = QPixmap()
        pixmap.loadFromData(png, "PNG")
        self.image.setPixmap(pixmap.scaled(500, 500))
        self.info.setText(f"QR chunk {self.index + 1} of {len(self.chunks)}")
        self.details.setPlainText(f"Encrypted payload size: {len(self.payload.encode('utf-8'))} bytes\nChecksum and expiry are embedded in the QR envelope.")
        self.prev_btn.setEnabled(self.index > 0)
        self.next_btn.setEnabled(self.index + 1 < len(self.chunks))

    def previous(self):
        if self.index > 0:
            self.index -= 1
            self.render()

    def next(self):
        if self.index + 1 < len(self.chunks):
            self.index += 1
            self.render()

    def copy_payload(self):
        if not self.clipboard_service:
            QMessageBox.warning(self, "QR", "Secure clipboard is unavailable.")
            return
        try:
            self.clipboard_service.copy_text(self.payload, "sharing-payload")
            QMessageBox.information(self, "QR", "Encrypted QR payload copied securely.")
        except Exception as exc:
            QMessageBox.warning(self, "QR", f"Could not copy payload securely:\n{str(exc)}")

    def save_png(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save QR Code", str(Path.home() / f"cryptosafe_qr_{self.index + 1}.png"), "PNG (*.png)")
        if not path:
            return
        if not path.lower().endswith(".png"):
            path += ".png"
        Path(path).write_bytes(KeyExchangeService.qr_png(self.chunks[self.index], "M"))

    def refresh_payload(self):
        if not callable(self.refresh_factory):
            return
        self.payload = str(self.refresh_factory())
        self.chunks = KeyExchangeService.chunk_payload(self.payload)
        self.index = 0
        self.render()

from __future__ import annotations

import json
from pathlib import Path

from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QVBoxLayout,
)

from src.core.audit.audit_logger import AuditLogger
from src.core.import_export.key_exchange import KeyExchangeService
from src.core.import_export.sharing_service import SharingService
from src.gui.qr_dialog import QRCodeDialog
from src.core.key_manager import KeyManager


class SharingDialog(QDialog):
    def __init__(self, parent=None, db_path=None, entry=None):
        super().__init__(parent)
        self.db_path = db_path
        self.entry = entry or {}
        self.setWindowTitle("Share Entry")
        self.setMinimumWidth(500)
        root = QVBoxLayout(self)
        root.addWidget(QLabel(f"Entry: {self.entry.get('title', '')}"))
        form = QFormLayout()
        root.addLayout(form)

        self.method = QComboBox()
        self.method.addItem("Password protected", "password")
        self.method.addItem("Recipient RSA public key", "rsa")
        self.method.addItem("Recipient EC public key", "ec")
        form.addRow("Method:", self.method)
        self.recipient = QComboBox()
        self.recipient.setEditable(True)
        self.recipient.addItem("")
        try:
            exchange = KeyExchangeService(self.db_path)
            for contact in exchange.list_contacts():
                label = contact.get("identifier") or contact.get("name") or ""
                self.recipient.addItem(str(label), contact)
        except Exception:
            pass
        form.addRow("Recipient:", self.recipient)
        self.secret_or_key = QLineEdit()
        self.secret_or_key.setPlaceholderText("Password or path to recipient public key")
        form.addRow("Password/key:", self.secret_or_key)
        self.permissions = QComboBox()
        self.permissions.addItems(["read", "edit"])
        form.addRow("Permissions:", self.permissions)
        self.delivery = QComboBox()
        self.delivery.addItems(["file", "QR"])
        form.addRow("Delivery:", self.delivery)
        self.days = QSpinBox()
        self.days.setRange(1, 30)
        self.days.setValue(1)
        form.addRow("Expires after:", self.days)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._create)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _create(self):
        manager = KeyManager().bind_database(self.db_path)
        audit = AuditLogger(self.db_path, manager)
        service = SharingService(audit, self.db_path)
        method = self.method.currentData()
        value = self.secret_or_key.text().strip()
        try:
            if method == "password":
                if not value:
                    raise ValueError("Share password is required")
                package = service.create_password_share(
                    self.entry, value, self.recipient.currentText(), self.permissions.currentText(), self.days.value()
                )
            else:
                public_key = Path(value).read_bytes()
                if method == "rsa":
                    package = service.create_rsa_share(
                        self.entry, public_key, self.recipient.currentText(), self.permissions.currentText(), self.days.value()
                    )
                else:
                    package = service.create_ec_share(
                        self.entry, public_key, self.recipient.currentText(), self.permissions.currentText(), self.days.value()
                    )
            if self.delivery.currentText() == "QR":
                exchange = KeyExchangeService(self.db_path)
                payload = exchange.make_qr_payload("encrypted_entry", json.dumps(package, ensure_ascii=False, separators=(",", ":")), 300)
                runtime = getattr(self.parent(), "security_runtime", None)
                clipboard_service = getattr(runtime, "clipboard", None)
                QRCodeDialog(self, payload, clipboard_service=clipboard_service).exec()
            else:
                path, _ = QFileDialog.getSaveFileName(self, "Save Share Package", str(Path.home() / "cryptosafe_share.json"), "JSON (*.json)")
                if not path:
                    return
                if not path.lower().endswith(".json"):
                    path += ".json"
                Path(path).write_text(json.dumps(package, ensure_ascii=False, indent=2), encoding="utf-8")
                QMessageBox.information(self, "Share", f"Encrypted share package saved to:\n{path}")
            self.accept()
        except Exception as exc:
            QMessageBox.critical(self, "Share failed", str(exc))

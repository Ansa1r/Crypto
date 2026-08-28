from __future__ import annotations

from pathlib import Path

from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)

from src.core.audit.audit_logger import AuditLogger
from src.core.import_export.exporter import VaultExporter
from src.core.import_export.importer import VaultImporter
from src.core.key_manager import KeyManager
from src.core.vault.entry_manager import EntryManager


class ImportExportDialog(QDialog):
    def __init__(self, parent=None, db_path=None, mode="export"):
        super().__init__(parent)
        self.db_path = db_path
        self.mode = mode
        self.setWindowTitle("Export Vault" if mode == "export" else "Import Vault")
        self.setMinimumWidth(500)
        root = QVBoxLayout(self)
        form = QFormLayout()
        root.addLayout(form)

        self.path_edit = QLineEdit()
        browse = QPushButton("Browse...")
        browse.clicked.connect(self._browse)
        row = QHBoxLayout()
        row.addWidget(self.path_edit, 1)
        row.addWidget(browse)
        form.addRow("File:", row)

        self.format_box = QComboBox()
        if mode == "export":
            self.format_box.addItem("CryptoSafe encrypted JSON", "native-json")
            self.format_box.addItem("CSV", "csv")
            self.format_box.addItem("Bitwarden JSON", "bitwarden-json")
            self.format_box.addItem("LastPass CSV", "lastpass-csv")
        else:
            self.format_box.addItem("Auto detect", "auto")
            self.format_box.addItem("CryptoSafe encrypted JSON", "native-json")
            self.format_box.addItem("CSV", "csv")
            self.format_box.addItem("Bitwarden JSON", "bitwarden-json")
            self.format_box.addItem("LastPass CSV", "lastpass-csv")
        form.addRow("Format:", self.format_box)

        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Required for encrypted CryptoSafe format")
        form.addRow("Export/import password:", self.password)

        self.mode_box = QComboBox()
        self.mode_box.addItems(["merge", "replace", "dry-run"])
        self.duplicate_box = QComboBox()
        self.duplicate_box.addItems(["skip", "update", "duplicate"])
        if mode == "import":
            form.addRow("Import mode:", self.mode_box)
            form.addRow("Duplicates:", self.duplicate_box)

        self.plaintext = QCheckBox("I understand this format may contain plaintext passwords")
        self.plaintext.setChecked(False)
        root.addWidget(self.plaintext)
        root.addWidget(QLabel("CryptoSafe encrypted JSON is the recommended default."))

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._run)
        buttons.rejected.connect(self.reject)
        root.addWidget(buttons)

    def _browse(self):
        if self.mode == "export":
            path, _ = QFileDialog.getSaveFileName(self, "Export Vault", str(Path.home()), "All files (*)")
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Import Vault", str(Path.home()), "All files (*)")
        if path:
            self.path_edit.setText(path)

    def _services(self):
        manager = KeyManager().bind_database(self.db_path)
        entries = EntryManager(self.db_path, manager)
        audit = AuditLogger(self.db_path, manager)
        return entries, audit

    def _run(self):
        path = self.path_edit.text().strip()
        if not path:
            QMessageBox.warning(self, "File", "Select a file first.")
            return
        format_name = self.format_box.currentData()
        password = self.password.text()
        try:
            entries, audit = self._services()
            if self.mode == "export":
                exporter = VaultExporter(entries, audit, self.db_path)
                if format_name == "native-json":
                    if not password:
                        raise ValueError("An export password is required for encrypted JSON")
                    exporter.export_native(path, password)
                elif format_name == "csv":
                    exporter.export_csv(path, password=password or None, allow_plaintext=self.plaintext.isChecked())
                elif format_name == "bitwarden-json":
                    exporter.export_bitwarden(path, allow_plaintext=self.plaintext.isChecked())
                elif format_name == "lastpass-csv":
                    exporter.export_lastpass(path, allow_plaintext=self.plaintext.isChecked())
                QMessageBox.information(self, "Export", "Export completed successfully.")
            else:
                importer = VaultImporter(entries, audit)
                selected_format = None if format_name == "auto" else format_name
                result = importer.import_file(
                    path,
                    password=password or None,
                    format_name=selected_format,
                    mode=self.mode_box.currentText(),
                    duplicate_policy=self.duplicate_box.currentText(),
                    dry_run=self.mode_box.currentText() == "dry-run",
                )
                QMessageBox.information(
                    self,
                    "Import",
                    f"Created: {result['created']}\nUpdated: {result['updated']}\nSkipped: {result['skipped']}",
                )
            self.accept()
        except Exception as exc:
            QMessageBox.critical(self, "Operation failed", str(exc))

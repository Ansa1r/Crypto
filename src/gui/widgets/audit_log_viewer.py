from __future__ import annotations

import json
from pathlib import Path

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
)

from src.core.audit.log_formatters import AuditLogFormatter
from src.core.audit.log_verifier import LogVerifier
from src.database.db import get_audit_logs, get_connection, verify_master_password


class AuditLogViewer(QDialog):
    PAGE_SIZE = 50

    def __init__(self, parent=None, db_path=None):
        super().__init__(parent)
        self.db_path = db_path
        self.page = 0
        self.rows = []
        self.setWindowTitle("Audit Log Viewer")
        self.setMinimumSize(950, 650)

        root = QVBoxLayout(self)
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search event, source or details...")
        self.event_filter = QComboBox()
        self.event_filter.addItem("All events", "")
        self.severity_filter = QComboBox()
        self.severity_filter.addItems(["All severities", "INFO", "WARN", "ERROR", "CRITICAL"])
        filters.addWidget(self.search, 1)
        filters.addWidget(self.event_filter)
        filters.addWidget(self.severity_filter)
        root.addLayout(filters)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["#", "Timestamp", "Event", "Severity", "Source", "Entry ID"])
        self.table.setSortingEnabled(True)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table, 3)

        self.details = QTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select an audit entry to inspect structured details and integrity metadata.")
        root.addWidget(self.details, 2)

        nav = QHBoxLayout()
        self.integrity = QLabel("Integrity: not checked")
        self.prev_btn = QPushButton("Previous")
        self.next_btn = QPushButton("Next")
        self.verify_btn = QPushButton("Verify Integrity")
        self.export_btn = QPushButton("Export...")
        self.refresh_btn = QPushButton("Refresh")
        self.close_btn = QPushButton("Close")
        nav.addWidget(self.integrity)
        nav.addStretch()
        nav.addWidget(self.prev_btn)
        nav.addWidget(self.next_btn)
        nav.addWidget(self.verify_btn)
        nav.addWidget(self.export_btn)
        nav.addWidget(self.refresh_btn)
        nav.addWidget(self.close_btn)
        root.addLayout(nav)

        self.search.textChanged.connect(self._reset_and_load)
        self.event_filter.currentIndexChanged.connect(self._reset_and_load)
        self.severity_filter.currentIndexChanged.connect(self._reset_and_load)
        self.table.itemSelectionChanged.connect(self._show_selected)
        self.prev_btn.clicked.connect(self._previous)
        self.next_btn.clicked.connect(self._next)
        self.verify_btn.clicked.connect(self.verify_integrity)
        self.export_btn.clicked.connect(self.export_logs)
        self.refresh_btn.clicked.connect(self.load_logs)
        self.close_btn.clicked.connect(self.close)
        self.load_logs()

    def _reset_and_load(self):
        self.page = 0
        self.load_logs()

    def _query_rows(self):
        if not self.db_path:
            return []
        clauses = []
        params = []
        event_type = self.event_filter.currentData() or ""
        severity = self.severity_filter.currentText()
        search = self.search.text().strip()
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if severity != "All severities":
            clauses.append("severity = ?")
            params.append(severity)
        if search:
            clauses.append("(event_type LIKE ? OR source LIKE ? OR details LIKE ? OR user_id LIKE ?)")
            value = f"%{search}%"
            params.extend([value, value, value, value])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        params.extend([self.PAGE_SIZE + 1, self.page * self.PAGE_SIZE])
        with get_connection(self.db_path) as conn:
            rows = conn.execute(
                f"SELECT * FROM audit_log{where} ORDER BY sequence_number DESC LIMIT ? OFFSET ?",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def _reload_event_types(self):
        current = self.event_filter.currentData() or ""
        with get_connection(self.db_path) as conn:
            values = [row[0] for row in conn.execute(
                "SELECT DISTINCT event_type FROM audit_log WHERE event_type <> '' ORDER BY event_type"
            ).fetchall()]
        self.event_filter.blockSignals(True)
        self.event_filter.clear()
        self.event_filter.addItem("All events", "")
        for value in values:
            self.event_filter.addItem(value, value)
        idx = self.event_filter.findData(current)
        self.event_filter.setCurrentIndex(max(0, idx))
        self.event_filter.blockSignals(False)

    def load_logs(self):
        if not self.db_path:
            return
        self._reload_event_types()
        queried = self._query_rows()
        has_next = len(queried) > self.PAGE_SIZE
        self.rows = queried[:self.PAGE_SIZE]
        self.table.setSortingEnabled(False)
        self.table.setRowCount(len(self.rows))
        for row_index, log in enumerate(self.rows):
            values = [
                log.get("sequence_number", ""),
                log.get("timestamp", ""),
                log.get("event_type") or log.get("action", ""),
                log.get("severity", ""),
                log.get("source", ""),
                log.get("entry_id") or "",
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, log)
                self.table.setItem(row_index, column, item)
        self.table.setSortingEnabled(True)
        self.prev_btn.setEnabled(self.page > 0)
        self.next_btn.setEnabled(has_next)
        self._show_selected()

    def _show_selected(self):
        items = self.table.selectedItems()
        if not items:
            self.details.clear()
            return
        row = items[0].row()
        log = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
        details = log.get("details")
        try:
            parsed = json.loads(details) if isinstance(details, str) else details
        except Exception:
            parsed = details
        display = {
            "sequence_number": log.get("sequence_number"),
            "timestamp": log.get("timestamp"),
            "event_type": log.get("event_type"),
            "severity": log.get("severity"),
            "user_id": log.get("user_id"),
            "source": log.get("source"),
            "entry_id": log.get("entry_id"),
            "details": parsed,
            "previous_hash": log.get("previous_hash"),
            "entry_hash": log.get("entry_hash"),
            "key_id": log.get("key_id"),
            "signature": log.get("signature"),
        }
        self.details.setPlainText(json.dumps(display, ensure_ascii=False, indent=2))

    def _previous(self):
        if self.page > 0:
            self.page -= 1
            self.load_logs()

    def _next(self):
        self.page += 1
        self.load_logs()

    def verify_integrity(self):
        result = LogVerifier(self.db_path).verify()
        if result.valid:
            self.integrity.setText(f"Integrity: VALID ({result.checked_entries} entries)")
            QMessageBox.information(self, "Audit Integrity", "All audit signatures and hash-chain links are valid.")
        else:
            self.integrity.setText(f"Integrity: INVALID at #{result.first_invalid_sequence}")
            QMessageBox.critical(self, "Audit Integrity", f"Tampering or corruption detected: {result.reason}")

    def export_logs(self):
        from PyQt6.QtWidgets import QInputDialog, QLineEdit as QtLineEdit

        password, ok = QInputDialog.getText(
            self,
            "Confirm Audit Export",
            "Enter master password:",
            QtLineEdit.EchoMode.Password,
        )
        if not ok or not password:
            return
        if not verify_master_password(password, self.db_path):
            QMessageBox.critical(self, "Export", "Master password verification failed.")
            return
        path, selected = QFileDialog.getSaveFileName(
            self,
            "Export Audit Log",
            str(Path.home() / "cryptosafe_audit.json"),
            "Signed JSON (*.json);;CSV (*.csv);;PDF (*.pdf)",
        )
        if not path:
            return
        fmt = "json" if "JSON" in selected else "csv" if "CSV" in selected else "pdf"
        suffix = "." + fmt
        if not path.lower().endswith(suffix):
            path += suffix
        logs = get_audit_logs(100000, self.db_path)
        AuditLogFormatter.write(path, logs, fmt, {"verified_before_export": LogVerifier(self.db_path).verify().valid})
        try:
            from src.database.db import add_audit_log
            add_audit_log("AuditLogExported", details={"format": fmt, "count": len(logs)}, db_path=self.db_path)
        except Exception:
            pass
        QMessageBox.information(self, "Export", f"Audit log exported to:\n{path}")

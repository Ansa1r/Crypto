import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout,
    QHBoxLayout, QPushButton, QLabel, QLineEdit,
    QMessageBox, QDialog, QStatusBar, QDialogButtonBox,
    QFrame, QFileDialog
)
from PyQt6.QtCore import Qt, QSize, QEvent, QTimer
from PyQt6.QtGui import QAction, QFont, QKeySequence, QShortcut

from src.core.state_manager import StateManager
from src.core.events import EventBus
from src.database.db import (
    init_db, add_vault_entry, get_all_vault_entries,
    update_vault_entry, delete_vault_entry, search_vault_entries,
    add_audit_log, set_master_password, verify_master_password,
    has_master_password
)

state_manager = StateManager()
event_bus = EventBus()

from src.gui.widgets.password_entry import PasswordEntry
from src.gui.widgets.secure_table import SecureTable
from src.gui.widgets.audit_log_viewer import AuditLogViewer
from src.gui.widgets.entry_dialog import EntryDialog
from src.gui.settings_dialog import SettingsDialog
from src.core.security.runtime import SecurityRuntime
from src.gui.import_export_dialog import ImportExportDialog
from src.gui.sharing_dialog import SharingDialog
from src.gui.system_tray import CryptoSafeSystemTray


class UnlockDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Unlock Vault")
        self.setFixedSize(420, 220)
        self.setModal(True)

        layout = QVBoxLayout()

        label = QLabel("Enter master password:")
        label.setFont(QFont("Helvetica", 11))
        layout.addWidget(label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.password_input = PasswordEntry()
        self.password_input.setFixedWidth(300)
        layout.addWidget(self.password_input, alignment=Qt.AlignmentFlag.AlignCenter)

        button_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                      QDialogButtonBox.StandardButton.Cancel)
        button_box.accepted.connect(self.accept)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box, alignment=Qt.AlignmentFlag.AlignCenter)

        self.setLayout(layout)
        self.password_input.entry.setFocus()

    def get_password(self):
        return self.password_input.text() if self.exec() == QDialog.DialogCode.Accepted else None


class FirstRunDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("First Run - Create Vault")
        self.setFixedSize(480, 350)
        self.setModal(True)

        layout = QVBoxLayout()

        title = QLabel("Create Master Password:")
        title.setFont(QFont("Helvetica", 11))
        layout.addWidget(title, alignment=Qt.AlignmentFlag.AlignCenter)

        self.password_input = PasswordEntry()
        self.password_input.setFixedWidth(300)
        layout.addWidget(self.password_input, alignment=Qt.AlignmentFlag.AlignCenter)

        confirm_label = QLabel("Confirm Password:")
        confirm_label.setFont(QFont("Helvetica", 11))
        layout.addWidget(confirm_label, alignment=Qt.AlignmentFlag.AlignCenter)

        self.confirm_input = PasswordEntry()
        self.confirm_input.setFixedWidth(300)
        layout.addWidget(self.confirm_input, alignment=Qt.AlignmentFlag.AlignCenter)

        db_label = QLabel("Database Location:")
        db_label.setFont(QFont("Helvetica", 11))
        layout.addWidget(db_label, alignment=Qt.AlignmentFlag.AlignCenter)

        db_layout = QHBoxLayout()
        self.db_path_input = QLineEdit()
        self.db_path_input.setText(os.path.join(os.path.expanduser("~"), "cryptosafe.db"))
        self.db_path_input.setFixedWidth(250)
        db_layout.addWidget(self.db_path_input)
        browse_btn = QPushButton("Browse...")
        browse_btn.clicked.connect(self.browse_db_path)
        db_layout.addWidget(browse_btn)
        layout.addLayout(db_layout)

        button_box = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok |
                                      QDialogButtonBox.StandardButton.Cancel)
        button_box.accepted.connect(self.accept)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box, alignment=Qt.AlignmentFlag.AlignCenter)

        self.setLayout(layout)
        self.password_input.entry.setFocus()

    def browse_db_path(self):
        path = QFileDialog.getSaveFileName(self, "Select DB Path", os.path.expanduser("~"), "SQLite DB (*.db)")[0]
        if path:
            if not path.endswith('.db'):
                path += '.db'
            self.db_path_input.setText(path)

    def get_data(self):
        if self.exec() == QDialog.DialogCode.Accepted:
            return (self.password_input.text(), self.confirm_input.text(), self.db_path_input.text())
        return None, None, None


class CryptoSafeMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CryptoSafe Manager")
        self.setMinimumSize(800, 500)
        self.resize(900, 600)

        self.current_db_path = None
        self.current_entries = []
        self.max_attempts = 3
        self.attempts = 0
        self.security_runtime = None
        self.tray_icon = None
        self.table = None
        self._security_ui_timer = None
        self._lock_ui_visible = False
        self._shake_points = []
        self._panic_shortcut = QShortcut(QKeySequence("Ctrl+Shift+Esc"), self)
        self._panic_shortcut.activated.connect(lambda: self.activate_panic_mode("hotkey"))

        self._create_menu()
        self._create_toolbar()
        self._create_status_bar()

        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        self.layout = QVBoxLayout(self.central_widget)

        self._check_lock_state()

    def _create_menu(self):
        menubar = self.menuBar()

        file_menu = menubar.addMenu("File")

        new_vault_action = QAction("New Vault...", self)
        new_vault_action.triggered.connect(self.new_vault)
        file_menu.addAction(new_vault_action)

        open_vault_action = QAction("Open Vault...", self)
        open_vault_action.triggered.connect(self.open_vault)
        file_menu.addAction(open_vault_action)

        file_menu.addSeparator()

        backup_action = QAction("Backup...", self)
        backup_action.triggered.connect(self.backup)
        file_menu.addAction(backup_action)

        restore_action = QAction("Restore...", self)
        restore_action.triggered.connect(self.restore)
        file_menu.addAction(restore_action)

        export_action = QAction("Export Vault...", self)
        export_action.triggered.connect(self.export_vault)
        file_menu.addAction(export_action)
        import_action = QAction("Import Vault...", self)
        import_action.triggered.connect(self.import_vault)
        file_menu.addAction(import_action)

        file_menu.addSeparator()

        change_password_action = QAction("Change Master Password...", self)
        change_password_action.triggered.connect(self.change_password)
        file_menu.addAction(change_password_action)

        lock_action = QAction("Lock Vault", self)
        lock_action.triggered.connect(self.lock_vault)
        file_menu.addAction(lock_action)

        file_menu.addSeparator()

        exit_action = QAction("Exit", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        edit_menu = menubar.addMenu("Edit")

        add_entry_action = QAction("Add Entry...", self)
        add_entry_action.triggered.connect(self.add_entry)
        edit_menu.addAction(add_entry_action)

        edit_entry_action = QAction("Edit Selected", self)
        edit_entry_action.triggered.connect(self.edit_entry)
        edit_menu.addAction(edit_entry_action)

        delete_entry_action = QAction("Delete Selected", self)
        delete_entry_action.triggered.connect(self.delete_entry)
        edit_menu.addAction(delete_entry_action)

        share_action = QAction("Share Selected...", self)
        share_action.triggered.connect(self.share_selected_entry)
        edit_menu.addAction(share_action)

        view_menu = menubar.addMenu("View")

        audit_log_action = QAction("Show Audit Log", self)
        audit_log_action.triggered.connect(self.show_audit_log)
        view_menu.addAction(audit_log_action)

        settings_action = QAction("Settings...", self)
        settings_action.triggered.connect(self.show_settings)
        view_menu.addAction(settings_action)

        help_menu = menubar.addMenu("Help")

        about_action = QAction("About", self)
        about_action.triggered.connect(self.show_about)
        help_menu.addAction(about_action)

    def change_password(self):
        if state_manager.is_locked:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return

        if not self.current_db_path:
            QMessageBox.warning(self, "Warning", "No vault is open")
            return

        from src.core.key_manager import KeyManager
        from src.gui.change_password_dialog import ChangePasswordDialog
        from src.database.db import get_pbkdf2_salt, has_master_password

        if not has_master_password(self.current_db_path):
            QMessageBox.critical(self, "Error", "No master password set for this vault")
            return

        key_manager = KeyManager()
        stored_auth_hash = None

        from src.database.db import get_connection
        with get_connection(self.current_db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT key_data FROM key_store WHERE key_type = 'auth_hash' ORDER BY created_at DESC LIMIT 1")
            row = cursor.fetchone()
            if row:
                stored_auth_hash = row['key_data'].decode('utf-8')

        if not stored_auth_hash:
            QMessageBox.critical(self, "Error", "Could not retrieve authentication data")
            return

        dialog = ChangePasswordDialog(self, key_manager, self.current_db_path, stored_auth_hash)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.load_entries()
            add_audit_log("PasswordChanged", details="Master password changed", db_path=self.current_db_path)

    def _start_security_runtime(self):
        if not self.current_db_path or state_manager.is_locked:
            return
        if self.security_runtime and self.security_runtime.db_path == str(self.current_db_path):
            self.security_runtime.unlock_completed()
            return
        self._stop_security_runtime()
        self.security_runtime = SecurityRuntime(
            self.current_db_path,
            state_manager,
            event_bus,
            hide_windows=self.hide,
            exit_callback=QApplication.instance().quit,
        )
        self.security_runtime.on_lock = None
        self.security_runtime.start()
        self._security_ui_timer = QTimer(self)
        self._security_ui_timer.setInterval(500)
        self._security_ui_timer.timeout.connect(self._poll_security_state)
        self._security_ui_timer.start()
        app = QApplication.instance()
        if app:
            app.installEventFilter(self)
        try:
            self.security_runtime.verify_audit(limit=1000)
        except Exception:
            pass
        self.tray_icon = CryptoSafeSystemTray(self, self.security_runtime, self)
        self.tray_icon.update_state(False)
        self.tray_icon.show()

    def _stop_security_runtime(self):
        if self._security_ui_timer:
            self._security_ui_timer.stop()
            self._security_ui_timer.deleteLater()
            self._security_ui_timer = None
        app = QApplication.instance()
        if app:
            try:
                app.removeEventFilter(self)
            except Exception:
                pass
        if self.tray_icon:
            try:
                self.tray_icon.shutdown()
            except Exception:
                self.tray_icon.hide()
            self.tray_icon.deleteLater()
        self.tray_icon = None
        if self.security_runtime:
            try:
                self.security_runtime.stop()
            except Exception:
                pass
        self.security_runtime = None

    def _security_lock_ui(self):
        if self.tray_icon:
            self.tray_icon.update_state(True)
        self._check_lock_state()

    def _poll_security_state(self):
        if state_manager.is_locked and not self._lock_ui_visible:
            self._security_lock_ui()
        elif not state_manager.is_locked:
            self._lock_ui_visible = False

    def eventFilter(self, obj, event):
        if self.security_runtime and not state_manager.is_locked:
            if event.type() in {
                QEvent.Type.MouseMove,
                QEvent.Type.MouseButtonPress,
                QEvent.Type.KeyPress,
                QEvent.Type.FocusIn,
                QEvent.Type.Wheel,
            }:
                self.security_runtime.record_activity(event.type().name)
            if event.type() == QEvent.Type.MouseMove and obj is self:
                try:
                    point = event.globalPosition().toPoint()
                    self._shake_points.append((point.x(), point.y()))
                    self._shake_points = self._shake_points[-10:]
                    if len(self._shake_points) >= 8:
                        reversals = 0
                        last_direction = 0
                        for index in range(1, len(self._shake_points)):
                            dx = self._shake_points[index][0] - self._shake_points[index - 1][0]
                            direction = 1 if dx > 30 else -1 if dx < -30 else 0
                            if direction and last_direction and direction != last_direction:
                                reversals += 1
                            if direction:
                                last_direction = direction
                        if reversals >= 4:
                            self._shake_points.clear()
                            QTimer.singleShot(0, lambda: self.activate_panic_mode("mouse-shake"))
                except Exception:
                    pass
        return super().eventFilter(obj, event)

    def activate_panic_mode(self, reason="manual"):
        if not self.security_runtime:
            return
        self.security_runtime.panic(reason)
        if self.tray_icon:
            self.tray_icon.update_state(True)
        self._check_lock_state()

    def export_vault(self):
        if state_manager.is_locked or not self.current_db_path:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return
        dialog = ImportExportDialog(self, self.current_db_path, mode="export")
        dialog.exec()

    def import_vault(self):
        if state_manager.is_locked or not self.current_db_path:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return
        dialog = ImportExportDialog(self, self.current_db_path, mode="import")
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.load_entries()

    def share_selected_entry(self):
        if state_manager.is_locked or not self.current_db_path:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return
        if not self.table:
            return
        selected_ids = self.table.get_selected_entry_ids()
        if len(selected_ids) != 1:
            QMessageBox.warning(self, "Share", "Select exactly one entry to share")
            return
        entry = self.get_entry_by_id(selected_ids[0])
        if not entry:
            QMessageBox.warning(self, "Share", "Entry not found")
            return
        SharingDialog(self, self.current_db_path, entry).exec()

    def _create_toolbar(self):
        toolbar = self.addToolBar("Main")
        toolbar.setIconSize(QSize(16, 16))

        add_action = QAction("Add Entry", self)
        add_action.triggered.connect(self.add_entry)
        toolbar.addAction(add_action)

        edit_action = QAction("Edit", self)
        edit_action.triggered.connect(self.edit_entry)
        toolbar.addAction(edit_action)

        delete_action = QAction("Delete", self)
        delete_action.triggered.connect(self.delete_entry)
        toolbar.addAction(delete_action)

        toolbar.addSeparator()

        self.toggle_password_action = QAction("Show Passwords", self)
        self.toggle_password_action.setCheckable(True)
        self.toggle_password_action.setShortcut(QKeySequence("Ctrl+Shift+P"))
        self.toggle_password_action.triggered.connect(self.toggle_passwords_visibility)
        toolbar.addAction(self.toggle_password_action)

        toolbar.addSeparator()

        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search...")
        self.search_box.setMaximumWidth(200)
        self.search_box.textChanged.connect(self.search_entries)
        toolbar.addWidget(self.search_box)

    def toggle_passwords_visibility(self, checked):
        if self.table:
            self.table.set_global_password_visibility(checked)
            if checked:
                self.toggle_password_action.setText("Hide Passwords")
                self.status_bar.showMessage("Passwords visible", 1000)
            else:
                self.toggle_password_action.setText("Show Passwords")
                self.status_bar.showMessage("Passwords hidden", 1000)

    def toggle_global_password_visibility(self):
        if self.table:
            self.table.toggle_global_password_visibility()
            is_visible = self.table.is_global_password_visible()
            self.toggle_password_action.setChecked(is_visible)
            if is_visible:
                self.toggle_password_action.setText("Hide Passwords")
                self.status_bar.showMessage("Passwords visible", 1000)
            else:
                self.toggle_password_action.setText("Show Passwords")
                self.status_bar.showMessage("Passwords hidden", 1000)

    def _create_status_bar(self):
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.update_status()

    def _check_lock_state(self):
        old_table = self.table
        for i in reversed(range(self.layout.count())):
            widget = self.layout.itemAt(i).widget()
            if widget:
                widget.setParent(None)

        if state_manager.is_locked or not self.current_db_path:
            if old_table:
                old_table.clear_sensitive_data()
            self.current_entries.clear()
            self.table = None

        if not self.current_db_path or not os.path.exists(self.current_db_path):
            self._show_first_run_screen()
            self._lock_ui_visible = False
        elif state_manager.is_locked:
            self._show_locked_screen()
            self._lock_ui_visible = True
        else:
            self._show_unlocked_content()
            self.load_entries()
            self._lock_ui_visible = False

        self.update_status()

    def _show_first_run_screen(self):
        frame = QFrame()
        layout = QVBoxLayout(frame)

        title = QLabel("Welcome to CryptoSafe Manager!")
        title.setFont(QFont("Helvetica", 20, QFont.Weight.Bold))
        layout.addWidget(title, alignment=Qt.AlignmentFlag.AlignCenter)

        message = QLabel(
            "This is your first run.\nThe application will create an encrypted database.\n"
            "Create a strong master password to continue."
        )
        message.setFont(QFont("Helvetica", 12))
        message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(message)

        create_btn = QPushButton("Create Vault")
        create_btn.setFixedWidth(200)
        create_btn.clicked.connect(self.first_run_setup)
        layout.addWidget(create_btn, alignment=Qt.AlignmentFlag.AlignCenter)

        layout.addStretch()
        self.layout.addWidget(frame)
        self.status_bar.showMessage("First run - setup required")

    def _show_locked_screen(self):
        frame = QFrame()
        layout = QVBoxLayout(frame)

        title = QLabel("CryptoSafe is Locked")
        title.setFont(QFont("Helvetica", 24, QFont.Weight.Bold))
        layout.addWidget(title, alignment=Qt.AlignmentFlag.AlignCenter)

        message = QLabel("Enter master password to unlock the vault")
        message.setFont(QFont("Helvetica", 12))
        layout.addWidget(message, alignment=Qt.AlignmentFlag.AlignCenter)

        unlock_btn = QPushButton("Unlock")
        unlock_btn.setFixedWidth(200)
        unlock_btn.clicked.connect(self.unlock_dialog)
        layout.addWidget(unlock_btn, alignment=Qt.AlignmentFlag.AlignCenter)

        self.attempts_label = QLabel("")
        self.attempts_label.setFont(QFont("Helvetica", 10))
        self.attempts_label.setStyleSheet("color: red;")
        layout.addWidget(self.attempts_label, alignment=Qt.AlignmentFlag.AlignCenter)

        layout.addStretch()
        self.layout.addWidget(frame)
        self.update_status()

    def _show_unlocked_content(self):
        self.table = SecureTable()
        self.table.itemCopyUsernameRequested.connect(self.copy_username_from_item)
        self.table.itemCopyPasswordRequested.connect(self.copy_password_from_item)
        self.table.itemCopyURLRequested.connect(self.copy_url_from_item)
        self.table.itemsCopyUsernamesRequested.connect(self.copy_usernames_from_items)
        self.table.itemsCopyPasswordsRequested.connect(self.copy_passwords_from_items)
        self.table.itemEditRequested.connect(self.edit_entry_from_item)
        self.table.itemDeleteRequested.connect(self.delete_single_entry)
        self.table.itemsDeleteRequested.connect(self.delete_multiple_entries)
        self.table.itemShowPasswordRequested.connect(self.show_single_password)
        self.table.itemDoubleClicked.connect(self.on_table_double_clicked)
        self.layout.addWidget(self.table)

    def on_table_double_clicked(self, item, column):
        self.edit_entry_from_item(item)

    def _copy_secure_text(self, text, data_type, entry_id=None, message=None):
        if not self.security_runtime or state_manager.is_locked:
            QMessageBox.warning(self, "Clipboard", "Secure clipboard is unavailable while the vault is locked.")
            return False
        try:
            self.security_runtime.clipboard.copy_text(text, data_type, entry_id)
        except Exception as exc:
            QMessageBox.warning(self, "Clipboard", f"Could not copy data securely:\n{str(exc)}")
            return False
        timeout = self.security_runtime.clipboard._configured_timeout()
        suffix = "auto-clear disabled" if timeout == 0 else f"clears in {timeout} seconds"
        self.status_bar.showMessage(message or f"Copied securely ({suffix})", 2500)
        return True

    def copy_username_from_item(self, item):
        username = item.data(1, Qt.ItemDataRole.UserRole)
        if username:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            if self._copy_secure_text(username, "username", entry_id):
                add_audit_log("UsernameCopied", entry_id, "Username copied to clipboard", db_path=self.current_db_path)

    def copy_password_from_item(self, item):
        password = item.data(3, Qt.ItemDataRole.UserRole)
        if password:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            if self._copy_secure_text(password, "password", entry_id):
                add_audit_log("PasswordCopied", entry_id, "Password copied to clipboard", db_path=self.current_db_path)

    def copy_url_from_item(self, item):
        url = item.data(2, Qt.ItemDataRole.UserRole)
        if url:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            self._copy_secure_text(url, "url", entry_id)

    def copy_usernames_from_items(self, items):
        values = [item.data(1, Qt.ItemDataRole.UserRole) for item in items]
        values = [value for value in values if value]
        if values and self._copy_secure_text("\n".join(values), "usernames"):
            add_audit_log("UsernamesCopied", details=f"Copied {len(values)} usernames", db_path=self.current_db_path)

    def copy_passwords_from_items(self, items):
        values = [item.data(3, Qt.ItemDataRole.UserRole) for item in items]
        values = [value for value in values if value]
        if values and self._copy_secure_text("\n".join(values), "passwords"):
            add_audit_log("PasswordsCopied", details=f"Copied {len(values)} passwords", db_path=self.current_db_path)

    def edit_entry_from_item(self, item):
        if not item:
            QMessageBox.warning(self, "Warning", "Please select an entry to edit")
            return
        entry_id = item.data(0, Qt.ItemDataRole.UserRole)
        if not entry_id:
            QMessageBox.warning(self, "Warning", "Could not retrieve entry ID")
            return

        entry = self.get_entry_by_id(entry_id)
        if not entry:
            QMessageBox.warning(self, "Warning", "Entry not found")
            return

        dialog = EntryDialog(self, entry)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            data = dialog.get_data()
            try:
                update_vault_entry(
                    entry_id=entry_id,
                    title=data['title'],
                    username=data['username'],
                    password=data['password'],
                    url=data['url'],
                    notes=data['notes'],
                    tags=data['tags'],
                    db_path=self.current_db_path
                )
                add_audit_log("EntryUpdated", entry_id, f"Updated entry: {data['title']}", db_path=self.current_db_path)
                event_bus.publish("EntryUpdated", {"id": entry_id, "title": data['title']})

                updated_entry = {
                    'id': entry_id,
                    'title': data['title'],
                    'username': data['username'],
                    'password': data['password'],
                    'url': data['url'],
                    'notes': data['notes'],
                    'tags': data['tags'],
                    'created_at': entry.get('created_at', datetime.now().isoformat()),
                    'updated_at': datetime.now().isoformat()
                }
                self.update_entry_in_lists(updated_entry)
                self.table.update_entry_in_table(updated_entry)

                QMessageBox.information(self, "Success", "Entry updated successfully")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to update entry:\n{str(e)}")

    def get_entry_by_id(self, entry_id):
        for entry in self.current_entries:
            if entry['id'] == entry_id:
                return entry
        return None

    def update_entry_in_lists(self, updated_entry):
        for i, entry in enumerate(self.current_entries):
            if entry['id'] == updated_entry['id']:
                self.current_entries[i] = updated_entry
                break

    def delete_single_entry(self, item):
        entry_id = item.data(0, Qt.ItemDataRole.UserRole)
        title = item.text(0)
        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to delete '{title}'?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if reply == QMessageBox.StandardButton.Yes:
            try:
                if not delete_vault_entry(entry_id, self.current_db_path):
                    raise RuntimeError("The entry was not deleted")
                add_audit_log("EntryDeleted", entry_id, f"Deleted entry: {title}", db_path=self.current_db_path)
                event_bus.publish("EntryDeleted", {"id": entry_id, "title": title})
                self.table.remove_entry_by_id(entry_id)
                self.current_entries = [e for e in self.current_entries if e['id'] != entry_id]
                self.status_bar.showMessage(f"Deleted: {title}", 2000)
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to delete entry:\n{str(e)}")

    def delete_multiple_entries(self, entry_ids):
        titles = []
        for entry_id in entry_ids:
            entry = next((e for e in self.current_entries if e['id'] == entry_id), None)
            if entry:
                titles.append(entry['title'])

        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to delete {len(entry_ids)} entry(s)?\n\n" + "\n".join(titles[:5]) + (
                "\n..." if len(titles) > 5 else ""),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            deleted_ids = []
            failed_ids = []
            for entry_id in entry_ids:
                try:
                    entry = next((e for e in self.current_entries if e['id'] == entry_id), None)
                    if delete_vault_entry(entry_id, self.current_db_path):
                        deleted_ids.append(entry_id)
                        if entry:
                            add_audit_log("EntryDeleted", entry_id, f"Deleted entry: {entry['title']}",
                                          db_path=self.current_db_path)
                            event_bus.publish("EntryDeleted", {"id": entry_id, "title": entry['title']})
                    else:
                        failed_ids.append(entry_id)
                except Exception:
                    failed_ids.append(entry_id)
            self.table.remove_entries_by_ids(deleted_ids)
            self.current_entries = [e for e in self.current_entries if e['id'] not in deleted_ids]
            self.status_bar.showMessage(f"Deleted {len(deleted_ids)} entry(s)", 2000)
            if failed_ids:
                QMessageBox.warning(self, "Delete Incomplete", f"Could not delete {len(failed_ids)} entry(s).")

    def show_single_password(self, item):
        password = item.data(3, Qt.ItemDataRole.UserRole)
        if password:
            msg = QMessageBox(self)
            msg.setWindowTitle("Password")
            msg.setText(f"Password for {item.text(0)}:")
            msg.setInformativeText(password)
            msg.setStandardButtons(QMessageBox.StandardButton.Ok)
            copy_btn = msg.addButton("Copy to Clipboard", QMessageBox.ButtonRole.ActionRole)
            msg.exec()
            if msg.clickedButton() is copy_btn:
                entry_id = item.data(0, Qt.ItemDataRole.UserRole)
                if self._copy_secure_text(password, "password", entry_id):
                    add_audit_log("PasswordCopied", entry_id, "Password shown and copied", db_path=self.current_db_path)

    def load_entries(self):
        if not self.current_db_path or not os.path.exists(self.current_db_path) or not self.table:
            return

        self.current_entries = get_all_vault_entries(self.current_db_path)
        self.table.load_entries(self.current_entries)
        self.status_bar.showMessage(f"Loaded {len(self.current_entries)} entries")

    def search_entries(self, text):
        if not self.current_db_path or not self.table:
            return

        if not text:
            self.table.reset_filter()
            self.status_bar.showMessage(f"Showing {len(self.current_entries)} entries")
            return

        search_lower = text.lower()

        def filter_func(entry):
            return (search_lower in entry.get('title', '').lower() or
                    search_lower in entry.get('username', '').lower() or
                    search_lower in entry.get('url', '').lower() or
                    search_lower in entry.get('tags', '').lower() or
                    search_lower in entry.get('notes', '').lower())

        filtered_count = self.table.filter_entries(filter_func)
        self.status_bar.showMessage(f"Found {filtered_count} entries matching '{text}'")

    def update_status(self):
        if state_manager.is_locked:
            text = "Locked | Vault protected"
        else:
            text = f"Unlocked | User: {state_manager.current_user or 'Unknown'}"
            if self.current_db_path:
                text += f" | DB: {os.path.basename(self.current_db_path)}"
        self.status_bar.showMessage(text)

    def unlock_dialog(self):
        if not has_master_password(self.current_db_path):
            QMessageBox.critical(self, "Error", "No master password set for this vault")
            return

        while self.attempts < self.max_attempts:
            password = UnlockDialog(self).get_password()
            if not password:
                return
            if verify_master_password(password, self.current_db_path):
                self.attempts = 0
                state_manager.is_locked = False
                state_manager.current_user = "user"
                event_bus.publish("UserLoggedIn", {"user": "user"})
                add_audit_log("UserLoggedIn", details="User unlocked vault", db_path=self.current_db_path)
                self._start_security_runtime()
                self._check_lock_state()
                return
            self.attempts += 1
            remaining = self.max_attempts - self.attempts
            if remaining <= 0:
                QMessageBox.critical(self, "Access Denied",
                                     "Maximum login attempts exceeded.\nThe application will close.")
                self.close()
                return
            if hasattr(self, 'attempts_label'):
                self.attempts_label.setText(f"Invalid password. {remaining} attempts remaining.")
            QMessageBox.warning(self, "Access Denied",
                                f"Invalid password. {remaining} attempts remaining.")

    def _validate_master_password(self, password, confirm):
        if not password or not confirm:
            QMessageBox.warning(self, "Error", "Password cannot be empty")
            return False
        if password != confirm:
            QMessageBox.critical(self, "Error", "Passwords do not match")
            return False
        from src.core.crypto.key_derivation import KeyDerivation
        is_valid, errors = KeyDerivation().validate_password_strength(password)
        if not is_valid:
            QMessageBox.critical(
                self,
                "Weak Password",
                "Password does not meet security requirements:\n\n" + "\n".join(errors),
            )
            return False
        return True

    def first_run_setup(self):
        dialog = FirstRunDialog(self)
        password, confirm, db_path = dialog.get_data()

        if password is not None:
            if not self._validate_master_password(password, confirm):
                return

            try:
                self.current_db_path = db_path
                from src.database.db import init_db, set_master_password, add_audit_log
                init_db(db_path)

                set_master_password(password, db_path)

                state_manager.is_locked = False
                state_manager.current_user = "user"

                add_audit_log("VaultCreated", details=f"New vault created at {db_path}", db_path=db_path)
                self._start_security_runtime()

                QMessageBox.information(self, "Success", f"Vault created successfully!\nLocation: {db_path}")
                self._check_lock_state()

            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to create database:\n{str(e)}")

    def lock_vault(self):
        if self.current_db_path and not state_manager.is_locked:
            add_audit_log("UserLoggedOut", details="User locked vault", db_path=self.current_db_path)
        if self.security_runtime:
            self.security_runtime.lock("manual")
        else:
            state_manager.lock()
        if self.tray_icon:
            self.tray_icon.update_state(True)
        self._check_lock_state()
    def new_vault(self):
        path = QFileDialog.getSaveFileName(self, "Create New Vault", os.path.expanduser("~"), "SQLite DB (*.db)")[0]
        if path:
            if not path.endswith('.db'):
                path += '.db'

            dialog = FirstRunDialog(self)
            password, confirm, _ = dialog.get_data()

            if password is not None and self._validate_master_password(password, confirm):
                try:
                    self.current_db_path = path
                    init_db(path)
                    set_master_password(password, path)
                    state_manager.is_locked = False
                    state_manager.current_user = "user"
                    add_audit_log("VaultCreated", details=f"New vault created at {path}", db_path=path)
                    self._start_security_runtime()
                    self._check_lock_state()
                except Exception as e:
                    QMessageBox.critical(self, "Error", f"Failed to create vault:\n{str(e)}")

    def open_vault(self):
        self._stop_security_runtime()
        path = QFileDialog.getOpenFileName(self, "Open Vault", os.path.expanduser("~"), "SQLite DB (*.db)")[0]
        if path:
            self.current_db_path = path
            state_manager.is_locked = True
            self.attempts = 0
            self._check_lock_state()

    def backup(self):
        if not self.current_db_path:
            QMessageBox.warning(self, "Warning", "No vault is open")
            return

        backup_path = QFileDialog.getSaveFileName(self, "Backup Vault", os.path.expanduser("~"), "SQLite DB (*.db)")[0]
        if backup_path:
            try:
                from src.database.db import backup_db
                backup_db(backup_path, self.current_db_path)
                add_audit_log("VaultBackedUp", details=f"Backed up to {backup_path}", db_path=self.current_db_path)
                QMessageBox.information(self, "Success", "Backup created successfully")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Backup failed:\n{str(e)}")

    def restore(self):
        if not self.current_db_path:
            QMessageBox.warning(self, "Warning", "No vault is open")
            return

        backup_path = \
        QFileDialog.getOpenFileName(self, "Restore from Backup", os.path.expanduser("~"), "SQLite DB (*.db)")[0]
        if backup_path:
            reply = QMessageBox.question(
                self, "Confirm Restore",
                "This will overwrite your current vault. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._stop_security_runtime()
                state_manager.lock()
                try:
                    from src.database.db import restore_db
                    restore_db(backup_path, self.current_db_path)
                    add_audit_log("VaultRestored", details=f"Restored from {backup_path}", db_path=self.current_db_path)
                    self._check_lock_state()
                    QMessageBox.information(self, "Success", "Vault restored successfully. Unlock it to continue.")
                except Exception as e:
                    self._check_lock_state()
                    QMessageBox.critical(self, "Error", f"Restore failed:\n{str(e)}")

    def add_entry(self):
        if state_manager.is_locked:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return

        dialog = EntryDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            data = dialog.get_data()
            if not data['title']:
                QMessageBox.warning(self, "Warning", "Title is required")
                return

            try:
                entry_id = add_vault_entry(
                    title=data['title'],
                    username=data['username'],
                    password=data['password'],
                    url=data['url'],
                    notes=data['notes'],
                    tags=data['tags'],
                    db_path=self.current_db_path
                )
                add_audit_log("EntryAdded", entry_id, f"Added entry: {data['title']}", db_path=self.current_db_path)
                event_bus.publish("EntryAdded", {"id": entry_id, "title": data['title']})

                new_entry = {
                    'id': entry_id,
                    'title': data['title'],
                    'username': data['username'],
                    'password': data['password'],
                    'url': data['url'],
                    'notes': data['notes'],
                    'tags': data['tags'],
                    'created_at': datetime.now().isoformat(),
                    'updated_at': datetime.now().isoformat()
                }
                self.current_entries.append(new_entry)
                self.table.add_entry(new_entry)

                QMessageBox.information(self, "Success", "Entry added successfully")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to add entry:\n{str(e)}")

    def edit_entry(self):
        if state_manager.is_locked:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return

        selected = self.table.selectedItems()
        if not selected:
            current = self.table.currentItem()
            if not current:
                QMessageBox.warning(self, "Warning", "Please select an entry to edit")
                return
            selected = [current]

        if not selected:
            QMessageBox.warning(self, "Warning", "Please select an entry to edit")
            return

        entry_id = selected[0].data(0, Qt.ItemDataRole.UserRole)
        if not entry_id:
            QMessageBox.warning(self, "Warning", "Could not retrieve entry ID")
            return

        entry = self.get_entry_by_id(entry_id)
        if not entry:
            QMessageBox.warning(self, "Warning", "Entry not found")
            return

        dialog = EntryDialog(self, entry)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            data = dialog.get_data()
            try:
                update_vault_entry(
                    entry_id=entry_id,
                    title=data['title'],
                    username=data['username'],
                    password=data['password'],
                    url=data['url'],
                    notes=data['notes'],
                    tags=data['tags'],
                    db_path=self.current_db_path
                )
                add_audit_log("EntryUpdated", entry_id, f"Updated entry: {data['title']}", db_path=self.current_db_path)
                event_bus.publish("EntryUpdated", {"id": entry_id, "title": data['title']})

                updated_entry = {
                    'id': entry_id,
                    'title': data['title'],
                    'username': data['username'],
                    'password': data['password'],
                    'url': data['url'],
                    'notes': data['notes'],
                    'tags': data['tags'],
                    'created_at': entry.get('created_at', datetime.now().isoformat()),
                    'updated_at': datetime.now().isoformat()
                }
                self.update_entry_in_lists(updated_entry)
                self.table.update_entry_in_table(updated_entry)

                QMessageBox.information(self, "Success", "Entry updated successfully")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to update entry:\n{str(e)}")

    def delete_entry(self):
        if state_manager.is_locked:
            QMessageBox.warning(self, "Warning", "Please unlock the vault first")
            return

        selected_ids = self.table.get_selected_entry_ids()
        if not selected_ids:
            QMessageBox.warning(self, "Warning", "Please select an entry to delete")
            return

        titles = []
        for entry_id in selected_ids:
            entry = next((e for e in self.current_entries if e['id'] == entry_id), None)
            if entry:
                titles.append(entry['title'])

        reply = QMessageBox.question(
            self, "Confirm Delete",
            f"Are you sure you want to delete {len(selected_ids)} entry(s)?\n\n" + "\n".join(titles[:5]) + (
                "\n..." if len(titles) > 5 else ""),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )

        if reply == QMessageBox.StandardButton.Yes:
            deleted_ids = []
            failed_ids = []
            for entry_id in selected_ids:
                try:
                    entry = next((e for e in self.current_entries if e['id'] == entry_id), None)
                    if delete_vault_entry(entry_id, self.current_db_path):
                        deleted_ids.append(entry_id)
                        if entry:
                            add_audit_log("EntryDeleted", entry_id, f"Deleted entry: {entry['title']}",
                                          db_path=self.current_db_path)
                            event_bus.publish("EntryDeleted", {"id": entry_id, "title": entry['title']})
                    else:
                        failed_ids.append(entry_id)
                except Exception:
                    failed_ids.append(entry_id)
            self.table.remove_entries_by_ids(deleted_ids)
            self.current_entries = [e for e in self.current_entries if e['id'] not in deleted_ids]
            if failed_ids:
                QMessageBox.warning(
                    self,
                    "Delete Incomplete",
                    f"Deleted {len(deleted_ids)} entry(s); could not delete {len(failed_ids)} entry(s).",
                )
            else:
                QMessageBox.information(self, "Success", f"Deleted {len(deleted_ids)} entry(s)")

    def show_audit_log(self):
        viewer = AuditLogViewer(self, self.current_db_path)
        viewer.exec()

    def show_settings(self):
        dialog = SettingsDialog(self, db_path=self.current_db_path)
        if dialog.exec() == QDialog.DialogCode.Accepted and self.security_runtime:
            self.security_runtime.reload_settings()
    def show_about(self):
        QMessageBox.about(
            self, "About CryptoSafe Manager",
            "CryptoSafe Manager\nVersion 1.0 (Sprint 3)\n\n"
            "A secure password manager with modular architecture.\n"
            "Developed as a laboratory work project."
        )

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and self.isMinimized():
            try:
                from src.database.db import get_setting
                minimize_to_tray = bool(get_setting("minimize_to_tray", self.current_db_path)) if self.current_db_path else False
            except Exception:
                minimize_to_tray = False
            if minimize_to_tray and self.tray_icon:
                QTimer.singleShot(0, self.hide)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_P and event.modifiers() == (
                Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier):
            self.toggle_global_password_visibility()
        else:
            super().keyPressEvent(event)

    def closeEvent(self, event):
        if self.current_db_path and not state_manager.is_locked:
            add_audit_log("ApplicationClosed", details="User closed application", db_path=self.current_db_path)
        reply = QMessageBox.question(
            self, "Quit", "Do you want to quit CryptoSafe?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._stop_security_runtime()
            state_manager.lock()
            event.accept()
        else:
            event.ignore()

def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')

    window = CryptoSafeMainWindow()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()

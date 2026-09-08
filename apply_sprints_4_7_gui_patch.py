from pathlib import Path

MAIN = Path("src/gui/main_window.py")
SETTINGS = Path("src/gui/settings_dialog.py")
if not MAIN.exists():
    raise SystemExit("Run this script from the root of the Crypto repository")


def replace_method(text: str, name: str, body: str) -> str:
    marker = f"    def {name}("
    start = text.find(marker)
    if start < 0:
        raise SystemExit(f"Could not find method {name} in main_window.py")
    next_start = text.find("\n    def ", start + len(marker))
    if next_start < 0:
        next_start = text.find("\n\ndef main()", start)
    if next_start < 0:
        raise SystemExit(f"Could not locate end of method {name}")
    return text[:start] + body.rstrip() + "\n" + text[next_start + 1:]


def insert_once(text: str, anchor: str, addition: str, label: str) -> str:
    if addition.strip() in text:
        return text
    if anchor not in text:
        raise SystemExit(f"Could not safely patch {label}: anchor not found")
    return text.replace(anchor, anchor + addition, 1)


text = MAIN.read_text(encoding="utf-8")
text = text.replace("from PyQt6.QtCore import Qt, QSize", "from PyQt6.QtCore import Qt, QSize, QEvent, QTimer")
text = text.replace("from PyQt6.QtGui import QAction, QFont, QKeySequence", "from PyQt6.QtGui import QAction, QFont, QKeySequence, QShortcut")

imports_anchor = "from src.gui.settings_dialog import SettingsDialog\n"
imports_add = """from src.core.security.runtime import SecurityRuntime\nfrom src.gui.import_export_dialog import ImportExportDialog\nfrom src.gui.sharing_dialog import SharingDialog\nfrom src.gui.system_tray import CryptoSafeSystemTray\n"""
text = insert_once(text, imports_anchor, imports_add, "Sprint 4-7 imports")

attrs_anchor = "        self.attempts = 0\n"
attrs_add = """        self.security_runtime = None\n        self.tray_icon = None\n        self._shake_points = []\n        self._panic_shortcut = QShortcut(QKeySequence("Ctrl+Shift+Esc"), self)\n        self._panic_shortcut.activated.connect(lambda: self.activate_panic_mode("hotkey"))\n"""
text = insert_once(text, attrs_anchor, attrs_add, "security runtime attributes")

if 'QAction("Export Vault..."' not in text:
    anchor = '''        restore_action.triggered.connect(self.restore)\n        file_menu.addAction(restore_action)\n'''
    addition = '''\n        export_action = QAction("Export Vault...", self)\n        export_action.triggered.connect(self.export_vault)\n        file_menu.addAction(export_action)\n        import_action = QAction("Import Vault...", self)\n        import_action.triggered.connect(self.import_vault)\n        file_menu.addAction(import_action)\n'''
    text = insert_once(text, anchor, addition, "import/export menu")

if 'QAction("Share Selected..."' not in text:
    anchor = '''        delete_entry_action.triggered.connect(self.delete_entry)\n        edit_menu.addAction(delete_entry_action)\n'''
    addition = '''\n        share_action = QAction("Share Selected...", self)\n        share_action.triggered.connect(self.share_selected_entry)\n        edit_menu.addAction(share_action)\n'''
    text = insert_once(text, anchor, addition, "sharing menu")

helpers = '''    def _start_security_runtime(self):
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
        if self.security_runtime:
            try:
                self.security_runtime.stop()
            except Exception:
                pass
        self.security_runtime = None
        if self.tray_icon:
            self.tray_icon.hide()
            self.tray_icon.deleteLater()
        self.tray_icon = None

    def _security_lock_ui(self):
        if self.tray_icon:
            self.tray_icon.update_state(True)
        self._check_lock_state()

    def _poll_security_state(self):
        if state_manager.is_locked and hasattr(self, "table"):
            self._security_lock_ui()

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
        if not hasattr(self, "table"):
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

'''
if "    def _start_security_runtime(self):" not in text:
    marker = "    def _create_toolbar(self):\n"
    if marker not in text:
        raise SystemExit("Could not find toolbar method")
    text = text.replace(marker, helpers + marker, 1)

text = replace_method(text, "copy_username_from_item", '''    def copy_username_from_item(self, item):
        username = item.data(1, Qt.ItemDataRole.UserRole)
        if username:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            if self.security_runtime:
                self.security_runtime.clipboard.copy_username(username, entry_id)
                timeout = self.security_runtime.clipboard._configured_timeout()
                self.status_bar.showMessage(f"Username copied securely ({timeout}s timeout)", 2000)
            else:
                QApplication.clipboard().setText(username)
            add_audit_log("UsernameCopied", entry_id, "Username copied to clipboard", db_path=self.current_db_path)
''')

text = replace_method(text, "copy_password_from_item", '''    def copy_password_from_item(self, item):
        password = item.data(3, Qt.ItemDataRole.UserRole)
        if password:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            if self.security_runtime:
                self.security_runtime.clipboard.copy_password(password, entry_id)
                timeout = self.security_runtime.clipboard._configured_timeout()
                self.status_bar.showMessage(f"Password copied securely (will clear in {timeout} seconds)", 2500)
            else:
                QApplication.clipboard().setText(password)
            add_audit_log("PasswordCopied", entry_id, "Password copied to clipboard", db_path=self.current_db_path)
''')

text = replace_method(text, "copy_url_from_item", '''    def copy_url_from_item(self, item):
        url = item.data(2, Qt.ItemDataRole.UserRole)
        if url:
            entry_id = item.data(0, Qt.ItemDataRole.UserRole)
            if self.security_runtime:
                self.security_runtime.clipboard.copy_text(url, "url", entry_id)
            else:
                QApplication.clipboard().setText(url)
            self.status_bar.showMessage("URL copied to clipboard", 2000)
''')

text = replace_method(text, "show_single_password", '''    def show_single_password(self, item):
        password = item.data(3, Qt.ItemDataRole.UserRole)
        if password:
            msg = QMessageBox(self)
            msg.setWindowTitle("Password")
            msg.setText(f"Password for {item.text(0)}:")
            msg.setInformativeText(password)
            msg.setStandardButtons(QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Copy)
            copy_btn = msg.button(QMessageBox.StandardButton.Copy)
            copy_btn.setText("Copy to Clipboard")
            if msg.exec() == QMessageBox.StandardButton.Copy:
                entry_id = item.data(0, Qt.ItemDataRole.UserRole)
                if self.security_runtime:
                    self.security_runtime.clipboard.copy_password(password, entry_id)
                else:
                    QApplication.clipboard().setText(password)
                self.status_bar.showMessage("Password copied securely", 2000)
                add_audit_log("PasswordCopied", entry_id, "Password shown and copied", db_path=self.current_db_path)
''')

text = replace_method(text, "lock_vault", '''    def lock_vault(self):
        if self.current_db_path and not state_manager.is_locked:
            add_audit_log("UserLoggedOut", details="User locked vault", db_path=self.current_db_path)
        if self.security_runtime:
            self.security_runtime.lock("manual")
        else:
            state_manager.lock()
        if self.tray_icon:
            self.tray_icon.update_state(True)
        self._check_lock_state()
''')

text = replace_method(text, "show_settings", '''    def show_settings(self):
        dialog = SettingsDialog(self, db_path=self.current_db_path)
        if dialog.exec() == QDialog.DialogCode.Accepted and self.security_runtime:
            self.security_runtime.reload_settings()
''')

# Insert runtime activation after successful unlock and vault creation without depending on exact Sprint 1-3 patches.
for needle in [
    '                add_audit_log("UserLoggedIn", details="User unlocked vault", db_path=self.current_db_path)\n',
    '                add_audit_log("VaultCreated", details=f"New vault created at {db_path}", db_path=db_path)\n',
    '                    add_audit_log("VaultCreated", details=f"New vault created at {path}", db_path=path)\n',
]:
    if needle in text and needle + "                self._start_security_runtime()\n" not in text and needle + "                    self._start_security_runtime()\n" not in text:
        indent = needle.split("add_audit_log")[0]
        text = text.replace(needle, needle + indent + "self._start_security_runtime()\n", 1)

# Stop services before switching vaults.
open_anchor = '''    def open_vault(self):\n        path = QFileDialog.getOpenFileName'''
if open_anchor in text and '    def open_vault(self):\n        self._stop_security_runtime()\n' not in text:
    text = text.replace('    def open_vault(self):\n', '    def open_vault(self):\n        self._stop_security_runtime()\n', 1)

# Replace/change minimize behavior while preserving the central layout.
if "    def changeEvent(self, event):" in text:
    text = replace_method(text, "changeEvent", '''    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and self.isMinimized():
            try:
                from src.database.db import get_setting
                minimize_to_tray = bool(get_setting("minimize_to_tray", self.current_db_path)) if self.current_db_path else False
            except Exception:
                minimize_to_tray = False
            if minimize_to_tray and self.tray_icon:
                QTimer.singleShot(0, self.hide)
''')
else:
    marker = "    def keyPressEvent(self, event):\n"
    change = '''    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and self.isMinimized():
            try:
                from src.database.db import get_setting
                minimize_to_tray = bool(get_setting("minimize_to_tray", self.current_db_path)) if self.current_db_path else False
            except Exception:
                minimize_to_tray = False
            if minimize_to_tray and self.tray_icon:
                QTimer.singleShot(0, self.hide)

'''
    text = text.replace(marker, change + marker, 1)

text = replace_method(text, "closeEvent", '''    def closeEvent(self, event):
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
''')

MAIN.write_text(text, encoding="utf-8")

if SETTINGS.exists():
    settings = SETTINGS.read_text(encoding="utf-8")
    settings = settings.replace("self.auto_lock_timeout.setRange(60, 7200)", "self.auto_lock_timeout.setRange(60, 28800)")
    settings = settings.replace("self.settings.get('auto_lock_timeout', 3600)", "self.settings.get('auto_lock_timeout', 300)")
    settings = settings.replace("self.settings.get('clipboard_timeout', 15)", "self.settings.get('clipboard_timeout', 30)")
    settings = settings.replace("self.settings.get('audit_log_retention_days', 90)", "self.settings.get('audit_log_retention_days', 365)")

    security_anchor = "        self.minimize_to_tray.setChecked(self.settings.get('minimize_to_tray', False))\n        layout.addRow(\"Minimize to System Tray:\", self.minimize_to_tray)\n"
    security_add = """
        self.clipboard_never_clear = QCheckBox()
        self.clipboard_never_clear.setChecked(self.settings.get('clipboard_timeout', 30) == 0)
        layout.addRow("Never Auto-clear Clipboard:", self.clipboard_never_clear)
        self.security_profile = QComboBox()
        self.security_profile.addItems(["standard", "enhanced", "paranoid"])
        profile_index = self.security_profile.findText(str(self.settings.get('security_profile', 'standard')))
        self.security_profile.setCurrentIndex(max(0, profile_index))
        layout.addRow("Security Profile:", self.security_profile)
        self.activity_sensitivity = QComboBox()
        self.activity_sensitivity.addItems(["low", "medium", "high"])
        sensitivity_index = self.activity_sensitivity.findText(str(self.settings.get('activity_sensitivity', 'medium')))
        self.activity_sensitivity.setCurrentIndex(max(0, sensitivity_index))
        layout.addRow("Activity Sensitivity:", self.activity_sensitivity)
        self.panic_exit = QCheckBox()
        self.panic_exit.setChecked(bool(self.settings.get('panic_exit', False)))
        layout.addRow("Exit Application in Panic Mode:", self.panic_exit)
"""
    if security_anchor in settings and "self.security_profile = QComboBox()" not in settings:
        settings = settings.replace(security_anchor, security_anchor + security_add, 1)

    reset_anchor = "            self.minimize_to_tray.setChecked(self.settings.get('minimize_to_tray', False))\n"
    reset_add = """            self.clipboard_never_clear.setChecked(self.settings.get('clipboard_timeout', 30) == 0)
            self.security_profile.setCurrentText(str(self.settings.get('security_profile', 'standard')))
            self.activity_sensitivity.setCurrentText(str(self.settings.get('activity_sensitivity', 'medium')))
            self.panic_exit.setChecked(bool(self.settings.get('panic_exit', False)))
"""
    if reset_anchor in settings and "self.security_profile.setCurrentText" not in settings:
        settings = settings.replace(reset_anchor, reset_anchor + reset_add, 1)

    save_anchor = "            'minimize_to_tray': self.minimize_to_tray.isChecked(),\n"
    save_add = """            'security_profile': self.security_profile.currentText(),
            'activity_sensitivity': self.activity_sensitivity.currentText(),
            'panic_exit': self.panic_exit.isChecked(),
"""
    if save_anchor in settings and "'security_profile': self.security_profile.currentText()" not in settings:
        settings = settings.replace(save_anchor, save_anchor + save_add, 1)
    settings = settings.replace(
        "'clipboard_timeout': self.clipboard_timeout.value(),",
        "'clipboard_timeout': 0 if self.clipboard_never_clear.isChecked() else self.clipboard_timeout.value(),",
    )
    SETTINGS.write_text(settings, encoding="utf-8")

print("Sprint 4-7 GUI integration applied. Main window layout was not changed; only menus/dialogs/security behavior were extended.")

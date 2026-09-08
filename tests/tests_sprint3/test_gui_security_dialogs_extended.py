import os
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QApplication, QDialog, QFileDialog, QInputDialog, QMessageBox

from src.core.audit.log_verifier import VerificationResult
from src.gui import change_password_dialog as change_module
from src.gui import settings_dialog as settings_module
from src.gui.change_password_dialog import ChangePasswordDialog, ChangePasswordWorker
from src.gui.settings_dialog import SettingsDialog
from src.gui.widgets import audit_log_viewer as audit_viewer_module
from src.gui.widgets.audit_log_viewer import AuditLogViewer


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def quiet_messages(monkeypatch):
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)


class SettingsKeyManager:
    def __init__(self, available=True):
        self.available = available
        self.calls = []

    def is_keychain_available(self):
        return self.available

    def enable_keychain(self, enabled):
        self.calls.append(("keychain", enabled))

    def enable_fast_unlock(self, enabled):
        self.calls.append(("fast", enabled))

    def set_cache_options(self, enabled, ttl):
        self.calls.append(("cache", enabled, ttl))


def _settings():
    return {
        "password_min_length": 14,
        "password_require_uppercase": True,
        "password_require_lowercase": True,
        "password_require_digits": True,
        "password_require_symbols": True,
        "password_check_common": True,
        "auto_lock_timeout": 600,
        "clipboard_timeout": 45,
        "inactivity_lock": True,
        "minimize_to_tray": True,
        "security_profile": "enhanced",
        "activity_sensitivity": "high",
        "panic_exit": True,
        "argon2_time_cost": 2,
        "argon2_memory_cost": 32768,
        "argon2_parallelism": 2,
        "pbkdf2_iterations": 300000,
        "theme": "dark",
        "keychain_enabled": True,
        "fast_unlock_enabled": True,
        "cache_ttl": 1800,
        "backup_enabled": True,
        "backup_interval": 7200,
        "backup_retention_days": 20,
        "audit_log_enabled": True,
        "audit_log_retention_days": 90,
    }


def test_settings_dialog_estimates_reset_and_save(app, monkeypatch, tmp_path):
    values = _settings()
    monkeypatch.setattr(settings_module, "get_all_settings", lambda path: dict(values))
    saved = []
    reset = []
    monkeypatch.setattr(settings_module, "update_settings", lambda data, path: saved.append((data, path)))
    monkeypatch.setattr(settings_module, "reset_settings_to_default", lambda path: reset.append(path))

    unavailable = SettingsDialog(key_manager=SettingsKeyManager(False), db_path=tmp_path / "vault.db")
    assert not unavailable.keychain_enabled.isEnabled()
    manager = SettingsKeyManager(True)
    dialog = SettingsDialog(key_manager=manager, db_path=tmp_path / "vault.db")
    assert dialog.theme.currentText() == "Dark"

    monkeypatch.setattr(dialog.validator, "validate_combined_params", lambda *args: (True, []))
    monkeypatch.setattr(dialog.validator, "estimate_derivation_time", lambda *args: 450)
    dialog.update_estimated_time()
    assert dialog.estimated_time_label.text() == "~450 ms"
    monkeypatch.setattr(dialog.validator, "estimate_derivation_time", lambda *args: 1500)
    dialog.update_estimated_time()
    assert "seconds" in dialog.estimated_time_label.text()
    monkeypatch.setattr(
        dialog.validator,
        "estimate_derivation_time",
        lambda *args: dialog.validator.max_key_derivation_time_ms + 1,
    )
    dialog.update_estimated_time()
    assert "exceeds" in dialog.warning_label.text()
    monkeypatch.setattr(dialog.validator, "validate_combined_params", lambda *args: (False, ["invalid one", "invalid two"]))
    dialog.update_estimated_time()
    assert dialog.estimated_time_label.text() == "Invalid parameters"

    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.reset_settings()
    assert not reset
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.reset_settings()
    assert reset == [dialog.db_path]
    assert dialog.password_min_length.value() == 14

    no_database = SettingsDialog()
    no_database.reset_settings()
    no_database.save_settings()

    dialog.validator.validate_combined_params = lambda *args: (False, ["bad parameters"])
    dialog.save_settings()
    assert not saved

    dialog.validator.validate_combined_params = lambda *args: (True, [])
    dialog.clipboard_never_clear.setChecked(True)
    dialog.save_settings()
    assert saved[-1][0]["clipboard_timeout"] == 0
    assert saved[-1][0]["theme"] == "dark"
    assert {item[0] for item in manager.calls} == {"keychain", "fast", "cache"}

    monkeypatch.setattr(settings_module, "update_settings", lambda *args: (_ for _ in ()).throw(ValueError("invalid")))
    dialog.save_settings()
    monkeypatch.setattr(settings_module, "update_settings", lambda *args: (_ for _ in ()).throw(RuntimeError("failure")))
    dialog.save_settings()


class WorkerKeyManager:
    def __init__(self):
        self.state = {
            "processed_count": 2,
            "total_entries": 4,
            "current_entry_title": "Mail",
            "failed_entries": [{"title": "Broken", "error": "failure"}],
            "backup_exists": True,
            "is_paused": False,
        }
        self.rollback_result = (True, "restored")

    def change_password(self, *args, **kwargs):
        kwargs["progress_callback"](1, 2, "Working", 1, 0)
        kwargs["pause_check_callback"]()
        return True, "completed"

    def get_reencryption_state(self):
        return dict(self.state)

    def rollback_reencryption(self, path):
        return self.rollback_result


def test_change_password_worker_controls_and_run(app):
    manager = WorkerKeyManager()
    worker = ChangePasswordWorker(manager, "old", "new", "hash", "vault.db")
    progress = []
    finished = []
    paused = []
    worker.progress.connect(lambda *args: progress.append(args))
    worker.finished.connect(lambda *args: finished.append(args))
    worker.pause_requested.connect(lambda: paused.append(True))
    worker.pause()
    worker._should_resume = True
    worker.check_pause()
    worker.resume()
    worker.stop()
    worker.run()
    assert paused == [True]
    assert progress == [(1, 2, "Working", 1, 0)]
    assert finished == [(True, "completed")]


class FakeSignal:
    def __init__(self):
        self.callbacks = []

    def connect(self, callback):
        self.callbacks.append(callback)

    def emit(self, *args):
        for callback in self.callbacks:
            callback(*args)


class FakeWorker:
    def __init__(self, *args):
        self.args = args
        self.progress = FakeSignal()
        self.finished = FakeSignal()
        self.pause_requested = FakeSignal()
        self.running = False
        self.calls = []

    def start(self):
        self.running = True
        self.calls.append("start")

    def pause(self):
        self.calls.append("pause")

    def resume(self):
        self.calls.append("resume")

    def stop(self):
        self.calls.append("stop")

    def isRunning(self):
        return self.running


def test_change_password_dialog_validation_and_start(app, monkeypatch):
    manager = WorkerKeyManager()
    dialog = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    dialog.on_new_password_changed("")
    dialog.key_derivation.validate_password_strength = lambda value: (False, ["too weak"])
    dialog.key_derivation.get_password_strength = lambda value: 1
    dialog.key_derivation.password_validator.get_strength_label = lambda score: "Weak"
    dialog.on_new_password_changed("weak")
    assert "too weak" in dialog.password_error_label.text()

    dialog.current_password_edit.setText("current")
    dialog.new_password_edit.setText("new")
    dialog.confirm_password_edit.setText("different")
    dialog.validate_form()
    assert not dialog.ok_button.isEnabled()
    dialog.confirm_password_edit.clear()
    dialog.validate_form()
    dialog.confirm_password_edit.setText("new")
    dialog.validate_form()
    assert not dialog.ok_button.isEnabled()

    dialog.key_derivation.validate_password_strength = lambda value: (True, [])
    dialog.validate_form()
    assert dialog.ok_button.isEnabled()

    dialog.current_password_edit.clear()
    dialog.start_password_change()
    dialog.current_password_edit.setText("current")
    dialog.new_password_edit.clear()
    dialog.start_password_change()
    dialog.new_password_edit.setText("new")
    dialog.confirm_password_edit.setText("other")
    dialog.start_password_change()
    dialog.confirm_password_edit.setText("new")
    dialog.key_derivation.validate_password_strength = lambda value: (False, ["weak"])
    dialog.start_password_change()

    started = []
    dialog.key_derivation.validate_password_strength = lambda value: (True, [])
    monkeypatch.setattr(dialog, "start_reencryption", lambda old, new: started.append((old, new)))
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.start_password_change()
    assert not started
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.start_password_change()
    assert started == [("current", "new")]

    import src.database.db as db_module

    monkeypatch.setattr(db_module, "get_all_vault_entries", lambda path: [1, 2, 3])
    assert dialog._get_entry_count() == 3
    monkeypatch.setattr(db_module, "get_all_vault_entries", lambda path: (_ for _ in ()).throw(RuntimeError("db")))
    assert dialog._get_entry_count() == 0


def test_change_password_progress_stop_rollback_and_finish(app, monkeypatch):
    manager = WorkerKeyManager()
    monkeypatch.setattr(change_module, "ChangePasswordWorker", FakeWorker)
    dialog = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    dialog.start_reencryption("current", "new")
    assert dialog.worker.calls == ["start"]
    assert dialog.progress_widget.isVisibleTo(dialog)

    dialog.toggle_pause()
    dialog.toggle_pause()
    assert dialog.worker.calls[-2:] == ["pause", "resume"]
    dialog.on_pause_requested()
    assert "Paused" in dialog.progress_label.text()

    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.stop_reencryption()
    assert "stop" not in dialog.worker.calls
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.stop_reencryption()
    assert "stop" in dialog.worker.calls

    dialog.on_progress(2, 4, "Encrypting", 1, 1)
    assert dialog.progress_bar.value() == 50
    assert "Broken" in dialog.failed_entries_text.toPlainText()
    dialog.on_progress(0, 0, "Starting", 0, 0)

    manager.state["is_paused"] = True
    dialog.worker.running = True
    dialog.is_paused = False
    dialog.update_status()
    assert dialog.is_paused
    manager.state["is_paused"] = False
    dialog.update_status()
    assert not dialog.is_paused
    dialog.worker.running = False
    dialog.update_status()

    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.rollback()
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.rollback()
    assert dialog.rollback_performed

    failed_dialog = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    manager.rollback_result = (False, "failed")
    failed_dialog.rollback()
    assert failed_dialog.rollback_btn.isEnabled()

    dialog.on_finished(True, "completed")
    warning_dialog = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    warning_dialog.on_finished(True, "completed with failed entries")

    manager.state["backup_exists"] = False
    no_backup = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    no_backup.current_password_edit.setText("current")
    no_backup.new_password_edit.setText("new")
    no_backup.confirm_password_edit.setText("new")
    no_backup.on_finished(False, "error")
    assert no_backup.current_password_edit.text() == ""

    manager.state["backup_exists"] = True
    manager.rollback_result = (True, "ok")
    with_backup = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    with_backup.on_finished(False, "error")

    manager.rollback_result = (False, "rollback failure")
    rollback_failure = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
    rollback_failure.on_finished(False, "error")
    assert rollback_failure.form_widget.isVisibleTo(rollback_failure)

    for answer in (QMessageBox.StandardButton.No, QMessageBox.StandardButton.Cancel):
        branch = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")
        monkeypatch.setattr(QMessageBox, "critical", lambda *args, result=answer, **kwargs: result)
        branch.on_finished(False, "error")


def test_change_password_close_event(app, monkeypatch):
    manager = WorkerKeyManager()
    dialog = ChangePasswordDialog(key_manager=manager, db_path="vault.db", stored_auth_hash="hash")

    class Event:
        def __init__(self):
            self.result = None

        def accept(self):
            self.result = "accepted"

        def ignore(self):
            self.result = "ignored"

    event = Event()
    dialog.closeEvent(event)
    assert event.result == "accepted"

    dialog.worker = FakeWorker()
    dialog.worker.running = True
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.closeEvent(event)
    assert event.result == "ignored"
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.closeEvent(event)
    assert event.result == "accepted"
    assert "stop" in dialog.worker.calls


def _audit_rows(count=2):
    rows = []
    for index in range(count):
        rows.append({
            "sequence_number": index + 1,
            "timestamp": "2026-01-01T00:00:00",
            "event_type": "EntryViewed" if index % 2 == 0 else "Login",
            "action": "Legacy",
            "severity": "INFO",
            "source": "tests",
            "entry_id": str(index),
            "user_id": "user",
            "details": '{"status": "ok"}',
            "previous_hash": "0" * 64,
            "entry_hash": "1" * 64,
            "key_id": "key",
            "signature": "signature",
        })
    return rows


class FakeAuditConnection:
    def __init__(self, rows, captures):
        self.rows = rows
        self.captures = captures

    def execute(self, sql, params=()):
        self.captures.append((sql, list(params)))
        if "DISTINCT event_type" in sql:
            return SimpleNamespace(fetchall=lambda: [("EntryViewed",), ("Login",)])
        return SimpleNamespace(fetchall=lambda: list(self.rows))


class FakeAuditContext:
    def __init__(self, connection):
        self.connection = connection

    def __enter__(self):
        return self.connection

    def __exit__(self, *args):
        return False


def test_audit_viewer_filters_navigation_and_details(app, monkeypatch):
    rows = _audit_rows(51)
    captures = []
    connection = FakeAuditConnection(rows, captures)
    monkeypatch.setattr(audit_viewer_module, "get_connection", lambda path: FakeAuditContext(connection))
    viewer = AuditLogViewer(db_path="vault.db")
    assert viewer.table.rowCount() == 50
    assert viewer.next_btn.isEnabled()
    viewer.table.selectRow(0)
    viewer._show_selected()
    assert "EntryViewed" in viewer.details.toPlainText()

    viewer.rows[0]["details"] = "not-json"
    viewer.table.item(0, 0).setData(Qt.ItemDataRole.UserRole, viewer.rows[0])
    viewer._show_selected()
    viewer.table.clearSelection()
    viewer._show_selected()
    assert viewer.details.toPlainText() == ""

    viewer.search.setText("entry")
    viewer.event_filter.setCurrentIndex(1)
    viewer.severity_filter.setCurrentText("ERROR")
    queried = viewer._query_rows()
    assert len(queried) == 51
    assert any("event_type = ?" in sql for sql, params in captures)

    viewer.page = 1
    viewer._previous()
    assert viewer.page == 0
    viewer._previous()
    viewer._next()
    assert viewer.page == 1
    viewer._reset_and_load()
    assert viewer.page == 0

    no_db = AuditLogViewer()
    assert no_db._query_rows() == []
    no_db.load_logs()


def test_audit_viewer_integrity_and_exports(app, monkeypatch, tmp_path):
    monkeypatch.setattr(audit_viewer_module.AuditLogViewer, "load_logs", lambda self: None)
    viewer = AuditLogViewer(db_path="vault.db")

    class FakeVerifier:
        result = VerificationResult(True, 4)

        def __init__(self, path):
            self.path = path

        def verify(self):
            return self.result

    monkeypatch.setattr(audit_viewer_module, "LogVerifier", FakeVerifier)
    viewer.verify_integrity()
    assert "VALID" in viewer.integrity.text()
    FakeVerifier.result = VerificationResult(False, 2, 3, "tampered")
    viewer.verify_integrity()
    assert "INVALID" in viewer.integrity.text()

    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("", False))
    viewer.export_logs()
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("wrong", True))
    monkeypatch.setattr(audit_viewer_module, "verify_master_password", lambda *args: False)
    viewer.export_logs()

    monkeypatch.setattr(audit_viewer_module, "verify_master_password", lambda *args: True)
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: ("", ""))
    viewer.export_logs()

    written = []
    monkeypatch.setattr(audit_viewer_module, "get_audit_logs", lambda *args: _audit_rows(2))
    monkeypatch.setattr(audit_viewer_module.AuditLogFormatter, "write", lambda *args: written.append(args))
    monkeypatch.setattr(QInputDialog, "getText", lambda *args, **kwargs: ("Master-Password!2026", True))
    import src.database.db as db_module

    monkeypatch.setattr(db_module, "add_audit_log", lambda *args, **kwargs: None)
    for label, suffix in (("Signed JSON (*.json)", ".json"), ("CSV (*.csv)", ".csv"), ("PDF (*.pdf)", ".pdf")):
        target = tmp_path / f"audit-{len(written)}"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, value=str(target), selected=label, **kwargs: (value, selected))
        viewer.export_logs()
        assert written[-1][0].endswith(suffix)

    monkeypatch.setattr(db_module, "add_audit_log", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("audit")))
    target = tmp_path / "audit-final.json"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(target), "Signed JSON (*.json)"))
    viewer.export_logs()

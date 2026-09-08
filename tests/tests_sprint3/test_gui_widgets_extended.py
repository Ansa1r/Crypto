import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")

from PyQt6.QtCore import QEvent, QPoint, Qt
from PyQt6.QtGui import QKeyEvent
from PyQt6.QtWidgets import QApplication, QDialog, QFileDialog, QLineEdit, QMessageBox, QMenu

from src.gui import import_export_dialog as import_export_module
from src.gui import mfa_setup_dialog as mfa_module
from src.gui import qr_dialog as qr_module
from src.gui import sharing_dialog as sharing_module
from src.gui import system_tray as tray_module
from src.gui.import_export_dialog import ImportExportDialog
from src.gui.mfa_setup_dialog import MFASetupDialog
from src.gui.password_strength_indicator import PasswordStrengthIndicator
from src.gui.qr_dialog import QRCodeDialog
from src.gui.sharing_dialog import SharingDialog
from src.gui.system_tray import CryptoSafeSystemTray
from src.gui.widgets.entry_dialog import EntryDialog
from src.gui.widgets.password_entry import PasswordEntry
from src.gui.widgets.secure_table import SecureTable


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def quiet_messages(monkeypatch):
    monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(QMessageBox, "critical", lambda *args, **kwargs: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "question", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)


def test_password_widgets_and_entry_validation(app, monkeypatch):
    indicator = PasswordStrengthIndicator()
    for score in range(5):
        indicator.set_strength(score)
    indicator.set_strength(9)
    assert len(indicator.bars) == 5

    password_entry = PasswordEntry()
    password_entry.setText("secret")
    assert password_entry.text() == "secret"
    password_entry.toggle_visibility(True)
    assert password_entry.toggle_btn.text() == "Hide"
    password_entry.toggle_visibility(False)
    assert password_entry.toggle_btn.text() == "Show"

    dialog = EntryDialog()
    assert not dialog.ok_button.isEnabled()
    dialog.on_password_changed("")
    assert dialog.is_valid_url("")
    assert dialog.is_valid_url("https://example.com/path")
    assert dialog.is_valid_url("http://www.example.org")
    assert not dialog.is_valid_url("example.com")
    assert not dialog.is_valid_url("https://x")

    dialog.on_url_changed("")
    dialog.on_url_changed("invalid")
    dialog.on_url_changed("https://example.com")
    dialog.toggle_password_visibility(True)
    dialog.toggle_password_visibility(False)

    for score in range(5):
        details = {
            "score": score,
            "feedback": {"warning": "warning", "suggestions": ["one", "two", "three"]},
        }
        monkeypatch.setattr(dialog.password_generator, "is_strong_enough", lambda value, item=details: (item["score"] >= 3, item))
        monkeypatch.setattr(dialog.password_generator, "get_strength_label", lambda value: f"score-{value}")
        dialog.on_password_changed(f"password-{score}")

    dialog.title_edit.setText("Example")
    dialog.username_edit.setText(" user ")
    dialog.password_edit.setText("Strong-Password!2026")
    dialog.url_edit.setText("https://example.com")
    dialog.notes_edit.setPlainText(" notes ")
    dialog.tags_edit.setText(" work ")
    assert dialog.ok_button.isEnabled()
    assert dialog.get_data() == {
        "title": "Example",
        "username": "user",
        "password": "Strong-Password!2026",
        "url": "https://example.com",
        "notes": "notes",
        "tags": "work",
    }

    dialog.title_edit.clear()
    dialog.accept()
    dialog.title_edit.setText("Example")
    dialog.url_edit.setText("invalid")
    dialog.accept()
    dialog.url_edit.clear()
    dialog.password_edit.clear()
    dialog.accept()

    dialog.password_edit.setText("weak")
    weak = {"score": 1, "feedback": {"warning": "weak", "suggestions": []}}
    monkeypatch.setattr(dialog.password_generator, "is_strong_enough", lambda value: (False, weak))
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: QMessageBox.StandardButton.No)
    dialog.accept()
    monkeypatch.setattr(QMessageBox, "warning", lambda *args, **kwargs: QMessageBox.StandardButton.Yes)
    dialog.accept()
    assert dialog.result() == QDialog.DialogCode.Accepted

    existing = EntryDialog(entry_data={
        "title": "Saved",
        "username": "name",
        "password": "Strong-Saved!2026",
        "url": "https://saved.example",
        "notes": "text",
        "tags": "tag",
    })
    assert existing.title_edit.text() == "Saved"


def test_entry_password_generator_dialog(app, monkeypatch):
    dialog = EntryDialog()
    monkeypatch.setattr(QDialog, "exec", lambda self: QDialog.DialogCode.Rejected)
    dialog.show_generator_dialog()
    assert dialog.preview_label.text()

    generated = SimpleNamespace(accepted=False, accept=lambda: setattr(generated, "accepted", True))
    dialog.use_generated_password("", generated)
    dialog.use_generated_password("Error generating password", generated)
    dialog.use_generated_password("Generated!2026", generated)
    assert generated.accepted
    assert dialog.password_edit.text() == "Generated!2026"

    for score in range(5):
        monkeypatch.setattr(dialog.password_generator, "generate", lambda **kwargs: "Preview-Password!2026")
        monkeypatch.setattr(
            dialog.password_generator,
            "analyze_strength",
            lambda value, current=score: (current, {"warning": "notice", "suggestions": ["improve", "again"]}),
        )
        monkeypatch.setattr(dialog.password_generator, "get_strength_label", lambda value: str(value))
        dialog.update_preview(20)
    monkeypatch.setattr(dialog.password_generator, "generate", lambda **kwargs: (_ for _ in ()).throw(ValueError("failure")))
    dialog.update_preview(20)
    assert dialog.preview_label.text().startswith("Error generating password")


def _entries():
    return [
        {
            "id": "1",
            "title": "Alpha",
            "username": "alice@example.com",
            "password": "alpha-secret",
            "url": "https://www.example.com/path",
            "notes": "first",
            "tags": "work",
            "created_at": "2026-01-02T10:00:00",
        },
        {
            "id": "2",
            "title": "Beta",
            "username": "bob",
            "password": "beta-secret",
            "url": "http://example.org/login",
            "notes": "second",
            "tags": "personal",
            "updated_at": "2026-02-03",
        },
    ]


def test_secure_table_complete_workflow(app, monkeypatch):
    table = SecureTable()
    assert table.mask_username("") == ""
    assert table.mask_username("abcd") == "••••"
    assert table.mask_username("abcdef") == "abcd••••"
    assert table.mask_password("") == ""
    assert table.mask_password("abc") == "•••"
    assert table.extract_domain("") == ""
    assert table.extract_domain("HTTPS://WWW.Example.com/path") == "example.com"
    assert table.extract_domain("http://example.org/path") == "example.org"
    assert table.extract_domain("example.net/path") == "example.net"

    entries = _entries()
    table.load_entries(entries)
    assert table.get_entry_count() == 2
    table.update_entry_display(99)
    table.set_global_password_visibility(True)
    assert table.is_global_password_visible()
    assert table.topLevelItem(0).text(3) in {"alpha-secret", "beta-secret"}
    table.toggle_global_password_visibility()
    assert not table.is_global_password_visible()

    first = table.get_item_by_id("1")
    second = table.get_item_by_id("2")
    first.setSelected(True)
    assert table.get_selected_count() == 1
    assert table.get_selected_entry_ids() == ["1"]
    assert table.get_selected_entries()[0]["username"] == "alice@example.com"

    copied_users = []
    copied_passwords = []
    deleted = []
    edited = []
    table.itemsCopyUsernamesRequested.connect(lambda items: copied_users.append(len(items)))
    table.itemsCopyPasswordsRequested.connect(lambda items: copied_passwords.append(len(items)))
    table.itemsDeleteRequested.connect(lambda ids: deleted.append(ids))
    table.itemEditRequested.connect(lambda item: edited.append(item.data(0, Qt.ItemDataRole.UserRole)))
    table._copy_all_usernames()
    table._copy_all_passwords()
    table._delete_all_selected()
    assert copied_users == [1]
    assert copied_passwords == [1]
    assert deleted == [["1"]]

    monkeypatch.setattr(QMenu, "exec", lambda *args, **kwargs: None)
    table.show_context_menu(table.visualItemRect(first).center())
    second.setSelected(True)
    table.show_context_menu(table.visualItemRect(second).center())
    table.clear_selection()
    table.show_context_menu(QPoint(-10, -10))

    first.setSelected(True)
    delete_event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Delete, Qt.KeyboardModifier.NoModifier)
    edit_event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_F2, Qt.KeyboardModifier.NoModifier)
    all_event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_A, Qt.KeyboardModifier.ControlModifier)
    visibility_event = QKeyEvent(
        QEvent.Type.KeyPress,
        Qt.Key.Key_P,
        Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier,
    )
    other_event = QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Down, Qt.KeyboardModifier.NoModifier)
    table.keyPressEvent(delete_event)
    table.clear_selection()
    first.setSelected(True)
    table.keyPressEvent(edit_event)
    table.keyPressEvent(all_event)
    table.keyPressEvent(visibility_event)
    table.keyPressEvent(other_event)
    assert edited == ["1"]

    updated = dict(entries[0], title="Alpha Updated", username="new-user", password="new-secret", updated_at="2026-04-05T12:00:00")
    table.update_entry_in_table(updated)
    table.update_entry_in_table({"id": "missing", "title": "Missing"})
    assert table.get_item_by_id("1").text(0) == "Alpha Updated"
    table.set_global_password_visibility(True)
    table.update_entry_in_table(dict(updated, title="Visible"))

    state = table.get_column_state()
    table.set_column_state(state)
    table.set_column_state({"column_widths": [10] * table.columnCount()})
    table.sort_by_column(0)
    table.sort_by_column(0, Qt.SortOrder.AscendingOrder)
    assert table.filter_entries(lambda entry: entry.get("id") == "1") == 1
    table.reset_filter()
    assert not table.remove_entry_by_id("missing")
    assert table.remove_entries_by_ids(["1", "missing"]) == 1
    table.add_entry(dict(entries[0], id="3"))
    table.select_all()
    table.clear_sensitive_data()
    assert table.get_entry_count() == 0


class FakeExporter:
    calls = []

    def __init__(self, *args):
        pass

    def export_native(self, *args, **kwargs):
        self.calls.append(("native", args, kwargs))

    def export_csv(self, *args, **kwargs):
        self.calls.append(("csv", args, kwargs))

    def export_bitwarden(self, *args, **kwargs):
        self.calls.append(("bitwarden", args, kwargs))

    def export_lastpass(self, *args, **kwargs):
        self.calls.append(("lastpass", args, kwargs))


def test_import_export_dialog_workflows(app, monkeypatch, tmp_path):
    FakeExporter.calls.clear()
    monkeypatch.setattr(import_export_module, "VaultExporter", FakeExporter)
    export = ImportExportDialog(db_path=tmp_path / "vault.db", mode="export")
    monkeypatch.setattr(export, "_services", lambda: (object(), object()))
    export._run()

    output = tmp_path / "export.data"
    export.path_edit.setText(str(output))
    export.password.setText("Export-Password!2026")
    for index in range(export.format_box.count()):
        export.format_box.setCurrentIndex(index)
        export._run()
    assert {call[0] for call in FakeExporter.calls} == {"native", "csv", "bitwarden", "lastpass"}

    export.password.clear()
    export.format_box.setCurrentIndex(0)
    export._run()

    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(tmp_path / "chosen"), ""))
    export._browse()
    assert export.path_edit.text().endswith("chosen")

    results = []

    class FakeImporter:
        def __init__(self, *args):
            pass

        def import_file(self, *args, **kwargs):
            results.append((args, kwargs))
            return {"created": 1, "updated": 2, "skipped": 3}

    monkeypatch.setattr(import_export_module, "VaultImporter", FakeImporter)
    imported = ImportExportDialog(db_path=tmp_path / "vault.db", mode="import")
    monkeypatch.setattr(imported, "_services", lambda: (object(), object()))
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args, **kwargs: (str(tmp_path / "source.json"), ""))
    imported._browse()
    imported.mode_box.setCurrentText("dry-run")
    imported.duplicate_box.setCurrentText("update")
    imported._run()
    imported.format_box.setCurrentIndex(1)
    imported.mode_box.setCurrentText("merge")
    imported._run()
    assert results[0][1]["format_name"] is None
    assert results[0][1]["dry_run"] is True
    assert results[1][1]["format_name"] == "native-json"

    class FakeManager:
        def bind_database(self, path):
            self.path = path
            return self

    monkeypatch.setattr(import_export_module, "KeyManager", FakeManager)
    monkeypatch.setattr(import_export_module, "EntryManager", lambda path, manager: (path, manager))
    monkeypatch.setattr(import_export_module, "AuditLogger", lambda path, manager: (path, manager))
    service_dialog = ImportExportDialog(db_path=tmp_path / "services.db", mode="import")
    entries, audit = service_dialog._services()
    assert entries[0] == service_dialog.db_path
    assert audit[0] == service_dialog.db_path


def test_qr_dialog_navigation_copy_save_and_refresh(app, monkeypatch, tmp_path):
    monkeypatch.setattr(qr_module.KeyExchangeService, "chunk_payload", staticmethod(lambda payload: ["one", "two"] if payload else []))
    monkeypatch.setattr(qr_module.KeyExchangeService, "qr_png", staticmethod(lambda payload, level: b"not-a-real-png"))
    empty = QRCodeDialog(payload="")
    empty.render()

    copied = []
    clipboard = SimpleNamespace(copy_text=lambda *args: copied.append(args))
    refreshed = iter(["updated"])
    dialog = QRCodeDialog(payload="payload", refresh_factory=lambda: next(refreshed), clipboard_service=clipboard)
    dialog.previous()
    dialog.next()
    assert dialog.index == 1
    dialog.next()
    dialog.previous()
    dialog.copy_payload()
    assert copied == [("payload", "sharing-payload")]

    dialog.clipboard_service = None
    dialog.copy_payload()
    dialog.clipboard_service = SimpleNamespace(copy_text=lambda *args: (_ for _ in ()).throw(RuntimeError("clipboard")))
    dialog.copy_payload()

    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: ("", ""))
    dialog.save_png()
    target = tmp_path / "qr"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(target), ""))
    dialog.save_png()
    assert (tmp_path / "qr.png").read_bytes() == b"not-a-real-png"

    empty.refresh_payload()
    dialog.refresh_payload()
    assert dialog.payload == "updated"
    dialog._refresh_timer.stop()


class FakeShareService:
    calls = []

    def __init__(self, *args):
        pass

    def create_password_share(self, *args):
        self.calls.append(("password", args))
        return {"kind": "password"}

    def create_rsa_share(self, *args):
        self.calls.append(("rsa", args))
        return {"kind": "rsa"}

    def create_ec_share(self, *args):
        self.calls.append(("ec", args))
        return {"kind": "ec"}


def test_sharing_dialog_delivery_modes(app, monkeypatch, tmp_path):
    class FakeManager:
        def bind_database(self, path):
            return self

    class FakeExchange:
        def __init__(self, path):
            self.path = path

        def list_contacts(self):
            return [{"identifier": "alice"}, {"name": "Bob"}]

        def make_qr_payload(self, *args):
            return "qr-payload"

    FakeShareService.calls.clear()
    monkeypatch.setattr(sharing_module, "KeyManager", FakeManager)
    monkeypatch.setattr(sharing_module, "AuditLogger", lambda *args: object())
    monkeypatch.setattr(sharing_module, "SharingService", FakeShareService)
    monkeypatch.setattr(sharing_module, "KeyExchangeService", FakeExchange)

    parent = SimpleNamespace(security_runtime=SimpleNamespace(clipboard=object()))
    dialog = SharingDialog(db_path=tmp_path / "vault.db", entry={"id": "1", "title": "Entry"})
    dialog.secret_or_key.clear()
    dialog._create()

    output = tmp_path / "share"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: (str(output), ""))
    dialog.secret_or_key.setText("Share-Password!2026")
    dialog._create()
    saved = tmp_path / "share.json"
    assert json.loads(saved.read_text(encoding="utf-8"))["kind"] == "password"

    key_path = tmp_path / "public.pem"
    key_path.write_bytes(b"public-key")
    dialog.secret_or_key.setText(str(key_path))
    dialog.method.setCurrentIndex(1)
    dialog._create()
    dialog.method.setCurrentIndex(2)
    dialog._create()
    assert {item[0] for item in FakeShareService.calls} == {"password", "rsa", "ec"}

    qr_calls = []

    class FakeQR:
        def __init__(self, *args, **kwargs):
            qr_calls.append((args, kwargs))

        def exec(self):
            return QDialog.DialogCode.Accepted

    monkeypatch.setattr(sharing_module, "QRCodeDialog", FakeQR)
    dialog.delivery.setCurrentText("QR")
    dialog.method.setCurrentIndex(0)
    dialog._create()
    assert qr_calls

    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *args, **kwargs: ("", ""))
    dialog.delivery.setCurrentText("file")
    dialog._create()

    class BrokenExchange(FakeExchange):
        def list_contacts(self):
            raise RuntimeError("contacts")

    monkeypatch.setattr(sharing_module, "KeyExchangeService", BrokenExchange)
    SharingDialog(entry={"title": "No contacts"})


class FakeAuth:
    def __init__(self):
        self.calls = []
        self.complete = True

    def enable_mfa(self, mfa_type, **kwargs):
        self.calls.append((mfa_type, kwargs))
        name = getattr(mfa_type, "value", str(mfa_type))
        if "backup" in name.lower():
            return {"backup_codes": ["BACKUP-ONE", "BACKUP-TWO"]}
        if "totp" in name.lower():
            return {"secret": "TOTPSECRET"}
        return {"destination": kwargs}

    def complete_mfa_setup(self, code):
        return self.complete


def test_mfa_setup_all_methods_and_verification(app, monkeypatch):
    auth = FakeAuth()
    dialog = MFASetupDialog(auth_service=auth)
    assert dialog._current_setup_data["secret"] == "TOTPSECRET"
    dialog.on_mfa_type_changed("Backup Codes")
    assert dialog._current_setup_data["backup_codes"]

    dialog.on_mfa_type_changed("SMS")
    phone = dialog.setup_layout.itemAt(0).widget()
    send = dialog.setup_layout.itemAt(1).widget()
    phone.setText("+12025550123")
    send.click()
    assert not send.isEnabled()

    dialog.on_mfa_type_changed("Email")
    email = dialog.setup_layout.itemAt(0).widget()
    send = dialog.setup_layout.itemAt(1).widget()
    email.setText("user@example.com")
    send.click()
    assert not send.isEnabled()

    dialog.code_input.clear()
    dialog.verify_setup()
    dialog.code_input.setText("123456")
    auth.complete = False
    dialog.verify_setup()
    auth.complete = True
    dialog.verify_setup()
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog.clear_setup_widget()


class FakeClipboard:
    def __init__(self):
        self.observers = []
        self.cleared = []

    def add_observer(self, callback):
        self.observers.append(callback)

    def remove_observer(self, callback):
        self.observers.remove(callback)

    def clear(self, reason=None):
        self.cleared.append(reason)


def test_system_tray_state_search_and_shutdown(app, monkeypatch):
    from PyQt6.QtWidgets import QMainWindow

    window = QMainWindow()
    window.lock_vault = lambda: None
    window.activate_panic_mode = lambda reason: None
    window.show_settings = lambda: None
    window.close = lambda: None
    shown = []
    window.showNormal = lambda: shown.append("normal")
    window.raise_ = lambda: shown.append("raise")
    window.activateWindow = lambda: shown.append("activate")
    window.search_box = QLineEdit()
    clipboard = FakeClipboard()
    runtime = SimpleNamespace(clipboard=clipboard)
    tray = CryptoSafeSystemTray(window, runtime)
    assert clipboard.observers

    tray.quick_search.setText("bank")
    tray._run_search()
    assert window.search_box.text() == "bank"
    tray._activated(tray.ActivationReason.DoubleClick)
    tray._activated(tray.ActivationReason.Context)
    assert shown

    tray._clipboard_status(SimpleNamespace(active=True, remaining_seconds=4.6, data_type="password"))
    assert "password" in tray.clipboard_action.text()
    tray._clipboard_status(SimpleNamespace(active=False, remaining_seconds=0, data_type=None))
    assert tray.clipboard_action.text() == "Clipboard: empty"
    tray.update_state(True)
    tray.update_state(False)
    tray.set_busy(True)
    tray._animate_busy()
    tray.set_busy(False)
    tray._state_icon(True)
    tray._state_icon(False, busy=True)
    tray.shutdown()
    assert clipboard.observers == []

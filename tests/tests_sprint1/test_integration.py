import pytest
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(scope="session")
def qt_widgets_module():
    try:
        from PyQt6 import QtWidgets
    except ImportError as exc:
        pytest.skip(str(exc))
    return QtWidgets

@pytest.fixture(scope="session")
def qapp(qt_widgets_module):
    app = qt_widgets_module.QApplication.instance()
    if app is None:
        app = qt_widgets_module.QApplication(sys.argv)
    yield app

def test_main_window_launches(qapp, qt_widgets_module, monkeypatch):
    from src.gui.main_window import CryptoSafeMainWindow
    monkeypatch.setattr(qt_widgets_module.QMessageBox, "question", lambda *args, **kwargs: qt_widgets_module.QMessageBox.StandardButton.Yes)
    window = CryptoSafeMainWindow()
    window.show()
    assert window.isVisible()
    assert window._security_ui_timer is None
    window.close()

def test_unlock_dialog(qapp):
    from src.gui.main_window import UnlockDialog
    dialog = UnlockDialog()
    assert dialog.windowTitle() == "Unlock Vault"
    dialog.close()

def test_first_run_dialog(qapp):
    from src.gui.main_window import FirstRunDialog
    dialog = FirstRunDialog()
    assert "First Run" in dialog.windowTitle()
    dialog.close()

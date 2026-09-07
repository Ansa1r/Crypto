from __future__ import annotations

from PyQt6.QtCore import QEvent, QObject, QSettings, QTimer, Qt
from PyQt6.QtGui import QAction, QColor, QGuiApplication, QPalette
from PyQt6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialogButtonBox, QGroupBox,
    QLabel, QLineEdit, QMenu, QPushButton, QRadioButton, QSpinBox,
    QTabWidget, QTableWidget, QTreeWidget, QWidget
)

_SETTINGS = QSettings("CryptoSafe", "CryptoSafeManager")
_TRANSLATOR = None

RU = {
    "File": "Файл", "Edit": "Правка", "View": "Вид", "Help": "Справка",
    "New Vault...": "Новое хранилище...", "Open Vault...": "Открыть хранилище...",
    "Backup...": "Резервная копия...", "Restore...": "Восстановить...",
    "Change Master Password...": "Сменить мастер-пароль...",
    "Lock Vault": "Заблокировать хранилище", "Exit": "Выход",
    "Add Entry...": "Добавить запись...", "Edit Selected": "Изменить выбранное",
    "Delete Selected": "Удалить выбранное", "Show Audit Log": "Журнал аудита",
    "Settings...": "Настройки...", "About": "О программе",
    "Settings": "Настройки", "Password Policy": "Политика паролей",
    "Security": "Безопасность", "Key Derivation": "Получение ключа",
    "Appearance": "Оформление", "Keychain": "Хранилище ключей",
    "Backup": "Резервное копирование",
    "Reset to Defaults": "Сбросить настройки", "Save": "Сохранить",
    "Cancel": "Отмена", "Close": "Закрыть", "OK": "ОК", "Yes": "Да", "No": "Нет",
    "Theme:": "Тема:", "Language:": "Язык:",
    "Light": "Светлая", "Dark": "Тёмная", "System": "Системная",
    "English": "Английский", "Russian": "Русский",
    "Unlock Vault": "Разблокировка хранилища",
    "Enter master password:": "Введите мастер-пароль:",
    "First Run - Create Vault": "Первый запуск — создание хранилища",
    "Create Master Password:": "Создайте мастер-пароль:",
    "Confirm Password:": "Подтвердите пароль:",
    "Database Location:": "Расположение базы данных:",
    "Browse...": "Обзор...", "CryptoSafe is Locked": "CryptoSafe заблокирован",
    "Enter master password to unlock the vault": "Введите мастер-пароль, чтобы разблокировать хранилище",
    "Unlock": "Разблокировать", "Add Entry": "Добавление записи",
    "Edit Entry": "Изменение записи", "Title:": "Название:",
    "Username:": "Имя пользователя:", "Password": "Пароль",
    "Enter password": "Введите пароль", "Show": "Показать", "Hide": "Скрыть",
    "Generate": "Создать", "URL:": "URL:", "Notes:": "Заметки:", "Tags:": "Теги:",
    "Generate Password": "Генератор паролей",
    "Password Length:": "Длина пароля:", "Character Sets": "Наборы символов",
    "Uppercase (A-Z)": "Заглавные латинские (A-Z)",
    "Lowercase (a-z)": "Строчные латинские (a-z)",
    "Digits (0-9)": "Цифры (0-9)", "Symbols (!@#$%^&*)": "Спецсимволы (!@#$%^&*)",
    "Cyrillic (А-Я, а-я)": "Кириллица (А-Я, а-я)",
    "Exclude ambiguous characters (l, I, 1, O, 0)": "Исключить похожие символы (l, I, 1, O, 0)",
    "Preview": "Предпросмотр", "Regenerate": "Создать заново",
    "Password Strength": "Надёжность пароля",
    "Use This Password": "Использовать пароль",
    "Minimum Password Length:": "Минимальная длина пароля:",
    "Require Uppercase Letters:": "Требовать заглавные буквы:",
    "Require Lowercase Letters:": "Требовать строчные буквы:",
    "Require Digits:": "Требовать цифры:",
    "Require Special Characters:": "Требовать специальные символы:",
    "Check Against Common Passwords:": "Проверять по списку распространённых паролей:",
    "Note: These settings apply to the master password only.": "Эти настройки применяются только к мастер-паролю.",
    "Auto-lock Timeout:": "Тайм-аут автоблокировки:",
    "Clipboard Clear Timeout:": "Очистка буфера обмена через:",
    "Lock on Inactivity:": "Блокировать при бездействии:",
    "Minimize to System Tray:": "Сворачивать в системный трей:",
    "Argon2 Time Cost:": "Argon2 time cost:",
    "Argon2 Memory Cost:": "Argon2 memory cost:",
    "Argon2 Parallelism:": "Параллелизм Argon2:",
    "PBKDF2 Iterations:": "Итерации PBKDF2:",
    "Estimated Derivation Time:": "Оценочное время получения ключа:",
    "OS Keychain Integration": "Интеграция с системным хранилищем ключей",
    "Enable OS Keychain": "Использовать системное хранилище ключей",
    "Enable Fast Unlock": "Быстрая разблокировка",
    "Key Cache TTL:": "Время жизни кэша ключа:",
    "Enable Automatic Backups:": "Автоматические резервные копии:",
    "Backup Interval:": "Интервал резервного копирования:",
    "Backup Retention:": "Срок хранения резервных копий:",
    "Enable Audit Log:": "Включить журнал аудита:",
    "Audit Log Retention:": "Срок хранения журнала аудита:",
    "Success": "Готово", "Error": "Ошибка", "Warning": "Предупреждение",
    "Weak Password": "Слабый пароль", "Confirm Delete": "Подтверждение удаления",
    "Quit": "Выход", "Do you want to quit CryptoSafe?": "Закрыть CryptoSafe?",
    "Entry added successfully": "Запись успешно добавлена",
    "Entry updated successfully": "Запись успешно изменена",
    "Please unlock the vault first": "Сначала разблокируйте хранилище",
    "Please select an entry to edit": "Выберите запись для изменения",
    "Please select an entry to delete": "Выберите запись для удаления",
    "Entry not found": "Запись не найдена",
    "Could not retrieve entry ID": "Не удалось получить идентификатор записи",
    "Title is required": "Название обязательно", "Password is required": "Пароль обязателен",
    "Valid URL format": "Корректный формат URL",
    "Invalid URL format. Example: https://example.com": "Некорректный URL. Пример: https://example.com",
    "Password is fair. Consider using a stronger password.": "Пароль средней надёжности. Рекомендуется использовать более сильный пароль.",
    "Password is too weak. Please use a stronger password.": "Пароль слишком слабый. Используйте более надёжный пароль.",
    "Settings saved successfully": "Настройки сохранены",
    "Settings Reset": "Настройки сброшены",
    "All settings have been reset to default values.": "Настройки восстановлены по умолчанию.",
    "No database connection available": "Нет подключения к базе данных",
    "Invalid Parameters": "Некорректные параметры",
    "Search": "Поиск", "Clear": "Очистить", "Import": "Импорт", "Export": "Экспорт",
    "Share": "Поделиться", "Panic Mode": "Экстренная блокировка",
    "Clear Clipboard": "Очистить буфер обмена", "Quick Search": "Быстрый поиск",
    "Locked": "Заблокировано", "Unlocked": "Разблокировано",
    "Title": "Название", "Username": "Имя пользователя", "URL": "URL",
    "Notes": "Заметки", "Tags": "Теги", "Category": "Категория",
    "Last Modified": "Изменено", "Created": "Создано",
    " seconds": " секунд", " days": " дней"
}

PREFIX_RU = {
    "Failed to add entry:": "Не удалось добавить запись:",
    "Failed to update entry:": "Не удалось изменить запись:",
    "Failed to delete entry:": "Не удалось удалить запись:",
    "Failed to save settings:": "Не удалось сохранить настройки:",
    "Error generating password:": "Ошибка генерации пароля:",
    "Strength:": "Надёжность:", "Warning:": "Предупреждение:",
    "Suggestion:": "Рекомендация:", "Deleted ": "Удалено ",
    "Copied username:": "Скопировано имя пользователя:",
    "Copied URL:": "Скопирован URL:",
    "Password copied to clipboard": "Пароль скопирован в буфер обмена"
}

EN = {value: key for key, value in RU.items()}
PREFIX_EN = {value: key for key, value in PREFIX_RU.items()}

LIGHT_QSS = """
QWidget { background-color: #f6f7f9; color: #202124; }
QMainWindow, QDialog { background-color: #f6f7f9; }
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QComboBox, QTreeWidget, QTableWidget, QListWidget {
    background-color: #ffffff; color: #202124; border: 1px solid #c9cdd3;
    border-radius: 4px; selection-background-color: #dbeafe; selection-color: #111827;
}
QPushButton { background-color: #ffffff; color: #202124; border: 1px solid #b8bdc5;
    border-radius: 5px; padding: 5px 10px; }
QPushButton:hover { background-color: #eef1f5; }
QPushButton:pressed { background-color: #e2e6eb; }
QMenuBar, QMenu, QToolBar, QStatusBar { background-color: #ffffff; color: #202124; }
QMenu::item:selected { background-color: #e8eef8; }
QHeaderView::section { background-color: #eceff3; color: #202124; border: 0;
    border-right: 1px solid #d5d9df; border-bottom: 1px solid #d5d9df; padding: 5px; }
QTabWidget::pane { border: 1px solid #c9cdd3; }
QTabBar::tab { background: #e9edf2; color: #202124; padding: 7px 12px; }
QTabBar::tab:selected { background: #ffffff; }
QGroupBox { border: 1px solid #c9cdd3; border-radius: 5px; margin-top: 8px; padding-top: 8px; }
"""

DARK_QSS = """
QWidget { background-color: #1f2329; color: #e6e8eb; }
QMainWindow, QDialog { background-color: #1f2329; }
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QComboBox, QTreeWidget, QTableWidget, QListWidget {
    background-color: #2b3038; color: #f0f1f2; border: 1px solid #4a515c;
    border-radius: 4px; selection-background-color: #415a77; selection-color: #ffffff;
}
QPushButton { background-color: #303640; color: #f0f1f2; border: 1px solid #555d69;
    border-radius: 5px; padding: 5px 10px; }
QPushButton:hover { background-color: #3a414c; }
QPushButton:pressed { background-color: #252a31; }
QMenuBar, QMenu, QToolBar, QStatusBar { background-color: #252a31; color: #f0f1f2; }
QMenu::item:selected { background-color: #3b4655; }
QHeaderView::section { background-color: #303640; color: #f0f1f2; border: 0;
    border-right: 1px solid #4a515c; border-bottom: 1px solid #4a515c; padding: 5px; }
QTabWidget::pane { border: 1px solid #4a515c; }
QTabBar::tab { background: #303640; color: #e6e8eb; padding: 7px 12px; }
QTabBar::tab:selected { background: #252a31; }
QGroupBox { border: 1px solid #4a515c; border-radius: 5px; margin-top: 8px; padding-top: 8px; }
"""


def get_ui_preferences() -> dict:
    theme = str(_SETTINGS.value("theme", "system")).lower()
    language = str(_SETTINGS.value("language", "en")).lower()
    if theme not in {"light", "dark", "system"}:
        theme = "system"
    if language not in {"en", "ru"}:
        language = "en"
    return {"theme": theme, "language": language}


def save_ui_preferences(theme: str, language: str) -> None:
    theme = str(theme).lower()
    language = str(language).lower()
    if theme not in {"light", "dark", "system"}:
        theme = "system"
    if language not in {"en", "ru"}:
        language = "en"
    _SETTINGS.setValue("theme", theme)
    _SETTINGS.setValue("language", language)
    _SETTINGS.sync()


def _tr(text: str, language: str) -> str:
    if not text:
        return text
    exact = RU if language == "ru" else EN
    prefixes = PREFIX_RU if language == "ru" else PREFIX_EN
    if text in exact:
        return exact[text]
    for source, target in prefixes.items():
        if text.startswith(source):
            return target + text[len(source):]
    return text


def translate_widget_tree(root: QWidget, language: str | None = None) -> None:
    language = language or get_ui_preferences()["language"]
    widgets = [root] + root.findChildren(QWidget)
    for widget in widgets:
        try:
            title = widget.windowTitle()
            if title:
                widget.setWindowTitle(_tr(title, language))
        except Exception:
            pass

        if isinstance(widget, (QLabel, QPushButton, QCheckBox, QRadioButton)):
            widget.setText(_tr(widget.text(), language))
        if isinstance(widget, QGroupBox):
            widget.setTitle(_tr(widget.title(), language))
        if isinstance(widget, QLineEdit):
            widget.setPlaceholderText(_tr(widget.placeholderText(), language))
        if isinstance(widget, QSpinBox):
            suffix = widget.suffix()
            new_suffix = _tr(suffix, language)
            if suffix != new_suffix:
                widget.setSuffix(new_suffix)
        if isinstance(widget, QComboBox):
            for index in range(widget.count()):
                widget.setItemText(index, _tr(widget.itemText(index), language))
        if isinstance(widget, QTabWidget):
            for index in range(widget.count()):
                widget.setTabText(index, _tr(widget.tabText(index), language))
        if isinstance(widget, QTreeWidget):
            header = widget.headerItem()
            if header:
                for index in range(header.columnCount()):
                    header.setText(index, _tr(header.text(index), language))
        if isinstance(widget, QTableWidget):
            for index in range(widget.columnCount()):
                item = widget.horizontalHeaderItem(index)
                if item:
                    item.setText(_tr(item.text(), language))

    for action in root.findChildren(QAction):
        action.setText(_tr(action.text(), language))
    for menu in root.findChildren(QMenu):
        menu.setTitle(_tr(menu.title(), language))
    for box in root.findChildren(QDialogButtonBox):
        for button in box.buttons():
            button.setText(_tr(button.text(), language))


def _light(app: QApplication) -> None:
    app.setPalette(app.style().standardPalette())
    app.setStyleSheet(LIGHT_QSS)


def _dark(app: QApplication) -> None:
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(31, 35, 41))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(230, 232, 235))
    palette.setColor(QPalette.ColorRole.Base, QColor(43, 48, 56))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(37, 42, 49))
    palette.setColor(QPalette.ColorRole.Text, QColor(240, 241, 242))
    palette.setColor(QPalette.ColorRole.Button, QColor(48, 54, 64))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(240, 241, 242))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(65, 90, 119))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(255, 255, 255))
    app.setPalette(palette)
    app.setStyleSheet(DARK_QSS)


def apply_theme(app: QApplication | None = None, theme: str | None = None) -> None:
    app = app or QApplication.instance()
    if app is None:
        return
    theme = (theme or get_ui_preferences()["theme"]).lower()
    if theme == "system":
        try:
            if QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark:
                _dark(app)
            else:
                _light(app)
        except Exception:
            _light(app)
    elif theme == "dark":
        _dark(app)
    else:
        _light(app)


def apply_language(app: QApplication | None = None, language: str | None = None) -> None:
    app = app or QApplication.instance()
    if app is None:
        return
    language = language or get_ui_preferences()["language"]
    for widget in app.topLevelWidgets():
        translate_widget_tree(widget, language)


def apply_ui_preferences(app: QApplication | None = None) -> None:
    app = app or QApplication.instance()
    if app is None:
        return
    prefs = get_ui_preferences()
    apply_theme(app, prefs["theme"])
    apply_language(app, prefs["language"])


class _TranslationFilter(QObject):
    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.Show and isinstance(obj, QWidget):
            QTimer.singleShot(
                0,
                lambda target=obj: translate_widget_tree(
                    target, get_ui_preferences()["language"]
                )
            )
        return False


def install_ui_preferences(app: QApplication) -> None:
    global _TRANSLATOR
    if _TRANSLATOR is None:
        _TRANSLATOR = _TranslationFilter(app)
        app.installEventFilter(_TRANSLATOR)
    apply_ui_preferences(app)

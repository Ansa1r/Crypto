# Иконка и установщик CryptoSafe для Windows

Этот комплект содержит изображение и исходник установщика. Готового Windows EXE в архиве нет: приложение собирается через PyInstaller, затем установщик компилируется в Inno Setup на Windows.

## Состав

- `assets/cryptosafe.png` — исходное изображение.
- `assets/cryptosafe.ico` — иконка Windows с размерами 16, 24, 32, 48, 64, 128 и 256 пикселей.
- `installer.iss` — конфигурация Inno Setup.
- `docs/installer_windows.md` — эта инструкция.

Распакуйте содержимое архива в корень проекта, рядом с `src` и `requirements.txt`. Файлы Python в комплект не входят.

## Замена значка существующего ярлыка

1. Поместите `cryptosafe.ico` в постоянную папку, например `assets` внутри проекта.
2. Нажмите правой кнопкой по ярлыку на рабочем столе.
3. Выберите «Свойства» → «Ярлык» → «Сменить значок» → «Обзор».
4. Укажите `cryptosafe.ico` и нажмите «ОК» → «Применить».

После этого не перемещайте файл иконки: ярлык хранит путь к нему. Если ярлык ещё не создан, создайте его для собранного `CryptoSafe.exe` через меню Проводника.

## Иконка исполняемого файла

Откройте терминал PyCharm в корне проекта. Используйте виртуальное окружение с 64-битным Python 3.12.

```powershell
python -m pip install -r requirements.txt
python -m pip install pyinstaller
```

Перед сборкой проверьте запуск из исходников и закройте приложение:

```powershell
python -m src.gui.main_window
```

Соберите приложение одной командой:

```powershell
python -m PyInstaller --clean --onedir --windowed --name CryptoSafe --paths . --hidden-import keyring.backends.Windows --copy-metadata keyring --icon assets/cryptosafe.ico --add-data "assets/cryptosafe.ico:assets" src/gui/main_window.py
```

Результат находится в `dist/CryptoSafe/CryptoSafe.exe`. Папка `dist/CryptoSafe` должна оставаться целой, включая `_internal`.

Успешная сборка не заменяет проверку приложения. Запустите EXE и проверьте создание тестового хранилища, добавление записи, повторное открытие, блокировку, буфер обмена и импорт/экспорт. Если требуется увидеть ошибку запуска, повторите сборку с `--console` вместо `--windowed` и запустите EXE из терминала.

Для фиксации зависимости выполните `python -m PyInstaller --version` и добавьте в `requirements.txt` строку `PyInstaller==номер_версии`, подставив напечатанное значение.

## Иконка окна приложения

Параметр `--icon` задаёт иконку EXE. Для иконки окна PyQt6 предусмотрен отдельный вызов `setWindowIcon`.

Если хотите использовать ту же иконку в окне, добавьте к импортам в `src/gui/main_window.py`:

```python
from pathlib import Path
from PyQt6.QtGui import QIcon
```

В функции `main()` после создания `QApplication` и до создания `CryptoSafeMainWindow` добавьте:

```python
if getattr(sys, "frozen", False):
    icon_root = Path(sys._MEIPASS)
else:
    icon_root = Path(__file__).resolve().parents[2]

app.setWindowIcon(QIcon(str(icon_root / "assets" / "cryptosafe.ico")))
```

Затем повторите сборку. Иконка системного трея задаётся отдельно в `src/gui/system_tray.py`: она меняет цвет по состоянию блокировки, поэтому этот комплект её не заменяет.

## Один установочный файл

1. Установите Inno Setup с официального сайта: https://jrsoftware.org/isdl.php. Это отдельная Windows-программа, её не добавляют в `requirements.txt`.
2. Убедитесь, что сборка PyInstaller уже находится в `dist/CryptoSafe`.
3. Откройте `installer.iss` в Inno Setup Compiler.
4. Нажмите Build → Compile или Ctrl+F9.
5. Получите `installer-output/CryptoSafe-Setup.exe`.

Пользователю передаётся только `CryptoSafe-Setup.exe`: содержимое сборки уже включено внутрь установщика. Python и PyCharm на компьютере получателя не нужны.

Конфигурация устанавливает приложение для текущего пользователя в `%LOCALAPPDATA%/Programs/CryptoSafe`, создаёт ярлык на рабочем столе и в меню «Пуск», использует новую иконку и регистрирует удаление приложения. Запрос прав администратора не предусмотрен. Интерфейс установщика использует английский язык.

Перед распространением проверьте установку, запуск через ярлык и удаление на Windows с отдельным тестовым хранилищем. Сам Windows-установщик в среде подготовки этого комплекта не компилировался и не запускался.

## Данные хранилища

Собирайте установщик из чистой папки `dist/CryptoSafe`. Не помещайте туда личные базы, резервные копии, файлы обмена и ключи. Маски исключений в `installer.iss` отсекают распространённые расширения баз и ключей, но не могут распознать любые личные данные по содержимому.

Храните базу отдельно от каталога программы. В установщике нет команды рекурсивного удаления каталога приложения и пользовательских хранилищ.

## Источники

- [Параметры PyInstaller: иконка и дополнительные файлы](https://pyinstaller.org/en/stable/usage.html).
- [Пути к ресурсам в собранном приложении](https://pyinstaller.org/en/stable/runtime-information.html).
- [Иконка окна Qt](https://doc.qt.io/qt-6/qguiapplication.html#windowIcon-prop).
- [Ярлыки Inno Setup](https://jrsoftware.org/ishelp/topic_iconssection.htm).
- [Иконка установщика Inno Setup](https://jrsoftware.org/ishelp/topic_setup_setupiconfile.htm).
- [Установка без повышения привилегий](https://jrsoftware.org/ishelp/topic_setup_privilegesrequired.htm).

## Описание изображения

Иконка сгенерирована встроенным инструментом imagegen. Исходный запрос: одна белая силуэтная замочная скважина по центру тёмной плашки со скруглёнными углами; монохромная композиция, прозрачное окружение, чёткие края, без текста и дополнительных символов, с читаемостью в маленьком размере. Файл ICO создан из полученного PNG для использования в Windows.

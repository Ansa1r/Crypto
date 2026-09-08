from pathlib import Path

path = Path("src/gui/main_window.py")
if not path.exists():
    raise SystemExit("Run this script from the root of the Crypto repository")

text = path.read_text(encoding="utf-8")


def replace_once(source: str, replacement: str, label: str) -> None:
    global text
    if replacement in text:
        return
    count = text.count(source)
    if count != 1:
        raise SystemExit(f"Could not safely patch {label}: expected 1 matching block, found {count}.")
    text = text.replace(source, replacement, 1)


old_search = '''    def search_entries(self, text):
        if not self.current_db_path:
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
'''
new_search = '''    def search_entries(self, text):
        if not self.current_db_path:
            return

        if not text:
            self.table.reset_filter()
            self.status_bar.showMessage(f"Showing {len(self.current_entries)} entries")
            return

        try:
            matches = search_vault_entries(text, self.current_db_path)
            matching_ids = {entry.get('id') for entry in matches}
            filtered_count = self.table.filter_entries(
                lambda entry: entry.get('id') in matching_ids
            )
        except Exception:
            filtered_count = 0
        self.status_bar.showMessage(f"Found {filtered_count} entries matching '{text}'")
'''
replace_once(old_search, new_search, "search_entries")

old_settings = '''    def show_settings(self):
        dialog = SettingsDialog(self)
        dialog.exec()
'''
new_settings = '''    def show_settings(self):
        dialog = SettingsDialog(self, db_path=self.current_db_path)
        dialog.exec()
'''
replace_once(old_settings, new_settings, "show_settings")

old_new_vault = '''            if password and password == confirm and len(password) >= 4:
                try:
'''
new_new_vault = '''            if password and password == confirm:
                from src.core.crypto.key_derivation import KeyDerivation
                is_valid, errors = KeyDerivation().validate_password_strength(password)
                if not is_valid:
                    QMessageBox.critical(
                        self,
                        "Weak Password",
                        "Password does not meet security requirements:\\n\\n" + "\\n".join(errors)
                    )
                    return
                try:
'''
replace_once(old_new_vault, new_new_vault, "new_vault password validation")

old_keypress = '''    def keyPressEvent(self, event):
'''
new_keypress = '''    def changeEvent(self, event):
        super().changeEvent(event)
        if self.isMinimized() and self.current_db_path and not state_manager.is_locked:
            self.lock_vault()

    def keyPressEvent(self, event):
'''
replace_once(old_keypress, new_keypress, "minimize lock hook")

old_close = '''        if reply == QMessageBox.StandardButton.Yes:
            event.accept()
        else:
            event.ignore()



def main():
'''
new_close = '''        if reply == QMessageBox.StandardButton.Yes:
            state_manager.is_locked = True
            event.accept()
        else:
            event.ignore()



def main():
'''
replace_once(old_close, new_close, "closeEvent key wipe")

path.write_text(text, encoding="utf-8")
print("GUI logic updated. Visual layout was not changed.")

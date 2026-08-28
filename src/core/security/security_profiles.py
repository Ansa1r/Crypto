from __future__ import annotations

from copy import deepcopy


SECURITY_PROFILES = {
    "standard": {
        "auto_lock_timeout": 300,
        "clipboard_timeout": 30,
        "clipboard_notifications": True,
        "clipboard_security_level": "basic",
        "clipboard_block_suspicious": False,
        "panic_exit": False,
        "memory_wipe_passes": 1,
    },
    "enhanced": {
        "auto_lock_timeout": 180,
        "clipboard_timeout": 15,
        "clipboard_notifications": True,
        "clipboard_security_level": "advanced",
        "clipboard_block_suspicious": True,
        "panic_exit": False,
        "memory_wipe_passes": 1,
    },
    "paranoid": {
        "auto_lock_timeout": 60,
        "clipboard_timeout": 5,
        "clipboard_notifications": True,
        "clipboard_security_level": "paranoid",
        "clipboard_block_suspicious": True,
        "panic_exit": True,
        "memory_wipe_passes": 3,
    },
}


class SecurityProfileManager:
    def __init__(self, get_setting, set_setting):
        self.get_setting = get_setting
        self.set_setting = set_setting

    def preview(self, profile: str) -> dict:
        name = str(profile).lower()
        if name not in SECURITY_PROFILES:
            raise ValueError("Unknown security profile")
        current = {key: self.get_setting(key) for key in SECURITY_PROFILES[name]}
        target = deepcopy(SECURITY_PROFILES[name])
        changes = {key: {"from": current.get(key), "to": value} for key, value in target.items() if current.get(key) != value}
        return {"profile": name, "changes": changes, "target": target}

    def validate(self, settings: dict) -> tuple[bool, list[str]]:
        errors = []
        timeout = int(settings.get("auto_lock_timeout", 300))
        clip = int(settings.get("clipboard_timeout", 30))
        if not 60 <= timeout <= 28800:
            errors.append("auto_lock_timeout must be 60-28800 seconds")
        if clip != 0 and not 5 <= clip <= 300:
            errors.append("clipboard_timeout must be 0 or 5-300 seconds")
        if settings.get("clipboard_security_level") == "paranoid" and clip == 0:
            errors.append("Paranoid mode cannot disable clipboard auto-clear")
        return not errors, errors

    def apply(self, profile: str) -> dict:
        plan = self.preview(profile)
        valid, errors = self.validate(plan["target"])
        if not valid:
            raise ValueError("; ".join(errors))
        backup = {key: self.get_setting(key) for key in plan["target"]}
        try:
            for key, value in plan["target"].items():
                self.set_setting(key, value)
            self.set_setting("security_profile", profile.lower())
        except Exception:
            for key, value in backup.items():
                if value is not None:
                    try:
                        self.set_setting(key, value)
                    except Exception:
                        pass
            raise
        return plan

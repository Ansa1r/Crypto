from __future__ import annotations

import math
import secrets
import string
from typing import Any

try:
    from zxcvbn import zxcvbn
except Exception:
    zxcvbn = None


CYRILLIC_UPPER = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
CYRILLIC_LOWER = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"


class PasswordGenerator:
    SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    AMBIGUOUS = set("lI1O0")

    def __init__(self):
        self.password_history: list[str] = []
        self.max_history = 20

    @staticmethod
    def _secure_shuffle(chars: list[str]) -> None:
        for index in range(len(chars) - 1, 0, -1):
            other = secrets.randbelow(index + 1)
            chars[index], chars[other] = chars[other], chars[index]

    def _build_charsets(self, use_uppercase, use_lowercase, use_digits, use_symbols, exclude_ambiguous):
        charsets = []
        if use_uppercase:
            charsets.append(string.ascii_uppercase)
        if use_lowercase:
            charsets.append(string.ascii_lowercase)
        if use_cyrillic:
            cyrillic_chars = ''
            if use_uppercase:
                cyrillic_chars += CYRILLIC_UPPER
            if use_lowercase:
                cyrillic_chars += CYRILLIC_LOWER
            if not cyrillic_chars:
                cyrillic_chars = CYRILLIC_UPPER + CYRILLIC_LOWER
            charsets.append(cyrillic_chars)
        if use_digits:
            charsets.append(string.digits)
        if use_symbols:
            charsets.append(self.SYMBOLS)
        if not charsets:
            charsets = [string.ascii_letters + string.digits]
        if exclude_ambiguous:
            charsets = ["".join(ch for ch in charset if ch not in self.AMBIGUOUS) for charset in charsets]
        if any(not charset for charset in charsets):
            raise ValueError("Selected character set is empty")
        return charsets

    @staticmethod
    def _fast_score(password: str, alphabet_size: int) -> int:
        if not password or alphabet_size <= 1:
            return 0
        entropy = len(password) * math.log2(alphabet_size)
        if entropy >= 90:
            return 4
        if entropy >= 70:
            return 3
        if entropy >= 50:
            return 2
        if entropy >= 35:
            return 1
        return 0

    def generate(
        self,
        length: int = 16,
        use_uppercase: bool = True,
        use_lowercase: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
        use_cyrillic: bool = False,
        exclude_ambiguous: bool = True,
        min_score: int = 3,
    ) -> str:
        length = max(8, min(64, int(length)))
        min_score = max(0, min(4, int(min_score)))
        charsets = self._build_charsets(
            use_uppercase, use_lowercase, use_digits, use_symbols, exclude_ambiguous
        )
        if length < len(charsets):
            raise ValueError("Password length is too short for selected character sets")
        alphabet = "".join(dict.fromkeys("".join(charsets)))
        for _ in range(256):
            chars = [secrets.choice(charset) for charset in charsets]
            chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
            self._secure_shuffle(chars)
            password = "".join(chars)
            if password in self.password_history:
                continue
            if self._fast_score(password, len(alphabet)) < min_score:
                continue
            self._add_to_history(password)
            return password
        raise RuntimeError("Could not generate a password matching the requested constraints")

    def analyze_strength(self, password: str, user_inputs: list[str] | None = None):
        user_inputs = user_inputs or []
        if zxcvbn is not None:
            try:
                result = zxcvbn(password, user_inputs=user_inputs)
                feedback = result.get("feedback") or {}
                return int(result.get("score", 0)), {
                    "warning": feedback.get("warning", ""),
                    "suggestions": list(feedback.get("suggestions", [])),
                    "crack_times_seconds": result.get("crack_times_seconds", {}),
                    "guesses": result.get("guesses", 0),
                }
            except Exception:
                pass
        categories = sum((
            any(ch.isupper() for ch in password),
            any(ch.islower() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() for ch in password),
        ))
        alphabet_size = 26 * (categories >= 1) + 26 * (categories >= 2) + 10 * (categories >= 3) + len(self.SYMBOLS) * (categories >= 4)
        score = self._fast_score(password, max(2, alphabet_size))
        return score, {
            "warning": "" if score >= 3 else "Password could be stronger.",
            "suggestions": [] if score >= 3 else ["Use a longer password with several character types."],
            "crack_times_seconds": {},
            "guesses": 0,
        }

    def is_strong_enough(self, password: str, min_score: int = 3, user_inputs: list[str] | None = None):
        score, feedback = self.analyze_strength(password, user_inputs)
        return score >= min_score, {
            "score": score,
            "is_strong": score >= min_score,
            "feedback": feedback,
            "required_score": min_score,
        }

    @staticmethod
    def get_strength_label(score: int) -> str:
        labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
        return labels[max(0, min(4, int(score)))]

    @staticmethod
    def get_strength_color(score: int) -> str:
        colors = ["#d32f2f", "#f44336", "#ff9800", "#4caf50", "#2e7d32"]
        return colors[max(0, min(4, int(score)))]

    def _add_to_history(self, password: str) -> None:
        self.password_history.append(password)
        if len(self.password_history) > self.max_history:
            del self.password_history[:-self.max_history]

    def is_duplicate(self, password: str) -> bool:
        return password in self.password_history

    def get_configuration_options(self) -> dict[str, Any]:
        return {
            "min_length": 8,
            "max_length": 64,
            "default_length": 16,
            "supports_uppercase": True,
            "supports_lowercase": True,
            "supports_digits": True,
            "supports_symbols": True,
            "supports_exclude_ambiguous": True,
            "min_score_required": 3,
            "max_score": 4,
        }

    def suggest_improvements(self, password: str, user_inputs: list[str] | None = None) -> list[str]:
        _, feedback = self.analyze_strength(password, user_inputs)
        return list(feedback.get("suggestions", []))

    def batch_analyze(self, passwords: list[str]) -> list[dict[str, Any]]:
        result = []
        for password in passwords:
            score, feedback = self.analyze_strength(password)
            result.append({
                "password": password[:4] + "..." if len(password) > 8 else password,
                "score": score,
                "warning": feedback.get("warning", ""),
                "crack_time": feedback.get("crack_times_seconds", {}).get("online_throttling_100_per_hour", 0),
            })
        return result

    def generate_with_constraints(
        self,
        length: int = 16,
        must_contain: list[str] | None = None,
        must_not_contain: list[str] | None = None,
        min_score: int = 3,
    ) -> str:
        must_contain = must_contain or []
        must_not_contain = must_not_contain or []
        for _ in range(256):
            password = self.generate(length=length, min_score=min_score)
            if all(value in password for value in must_contain) and not any(value in password for value in must_not_contain):
                return password
        raise RuntimeError("Could not satisfy password constraints")

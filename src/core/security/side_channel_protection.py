from __future__ import annotations

import hashlib
import hmac
import secrets
import time


class SideChannelProtection:
    @staticmethod
    def constant_time_compare(left: bytes | str, right: bytes | str) -> bool:
        if isinstance(left, str):
            left = left.encode("utf-8")
        if isinstance(right, str):
            right = right.encode("utf-8")
        return hmac.compare_digest(left, right)

    @staticmethod
    def compare_bytes(left: bytes, right: bytes) -> bool:
        return hmac.compare_digest(left, right)

    @staticmethod
    def compare_text(left: str, right: str) -> bool:
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))

    @staticmethod
    def constant_time_digest_compare(left: bytes | str, right: bytes | str) -> bool:
        if isinstance(left, str):
            left = left.encode("utf-8")
        if isinstance(right, str):
            right = right.encode("utf-8")
        return hmac.compare_digest(hashlib.sha256(left).digest(), hashlib.sha256(right).digest())

    @staticmethod
    def random_delay(enabled: bool = False, maximum_ms: float = 2.0) -> None:
        if not enabled:
            return
        upper = max(0, int(float(maximum_ms) * 1000))
        if upper:
            time.sleep(secrets.randbelow(upper + 1) / 1_000_000)

    @classmethod
    def verify_token(cls, candidate: str, expected: str) -> bool:
        return cls.constant_time_digest_compare(candidate, expected)

import time
import statistics
from src.core.crypto.key_derivation import KeyDerivation
from src.core.crypto.authentication import AuthenticationService


class TestTimingAttackResistance:

    def setup_method(self):
        self.key_derivation = KeyDerivation()
        self.auth_service = AuthenticationService(self.key_derivation)
        self.test_password = "Cr7pto-Lab!2026"

    def test_password_verification_timing_consistency(self):
        auth_hash, _ = self.key_derivation.create_auth_hash(self.test_password)

        correct_times = []
        incorrect_times = []

        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password(self.test_password, auth_hash)
            correct_times.append(time.perf_counter() - start)

        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password("wrong_password", auth_hash)
            incorrect_times.append(time.perf_counter() - start)

        avg_correct = statistics.mean(correct_times)
        avg_incorrect = statistics.mean(incorrect_times)
        time_ratio = max(avg_correct, avg_incorrect) / min(avg_correct, avg_incorrect)

        assert time_ratio < 2.0

    def test_verify_with_varying_password_lengths(self):
        auth_hash, _ = self.key_derivation.create_auth_hash(self.test_password)

        passwords = [
            "a",
            "ab",
            "abc",
            "abcd",
            "abcde",
            "abcdef",
            "abcdefg",
            "abcdefgh",
            "abcdefghi",
            "abcdefghij"
        ]

        times = []
        for password in passwords:
            samples = []
            for _ in range(3):
                start = time.perf_counter()
                self.key_derivation.verify_password(password, auth_hash)
                samples.append(time.perf_counter() - start)
            times.append(statistics.median(samples))

        max_time = max(times)
        min_time = min(times)

        assert max_time / min_time < 2.0

    def test_verify_with_similar_passwords(self):
        auth_hash, _ = self.key_derivation.create_auth_hash(self.test_password)

        similar_passwords = [
            "Cr7pto-Lab!2026",
            "Cr7pto-Lab@2026",
            "Cr7pto-Lab!2027",
            "Cr7pto-Lab!2025",
            "Cr7pto-Lab2026",
            "cr7pto-lab!2026",
            "Cr7pto-Lab!2026!",
            "Cr7pto-Lab!2026a"
        ]

        times = []
        for pwd in similar_passwords:
            samples = []
            for _ in range(3):
                start = time.perf_counter()
                self.key_derivation.verify_password(pwd, auth_hash)
                samples.append(time.perf_counter() - start)
            times.append(statistics.median(samples))

        max_time = max(times)
        min_time = min(times)

        assert max_time / min_time < 2.0

    def test_verify_with_empty_string(self):
        auth_hash, _ = self.key_derivation.create_auth_hash(self.test_password)

        empty_times = []

        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password("", auth_hash)
            empty_times.append(time.perf_counter() - start)

        correct_times = []

        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password(self.test_password, auth_hash)
            correct_times.append(time.perf_counter() - start)

        avg_empty = statistics.mean(empty_times)
        avg_correct = statistics.mean(correct_times)

        assert max(avg_empty, avg_correct) / min(avg_empty, avg_correct) < 2.0

    def test_verify_with_nonexistent_hash(self):
        nonexistent_hash = "$argon2id$v=19$m=65536,t=3,p=4$nonexistentsalt$nonexistenthash"

        times = []

        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password(self.test_password, nonexistent_hash)
            times.append(time.perf_counter() - start)

        avg_time = statistics.mean(times)

        correct_hash, _ = self.key_derivation.create_auth_hash(self.test_password)
        correct_times = []
        for _ in range(8):
            start = time.perf_counter()
            self.key_derivation.verify_password(self.test_password, correct_hash)
            correct_times.append(time.perf_counter() - start)
        correct_time = statistics.mean(correct_times)

        assert max(avg_time, correct_time) / min(avg_time, correct_time) < 2.0

    def test_authentication_backoff_timing(self):
        stored_hash, _ = self.key_derivation.create_auth_hash(self.test_password)

        valid, _ = self.auth_service.verify_master_password("wrong", stored_hash)
        assert valid is False
        assert 0 < self.auth_service.remaining_delay() <= 1
        blocked, _ = self.auth_service.verify_master_password("wrong", stored_hash)
        assert blocked is False
        assert self.auth_service.session_info()["failed_attempts"] == 1

    def test_compare_digest_used(self):
        import inspect
        from src.core.crypto.key_derivation import KeyDerivation

        source = inspect.getsource(KeyDerivation.verify_password)

        assert "secrets.compare_digest" in source

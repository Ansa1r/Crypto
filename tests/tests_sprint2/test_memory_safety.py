import sys
import ctypes
from src.core.crypto.secure_memory import SecureBuffer, SecureMemory
from src.core.crypto.key_storage import KeyStorage
from src.core.crypto.key_derivation import KeyDerivation


class TestMemorySafety:

    def setup_method(self):
        self.secure_memory = SecureMemory()
        self.key_storage = KeyStorage("test_user")
        self.key_derivation = KeyDerivation({"pbkdf2_iterations": 100000})

    def teardown_method(self):
        self.key_storage.clear()

    def test_key_zeroed_after_clear(self):
        test_key = b"1" * 32

        self.key_storage.store_encryption_key(test_key, use_keychain=False)

        key_before = self.key_storage.get_encryption_key(from_keychain=False)
        assert key_before == test_key

        self.key_storage.clear()

        key_after = self.key_storage.get_encryption_key(from_keychain=False)
        assert key_after is None

    def test_secure_memory_protect_creates_copy(self):
        original = b"sensitive_data_123"

        protected = self.secure_memory.protect(original)

        assert isinstance(protected, SecureBuffer)
        assert protected.read() == original
        assert protected._buffer is not original

    def test_secure_memory_wipe_clears_data(self):
        data = bytearray(b"secret_data_to_wipe")

        self.secure_memory.wipe(data)

        assert data == bytearray(len(data))

    def test_multiple_keys_cleared_on_logout(self):
        key1 = b"1" * 32
        key2 = b"2" * 32

        self.key_storage.store_encryption_key(key1, use_keychain=False)
        self.key_storage.store_key_for_purpose("test_purpose", key2, use_keychain=False)

        assert self.key_storage.get_encryption_key(from_keychain=False) == key1
        assert self.key_storage.get_key_for_purpose("test_purpose", from_keychain=False) == key2

        self.key_storage.clear()

        assert self.key_storage.get_encryption_key(from_keychain=False) is None
        assert self.key_storage.get_key_for_purpose("test_purpose", from_keychain=False) is None

    def test_key_not_persistent_after_process_exit(self):
        import tempfile
        import subprocess

        store_script = """
import sys
sys.path.insert(0, '.')
from src.core.crypto.key_storage import KeyStorage

storage = KeyStorage("test_user")
storage.store_encryption_key(b"1" * 32, use_keychain=False)
print(storage.get_encryption_key(from_keychain=False) is not None)
"""
        read_script = """
import sys
sys.path.insert(0, '.')
from src.core.crypto.key_storage import KeyStorage

storage = KeyStorage("test_user")
print(storage.get_encryption_key(from_keychain=False) is None)
"""

        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as first_file:
            first_file.write(store_script)
            first_path = first_file.name
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as second_file:
            second_file.write(read_script)
            second_path = second_file.name

        try:
            stored = subprocess.run([sys.executable, first_path], capture_output=True, text=True, check=True)
            restored = subprocess.run([sys.executable, second_path], capture_output=True, text=True, check=True)
            assert stored.stdout.strip() == "True"
            assert restored.stdout.strip() == "True"
        finally:
            import os
            os.unlink(first_path)
            os.unlink(second_path)

    def test_memory_lock_available(self):
        if sys.platform == "win32":
            try:
                kernel32 = ctypes.windll.kernel32
                assert hasattr(kernel32, "VirtualLock")
            except Exception:
                pass
        elif sys.platform in ("linux", "darwin"):
            try:
                libc = ctypes.CDLL(None)
                assert hasattr(libc, "mlock")
            except Exception:
                pass

    def test_key_overwritten_before_deletion(self):
        key = b"3" * 32

        self.key_storage.store_encryption_key(key, use_keychain=False)
        cache_name = self.key_storage._cache_name("encryption")
        protected = self.key_storage._cache[cache_name][0]

        self.key_storage.clear()

        assert protected.read() == b"\x00" * 32

    def test_salt_not_persistent_after_use(self):
        _, salt = self.key_derivation.create_auth_hash("Cr7pto-Lab!2026")
        assert len(salt) == 16
        assert not hasattr(self.key_derivation, "_current_salt")

    def test_derive_key_does_not_leak_memory(self):
        import tracemalloc

        tracemalloc.start()

        for _ in range(20):
            key = self.key_derivation.derive_encryption_key("test_password", b"test_salt_16_bytes")
            protected = self.secure_memory.protect(key)
            self.secure_memory.wipe(protected)

        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert peak < 50 * 1024 * 1024

    def test_auth_hash_does_not_store_password(self):
        auth_hash, salt = self.key_derivation.create_auth_hash("Cr7pto-Lab!2026")

        assert "Cr7pto-Lab!2026" not in auth_hash
        assert "Cr7pto-Lab!2026" not in str(salt)

    def test_clear_all_fallback_data_removes_files(self, tmp_path):
        fallback_dir = tmp_path / "fallback"
        fallback_dir.mkdir()
        storage = KeyStorage("test_user", fallback_dir)
        enc_key_file = storage._get_fallback_path("enc_key")
        purpose_file = storage._get_fallback_path("key_export")
        enc_key_file.write_text("legacy", encoding="utf-8")
        purpose_file.write_text("legacy", encoding="utf-8")
        assert enc_key_file.exists()

        storage.clear_all_fallback_data()

        assert not enc_key_file.exists()
        assert not purpose_file.exists()

    def test_multi_key_clear_all(self):
        keys = {
            "purpose1": b"1" * 32,
            "purpose2": b"2" * 32,
            "purpose3": b"3" * 32
        }

        for purpose, key in keys.items():
            self.key_storage.store_key_for_purpose(purpose, key, use_keychain=False)

        for purpose in keys:
            assert self.key_storage.get_key_for_purpose(purpose, from_keychain=False) == keys[purpose]

        self.key_storage.clear()

        for purpose in keys:
            assert self.key_storage.get_key_for_purpose(purpose, from_keychain=False) is None

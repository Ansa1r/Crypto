import pytest
from src.core.crypto.aes_gcm import AES256GCMEncryptionService
from src.core.vault.password_generator import PasswordGenerator


class StaticKeyManager:
    def __init__(self, key):
        self.key = key

    def get_encryption_key(self):
        return self.key

def test_aes_gcm_roundtrip():
    service = AES256GCMEncryptionService(StaticKeyManager(b"1" * 32))
    plaintext = b"Hello, CryptoSafe!"

    ciphertext = service.encrypt(plaintext)
    decrypted = service.decrypt(ciphertext)

    assert decrypted == plaintext
    assert decrypted != ciphertext

def test_aes_gcm_different_keys():
    service1 = AES256GCMEncryptionService(StaticKeyManager(b"1" * 32))
    service2 = AES256GCMEncryptionService(StaticKeyManager(b"2" * 32))

    data = b'Secret message'
    enc1 = service1.encrypt(data)
    enc2 = service2.encrypt(data)

    assert enc1 != enc2

    dec1 = service1.decrypt(enc1)
    assert dec1 == data

    with pytest.raises(ValueError):
        service2.decrypt(enc1)


def test_password_generator_uses_ascii_only():
    generator = PasswordGenerator()
    passwords = [generator.generate(min_score=0) for _ in range(20)]
    assert all(password.isascii() for password in passwords)
    assert generator.get_configuration_options()["character_set"] == "ascii"

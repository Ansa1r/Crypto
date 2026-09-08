import pytest
from pathlib import Path
import tempfile
import shutil
from src.database.db import close_pool, init_db, set_master_password
from src.core.session import session_keys
from src.core.crypto.key_derivation import KeyDerivation
from src.core.crypto.parameter_validator import ParameterValidator
from src.core.crypto.password_validator import PasswordValidator


@pytest.fixture(scope="function")
def test_db():
    temp_dir = tempfile.mkdtemp()
    test_path = Path(temp_dir) / "test_cryptosafe.db"

    try:
        init_db(test_path)
        set_master_password("Cr7pto-Vault!2026", test_path)
        yield test_path
    finally:
        session_keys.clear(test_path)
        close_pool(test_path)
        if test_path.exists():
            test_path.unlink()
        shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.fixture
def key_derivation():
    return KeyDerivation()


@pytest.fixture
def parameter_validator():
    return ParameterValidator()


@pytest.fixture
def password_validator():
    return PasswordValidator()


@pytest.fixture
def test_password():
    return "Cr7pto-Lab!2026"


@pytest.fixture
def weak_password():
    return "weak"


@pytest.fixture
def strong_password():
    return "Cr7pto-Vault!2026-With-Length"


@pytest.fixture
def common_password():
    return "password123"


@pytest.fixture
def sample_argon2_params():
    return {
        'time_cost': 3,
        'memory_cost': 65536,
        'parallelism': 4
    }

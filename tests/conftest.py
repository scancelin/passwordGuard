import pytest

from pwguard.crypto import TEST_KDF


@pytest.fixture
def fast_kdf():
    """Cheap Argon2 parameters so vault tests take milliseconds, not seconds."""
    return TEST_KDF

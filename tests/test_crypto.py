"""Milestone 4a."""

import pytest

from pwguard import crypto


def test_salt_is_random_and_right_size():
    a, b = crypto.new_salt(), crypto.new_salt()
    assert len(a) == crypto.SALT_LEN and a != b


def test_key_derivation_is_deterministic(fast_kdf):
    salt = b"\x00" * 16
    k1 = crypto.derive_key("correct horse", salt, fast_kdf)
    assert len(k1) == crypto.KEY_LEN
    assert k1 == crypto.derive_key("correct horse", salt, fast_kdf)
    assert k1 != crypto.derive_key("correct horsf", salt, fast_kdf)
    assert k1 != crypto.derive_key("correct horse", b"\x01" * 16, fast_kdf)


def test_round_trip():
    key = b"k" * 32
    nonce, ct = crypto.encrypt(key, b"secret data", b"header")
    assert b"secret data" not in ct
    assert crypto.decrypt(key, nonce, ct, b"header") == b"secret data"


def test_fresh_nonce_every_time():
    key = b"k" * 32
    n1, c1 = crypto.encrypt(key, b"same", b"")
    n2, c2 = crypto.encrypt(key, b"same", b"")
    assert len(n1) == crypto.NONCE_LEN
    assert n1 != n2 and c1 != c2


def test_wrong_key_fails():
    nonce, ct = crypto.encrypt(b"k" * 32, b"data", b"")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(b"x" * 32, nonce, ct, b"")


def test_tampered_ciphertext_fails():
    key = b"k" * 32
    nonce, ct = crypto.encrypt(key, b"data", b"")
    flipped = bytes([ct[0] ^ 1]) + ct[1:]
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, flipped, b"")


def test_tampered_aad_fails():
    key = b"k" * 32
    nonce, ct = crypto.encrypt(key, b"data", b"memory_cost=65536")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, ct, b"memory_cost=8")

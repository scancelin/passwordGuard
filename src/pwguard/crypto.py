"""Key derivation and authenticated encryption for the vault. Milestone 4.

Primitives (all available in the `cryptography` package, >= 44):
  * Argon2id  cryptography.hazmat.primitives.kdf.argon2.Argon2id
      Turns the master password + a random salt into a 32-byte key. It is
      deliberately slow and memory-hard, so guessing master passwords from a
      stolen vault file is expensive.
  * AES-256-GCM  cryptography.hazmat.primitives.ciphers.aead.AESGCM
      Encrypts AND authenticates. Any change to the ciphertext (or to the
      associated data, AAD) makes decryption fail instead of returning garbage.

Rules you must not break:
  * New random salt per vault (16 bytes), new random nonce (12 bytes) on EVERY
    encryption. Reusing a nonce with the same key breaks GCM completely.
  * Use os.urandom / secrets for randomness.
  * Never roll your own crypto: only glue these primitives together.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32


class DecryptionError(Exception):
    """Wrong master password, or the vault file was tampered with.

    Don't tell the user which one: GCM can't distinguish them, and you
    shouldn't try.
    """


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters. Stored in the vault header so they can be raised later.

    Defaults follow the OWASP Password Storage Cheat Sheet's Argon2id guidance
    (check the current recommendation and cite it in the threat model).
    """

    memory_cost: int = 64 * 1024   # KiB (= 64 MiB)
    iterations: int = 3
    lanes: int = 4

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "KdfParams":
        return cls(**d)


# Cheap parameters so tests run fast. NEVER use these for a real vault.
TEST_KDF = KdfParams(memory_cost=8 * 1024, iterations=1, lanes=1)


def new_salt() -> bytes:
    # TODO(milestone 4)
    raise NotImplementedError


def derive_key(master_password: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a KEY_LEN-byte key from the master password with Argon2id."""
    # TODO(milestone 4)
    raise NotImplementedError


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM. Return (nonce, ciphertext). Fresh nonce each call."""
    # TODO(milestone 4)
    raise NotImplementedError


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt with AES-256-GCM. Raise DecryptionError on any failure.

    Hint: AESGCM.decrypt raises cryptography.exceptions.InvalidTag.
    """
    # TODO(milestone 4)
    raise NotImplementedError

"""The encrypted local vault. Milestone 4.

File format (JSON, so it's easy to inspect; nothing secret is readable):

    {
      "format": "pwguard-vault",
      "version": 1,
      "kdf": {"name": "argon2id", "salt": "<base64>", "memory_cost": ..., "iterations": ..., "lanes": ...},
      "nonce": "<base64>",
      "ciphertext": "<base64>"        # AES-GCM of the JSON list of entries
    }

Everything except "nonce" and "ciphertext" is the HEADER. Pass the header,
serialized canonically (json.dumps(header, sort_keys=True, separators=(",", ":"))),
as the AAD when encrypting. Then an attacker can't, for example, lower the KDF
cost in the file without decryption failing. Think about why that matters and
write it in the threat model.

The whole entry list is encrypted as one blob: entry names and URLs are
secret too (they reveal which services you use).

Saving must be atomic: write to a temp file in the same directory, fsync, then
os.replace() it over the old file. Otherwise a crash mid-write destroys the
vault. Create the file with permissions 0o600.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .crypto import KdfParams

FORMAT = "pwguard-vault"
VERSION = 1


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Entry:
    """One stored credential. Provided."""

    name: str
    password: str
    username: str = ""
    url: str = ""
    notes: str = ""
    rotate_days: int | None = 90          # None = never remind me
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: str = field(default_factory=lambda: utcnow().isoformat())
    changed: str = field(default_factory=lambda: utcnow().isoformat())   # last password change
    history: list[dict] = field(default_factory=list)  # [{"password": ..., "retired": iso}]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Entry":
        return cls(**d)


class VaultExistsError(FileExistsError):
    pass


class Vault:
    """An unlocked vault held in memory.

    Typical use:
        v = Vault.create(path, "master pw")      # new file
        v = Vault.open(path, "master pw")        # existing file
        v.add(Entry(name="github", password="..."))
        v.save()
    """

    def __init__(self, path: Path, key: bytes, salt: bytes, kdf: KdfParams, entries: list[Entry]):
        self.path = Path(path)
        self._key = key
        self._salt = salt
        self.kdf = kdf
        self.entries = entries

    # ---- lifecycle ---------------------------------------------------------

    @classmethod
    def create(cls, path: Path, master_password: str, kdf: KdfParams = KdfParams()) -> "Vault":
        """Create and save a new empty vault. Raise VaultExistsError if the file exists."""
        # TODO(milestone 4): new salt -> derive key -> Vault(...) -> save()
        raise NotImplementedError

    @classmethod
    def open(cls, path: Path, master_password: str) -> "Vault":
        """Read the file, derive the key from the stored KDF params, decrypt the entries.

        Raise crypto.DecryptionError on a wrong password or a tampered file.
        Check "format" and "version" and fail clearly on anything unknown.
        """
        # TODO(milestone 4)
        raise NotImplementedError

    def save(self) -> None:
        """Encrypt the entries and write the file atomically (see module docstring)."""
        # TODO(milestone 4)
        raise NotImplementedError

    def change_master_password(self, new_master_password: str) -> None:
        """Re-key the vault: new salt, new key, then save()."""
        # TODO(milestone 4)
        raise NotImplementedError

    # ---- entries -----------------------------------------------------------

    def add(self, entry: Entry) -> Entry:
        """Add an entry. Raise ValueError if an entry with the same name exists."""
        # TODO(milestone 4)
        raise NotImplementedError

    def get(self, name: str) -> Entry:
        """Return the entry with this name (case-insensitive). Raise KeyError if missing."""
        # TODO(milestone 4)
        raise NotImplementedError

    def remove(self, name: str) -> None:
        # TODO(milestone 4)
        raise NotImplementedError

    def names(self) -> list[str]:
        return sorted(e.name for e in self.entries)

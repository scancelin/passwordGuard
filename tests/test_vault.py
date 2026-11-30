"""Milestone 4b."""

import json
import os
import stat

import pytest

from pwguard.crypto import DecryptionError
from pwguard.vault import Entry, Vault, VaultExistsError

MASTER = "a long and unguessable master passphrase"


@pytest.fixture
def path(tmp_path):
    return tmp_path / "test.vault"


def test_create_then_open_round_trip(path, fast_kdf):
    v = Vault.create(path, MASTER, kdf=fast_kdf)
    v.add(Entry(name="github", username="sam", password="hunter2-but-longer"))
    v.save()

    again = Vault.open(path, MASTER)
    e = again.get("github")
    assert e.username == "sam" and e.password == "hunter2-but-longer"


def test_nothing_secret_is_readable_in_the_file(path, fast_kdf):
    v = Vault.create(path, MASTER, kdf=fast_kdf)
    v.add(Entry(name="mybank", url="https://bank.example", password="Sup3rS3cret!"))
    v.save()
    raw = path.read_text()
    for secret in ("mybank", "bank.example", "Sup3rS3cret!", MASTER):
        assert secret not in raw
    doc = json.loads(raw)
    assert doc["format"] == "pwguard-vault" and doc["kdf"]["name"] == "argon2id"


def test_wrong_master_password(path, fast_kdf):
    Vault.create(path, MASTER, kdf=fast_kdf)
    with pytest.raises(DecryptionError):
        Vault.open(path, "wrong")


def test_tampering_with_kdf_params_is_detected(path, fast_kdf):
    """The header is authenticated as AAD, so editing it breaks decryption."""
    Vault.create(path, MASTER, kdf=fast_kdf)
    doc = json.loads(path.read_text())
    doc["kdf"]["iterations"] += 1
    path.write_text(json.dumps(doc))
    with pytest.raises(DecryptionError):
        Vault.open(path, MASTER)


def test_refuses_to_overwrite(path, fast_kdf):
    Vault.create(path, MASTER, kdf=fast_kdf)
    with pytest.raises(VaultExistsError):
        Vault.create(path, MASTER, kdf=fast_kdf)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_file_is_private(path, fast_kdf):
    Vault.create(path, MASTER, kdf=fast_kdf)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_change_master_password(path, fast_kdf):
    v = Vault.create(path, MASTER, kdf=fast_kdf)
    v.add(Entry(name="x", password="p"))
    v.change_master_password("a different long passphrase")
    with pytest.raises(DecryptionError):
        Vault.open(path, MASTER)
    assert Vault.open(path, "a different long passphrase").get("x").password == "p"


def test_entries(path, fast_kdf):
    v = Vault.create(path, MASTER, kdf=fast_kdf)
    v.add(Entry(name="GitHub", password="p"))
    assert v.get("github").name == "GitHub"
    with pytest.raises(ValueError):
        v.add(Entry(name="github", password="q"))
    v.remove("github")
    with pytest.raises(KeyError):
        v.get("github")


def test_no_temp_files_left_behind(path, fast_kdf):
    v = Vault.create(path, MASTER, kdf=fast_kdf)
    v.save()
    assert [p.name for p in path.parent.iterdir()] == [path.name]

"""Milestone 5."""

from datetime import datetime, timedelta, timezone

import pytest

from pwguard import hibp
from pwguard.rotation import audit, is_due, rotate
from pwguard.vault import Entry, Vault

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
STRONG = "vQ7#pL2!zR9$wK4&mT6^"


def entry(days_old, rotate_days=90, password=STRONG, name="site"):
    return Entry(name=name, password=password, rotate_days=rotate_days,
                 changed=(NOW - timedelta(days=days_old)).isoformat())


def test_is_due():
    assert not is_due(entry(10), NOW)
    assert is_due(entry(90), NOW)
    assert is_due(entry(400), NOW)
    assert not is_due(entry(400, rotate_days=None), NOW)


def test_rotate_keeps_history():
    e = entry(100, password="old-password-1")
    rotate(e, "new-password-2", NOW)
    assert e.password == "new-password-2"
    assert e.history[-1]["password"] == "old-password-1"
    assert e.changed == NOW.isoformat()
    assert not is_due(e, NOW)


def test_rotate_refuses_reuse():
    e = entry(100, password="one")
    rotate(e, "two", NOW)
    with pytest.raises(ValueError):
        rotate(e, "two", NOW)
    with pytest.raises(ValueError):
        rotate(e, "one", NOW)


@pytest.fixture
def vault(tmp_path, fast_kdf):
    v = Vault.create(tmp_path / "v.vault", "master passphrase here", kdf=fast_kdf)
    v.add(entry(5, name="fresh"))
    v.add(entry(200, name="stale", password="xT9!kQ2#mW7$pL4&zR8^"))
    v.add(entry(5, name="weak", password="Summer2024!"))
    v.add(entry(5, name="reused-a", password="bN3$hJ8!cV5#xZ1&qW6^"))
    v.add(entry(5, name="reused-b", password="bN3$hJ8!cV5#xZ1&qW6^"))
    return v


def flagged(findings):
    return {f.entry_name for f in findings}


def test_audit_offline(vault):
    assert flagged(audit(vault, NOW)) == {"stale", "weak", "reused-a", "reused-b"}


def test_audit_flags_breached(vault):
    breached_prefix, breached_suffix = hibp.split_hash(STRONG)  # pretend 'fresh' leaked

    def fake(prefix):
        return f"{breached_suffix}:42" if prefix == breached_prefix else ""

    findings = audit(vault, NOW, fetch=fake)
    assert "fresh" in flagged(findings)
    reasons = next(f for f in findings if f.entry_name == "fresh").reasons
    assert any("breach" in r for r in reasons)

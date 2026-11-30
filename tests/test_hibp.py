"""Milestone 1. Run: pytest tests/test_hibp.py

None of these tests touch the network: they pass a fake fetcher instead.
"""

import pytest

from pwguard import hibp

# SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
PW = "password"
PREFIX = "5BAA6"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"


def fake_response(include_ours: bool, count: int = 3861493) -> str:
    lines = ["0018A45C4D1DEF81644B54AB7F969B88D65:10", "00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0"]
    if include_ours:
        lines.append(f"{SUFFIX}:{count}")
    lines.append("011053FD0102E94D6AE2F8B83D76FAF94F6:1")
    return "\r\n".join(lines) + "\r\n"


def test_sha1_is_uppercase_hex():
    assert hibp.sha1_hex(PW) == PREFIX + SUFFIX


def test_split_hash():
    assert hibp.split_hash(PW) == (PREFIX, SUFFIX)


def test_only_the_prefix_is_sent():
    sent = []

    def spy(prefix):
        sent.append(prefix)
        return fake_response(include_ours=False)

    hibp.pwned_count(PW, fetch=spy)
    assert sent == [PREFIX]  # never the full hash, never the password


def test_breached_password_count():
    assert hibp.pwned_count(PW, fetch=lambda p: fake_response(True)) == 3861493


def test_unbreached_password_is_zero():
    assert hibp.pwned_count(PW, fetch=lambda p: fake_response(False)) == 0


def test_padding_entries_count_as_not_found():
    assert hibp.pwned_count(PW, fetch=lambda p: fake_response(True, count=0)) == 0


def test_parse_range_handles_lowercase_and_blank_lines():
    assert hibp.parse_range("abc:2\n\nDEF:5\n") == {"ABC": 2, "DEF": 5}


def test_parse_range_rejects_garbage():
    with pytest.raises(hibp.HIBPError):
        hibp.parse_range("<html>not what we expected</html>")


@pytest.mark.parametrize("bad", ["5BAA", "5BAA61", "5baa6", "ZZZZZ", PREFIX + SUFFIX])
def test_http_fetch_refuses_bad_prefixes(bad):
    with pytest.raises(ValueError):
        hibp.http_fetch(bad)


def test_caching_fetcher_calls_once_per_prefix():
    calls = []

    def counting(prefix):
        calls.append(prefix)
        return "X:1"

    f = hibp.CachingFetcher(counting)
    assert f("AAAAA") == "X:1"
    f("AAAAA")
    f("BBBBB")
    assert calls == ["AAAAA", "BBBBB"]


@pytest.mark.network
def test_live_api_knows_password():
    """Optional real call. Run with: pytest -m network"""
    assert hibp.pwned_count("password") > 1_000_000

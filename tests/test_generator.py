"""Milestone 3."""

import string

import pytest

from pwguard.generator import AMBIGUOUS, SYMBOLS, generate


def test_default_length_and_classes():
    pw = generate()
    assert len(pw) == 20
    assert any(c in string.ascii_lowercase for c in pw)
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.digits for c in pw)
    assert any(c in SYMBOLS for c in pw)


def test_every_password_has_all_classes_even_when_short():
    for _ in range(500):
        pw = generate(length=4)
        assert len(set(pw) & set(string.ascii_lowercase)) >= 1
        assert len(set(pw) & set(string.ascii_uppercase)) >= 1
        assert len(set(pw) & set(string.digits)) >= 1
        assert len(set(pw) & set(SYMBOLS)) >= 1


def test_no_symbols():
    assert not any(c in SYMBOLS for c in generate(length=64, symbols=False))


def test_avoid_ambiguous():
    for _ in range(50):
        assert not set(generate(length=64, avoid_ambiguous=True)) & AMBIGUOUS


def test_passwords_differ():
    assert len({generate() for _ in range(100)}) == 100


def test_invalid_options():
    with pytest.raises(ValueError):
        generate(lower=False, upper=False, digits=False, symbols=False)
    with pytest.raises(ValueError):
        generate(length=3)  # 4 classes enabled


def test_no_position_bias():
    """The first character shouldn't always be the same class."""
    firsts = {generate(length=8)[0] in string.ascii_lowercase for _ in range(200)}
    assert firsts == {True, False}

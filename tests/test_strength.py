"""Milestone 2. These pin down behaviour, not exact numbers, so you are free to
tune the penalties."""

import pytest

from pwguard.strength import charset_size, estimate, find_sequences, score_for


def test_charset_size():
    assert charset_size("") == 0
    assert charset_size("abc") == 26
    assert charset_size("abcABC") == 52
    assert charset_size("abcABC123") == 62
    assert charset_size("aA1!") == 95


@pytest.mark.parametrize("pw, seq", [("xxabcdxx", "abcd"), ("pw4321", "4321"), ("QWERTY", "qwer")])
def test_find_sequences(pw, seq):
    assert seq in find_sequences(pw)


def test_no_false_sequences():
    assert find_sequences("k9#Tm2vQ") == []


@pytest.mark.parametrize("pw", ["password", "P@ssw0rd", "123456", "qwerty", "aaaaaaaa"])
def test_obviously_weak_passwords_score_low(pw):
    assert estimate(pw).score <= 1


def test_common_password_gets_a_warning():
    assert estimate("password").warnings


def test_long_random_password_scores_high():
    report = estimate("vQ7#pL2!zR9$wK4&mT6^")
    assert report.score == 4
    assert report.warnings == []


def test_penalties_reduce_entropy():
    report = estimate("Summer2024!")
    assert report.entropy < report.raw_entropy
    assert report.warnings


def test_longer_is_stronger():
    assert estimate("k9#Tm2vQ").entropy < estimate("k9#Tm2vQx8$Lw3pZ").entropy


def test_score_thresholds():
    assert [score_for(b) for b in (0, 30, 50, 70, 100)] == [0, 1, 2, 3, 4]

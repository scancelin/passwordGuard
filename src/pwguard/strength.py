"""Offline password strength estimation. Milestone 2 in the README.

Approach (keep it transparent, so you can explain every number to the user):
  1. Brute-force baseline: entropy = length * log2(charset size), in bits.
  2. Subtract bits for patterns cracking tools try first:
       - common passwords / dictionary words (also after undoing leetspeak: p4ssw0rd)
       - sequences and keyboard walks (abcd, 4321, qwerty, asdf)
       - repeated characters (aaaa)
       - years (1990-2029)
       - very few distinct characters
  3. Map the adjusted entropy to a 0..4 score and attach human warnings.

The breach check (hibp.py) is the real defence against known passwords; this
module only has to catch the obvious cases and give useful feedback.

Stretch goal: compare your scores with the `zxcvbn` package on a sample of
passwords and write up the differences in the README.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Small seed list. Extend it, or load a top-10k list from a file in data/.
COMMON = {
    "password", "123456", "12345678", "qwerty", "abc123", "111111", "letmein",
    "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "sunshine",
    "princess", "master", "shadow", "superman", "trustno1", "secret", "summer",
    "changeme", "welkom", "wachtwoord", "geheim",
}

KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop"]

# Suggested score thresholds in bits. Tune them and justify your choice.
SCORE_THRESHOLDS = [28, 40, 60, 80]  # <28 -> 0, <40 -> 1, <60 -> 2, <80 -> 3, else 4
SCORE_LABELS = ["very weak", "weak", "fair", "strong", "very strong"]


@dataclass
class StrengthReport:
    length: int
    charset_size: int
    raw_entropy: float          # bits, naive brute-force estimate
    entropy: float              # bits, after pattern penalties
    score: int                  # 0..4
    label: str
    warnings: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


def charset_size(password: str) -> int:
    """Size of the alphabet the password appears to draw from.

    Suggested: +26 if any lowercase, +26 if any uppercase, +10 if any digit,
    +33 if any punctuation or space. Decide what to do with non-ASCII characters.
    Return 0 for the empty string.
    """
    # TODO(milestone 2)
    raise NotImplementedError


def find_sequences(password: str, min_len: int = 4) -> list[str]:
    """Return runs of >= min_len chars that follow the alphabet, digits or a
    keyboard row, forwards or backwards (case-insensitive).

    Examples: 'xxabcdxx' -> contains 'abcd';  'pw4321' -> contains '4321';
              'qwerty' -> contains 'qwer'.
    """
    # TODO(milestone 2)
    raise NotImplementedError


def estimate(password: str) -> StrengthReport:
    """Build a StrengthReport for the password. See the module docstring."""
    # TODO(milestone 2)
    raise NotImplementedError


def score_for(entropy_bits: float) -> int:
    """Map entropy in bits to a score 0..4 using SCORE_THRESHOLDS."""
    # TODO(milestone 2)
    raise NotImplementedError


def humanize_seconds(s: float) -> str:
    """Turn a number of seconds into rough text ('about 3 days'). Provided."""
    if s < 1:
        return "instantly"
    units = [("years", 31_557_600), ("days", 86_400), ("hours", 3_600), ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if s >= size:
            v = s / size
            if name == "years" and v >= 1e6:
                return "millions of years or more"
            return f"about {v:,.0f} {name}"
    return "instantly"

"""Secure password generation. Milestone 3 in the README.

Rules:
  * Use the `secrets` module, never `random` (random is predictable: it's a
    Mersenne Twister seeded from a small state).
  * Guarantee at least one character from each enabled class.
  * Don't do that by forcing class characters into fixed positions (e.g. "first
    char is always uppercase"): that biases the output. A simple unbiased way
    is rejection sampling: draw the whole password, and redraw if a class is missing.
"""

from __future__ import annotations

import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{}~"
AMBIGUOUS = set("Il1O0o|`'\"")


def generate(
    length: int = 20,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    """Return a random password of `length` characters.

    Raise ValueError if no class is enabled, or if `length` is smaller than the
    number of enabled classes.
    """
    # TODO(milestone 3)
    raise NotImplementedError


def generate_passphrase(words: int = 6, separator: str = "-", wordlist: list[str] | None = None) -> str:
    """Stretch goal: Diceware-style passphrase, e.g. 'otter-glider-mango-...'.

    Download the EFF large wordlist (7776 words, ~12.9 bits per word) into
    data/ and load it here. How many words do you need for 80 bits?
    """
    # TODO(stretch)
    raise NotImplementedError

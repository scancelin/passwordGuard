"""Have I Been Pwned "Pwned Passwords" check using the k-anonymity range API.

How k-anonymity works here:
  1. SHA-1 hash the password and take the uppercase hex digest (40 chars).
  2. Send ONLY the first 5 chars (the "prefix") to
     GET https://api.pwnedpasswords.com/range/{prefix}
  3. The API answers with every known hash suffix (the remaining 35 chars)
     that starts with that prefix, one per line, as  SUFFIX:COUNT
  4. Look for your own suffix in that list, locally.

The password and its full hash never leave the machine; the server only learns
that you asked about one of the ~800 hashes sharing that prefix.

API docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
Milestone 1 in the README.
"""

from __future__ import annotations

from typing import Callable

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "pwguard-password-checker"
PREFIX_LEN = 5

# A fetcher takes a 5-char prefix and returns the raw response body (str).
# Passing it in (dependency injection) lets tests use a fake instead of the
# network. Keep this design: it is what makes the module testable.
Fetcher = Callable[[str], str]


class HIBPError(RuntimeError):
    """Raised when the range API cannot be reached or returns something unexpected."""


def sha1_hex(password: str) -> str:
    """Return the UPPERCASE hex SHA-1 digest of the UTF-8 encoded password.

    Hint: hashlib.
    """
    # TODO(milestone 1)
    raise NotImplementedError


def split_hash(password: str) -> tuple[str, str]:
    """Return (prefix, suffix): the first PREFIX_LEN chars of the digest, and the rest."""
    # TODO(milestone 1)
    raise NotImplementedError


def http_fetch(prefix: str, timeout: float = 10.0) -> str:
    """Call the range API for `prefix` and return the response body as text.

    Requirements:
      * Validate the prefix (exactly 5 chars, 0-9A-F) before sending anything;
        raise ValueError otherwise. Never let a full hash slip through.
      * Send a User-Agent header (the API rejects requests without one).
      * Send the header  Add-Padding: true  so every response is a similar size
        and a network observer can't guess the prefix from the response length.
        Padding lines have a count of 0.
      * Turn network failures into HIBPError.

    Hint: urllib.request (standard library) is enough; `requests` also works if
    you add it to pyproject.toml.
    """
    # TODO(milestone 1)
    raise NotImplementedError


def parse_range(body: str) -> dict[str, int]:
    """Parse the 'SUFFIX:COUNT' lines of a response into {SUFFIX: count}.

    Skip blank lines, uppercase the suffixes, and raise HIBPError on a malformed line.
    """
    # TODO(milestone 1)
    raise NotImplementedError


def pwned_count(password: str, fetch: Fetcher = http_fetch) -> int:
    """How many times the password appears in known breaches (0 = not found)."""
    # TODO(milestone 1): split_hash -> fetch(prefix) -> parse_range -> look up suffix
    raise NotImplementedError


class CachingFetcher:
    """Wrap a fetcher so each prefix is requested at most once.

    Used by the vault audit (milestone 4): entries that share a prefix should
    cost only one API call.
    """

    def __init__(self, fetch: Fetcher = http_fetch):
        self._fetch = fetch
        # TODO(milestone 4): add a cache

    def __call__(self, prefix: str) -> str:
        # TODO(milestone 4)
        raise NotImplementedError

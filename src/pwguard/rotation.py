"""Rotation schedule and vault audit. Milestone 5.

A note on "automatically switching passwords": a local tool can't change your
password on a website. Each site has its own change-password flow and almost
none offer an API for it. So rotation here means:

  1. The vault knows when each password was last changed and how often you
     want to rotate it (Entry.rotate_days).
  2. `pwguard rotate --due` lists entries that are overdue, OR breached (HIBP),
     OR weak (strength score < 3), generates a new password for each, and keeps
     the old one in the entry's history.
  3. You paste the new password into the site's change-password page.

Stretch goals: a scheduled reminder (cron / systemd timer / Windows Task
Scheduler running `pwguard audit`), or a desktop notification. Another
stretch: research the W3C "well-known URL for changing passwords"
(/.well-known/change-password) and open that page for the user.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .hibp import Fetcher
from .vault import Entry, Vault


@dataclass
class Finding:
    entry_name: str
    reasons: list[str]          # e.g. ["overdue by 12 days", "found in 3,861 breaches", "weak"]


def is_due(entry: Entry, now: datetime) -> bool:
    """True if entry.rotate_days is set and at least that many days passed since entry.changed."""
    # TODO(milestone 5)
    raise NotImplementedError


def rotate(entry: Entry, new_password: str, now: datetime) -> None:
    """Replace the password: push the old one to entry.history with a 'retired'
    timestamp, set the new one, update entry.changed.

    Raise ValueError if new_password equals the current one or any in history.
    """
    # TODO(milestone 5)
    raise NotImplementedError


def audit(vault: Vault, now: datetime, fetch: Fetcher | None = None) -> list[Finding]:
    """Check every entry and return a Finding for each one that needs attention.

    Reasons to flag: overdue (is_due), breached (pwned_count > 0, only when
    `fetch` is given), weak (strength score < 3), and reused (same password as
    another entry). Entries without problems are not returned.

    Hint: wrap `fetch` in hibp.CachingFetcher.
    """
    # TODO(milestone 5)
    raise NotImplementedError

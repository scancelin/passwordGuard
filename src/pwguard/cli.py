"""Command-line interface. The parser is wired up; `check` is a worked example.
Fill in the other commands as you finish each milestone (milestone 6).

Rules for every command:
  * Read passwords with getpass.getpass(), never as command-line arguments
    (arguments end up in shell history and in `ps` output).
  * Don't print a stored password unless the user asked (--show), and consider
    copying to the clipboard instead (stretch: clear it after 20 seconds).
  * Exit codes: 0 = ok, 1 = problem found (breached, weak, due), 2 = error.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__

DEFAULT_VAULT = Path(os.environ.get("PWGUARD_VAULT", Path.home() / ".pwguard.vault"))


def cmd_check(args: argparse.Namespace) -> int:
    """Worked example: works once milestones 1 and 2 are done."""
    from .hibp import HIBPError, pwned_count
    from .strength import estimate

    password = getpass.getpass("Password to check (not echoed): ")
    report = estimate(password)
    print(f"Strength: {report.label} ({report.score}/4, ~{report.entropy:.0f} bits)")
    for w in report.warnings:
        print(f"  ! {w}")
    for s in report.suggestions:
        print(f"  - {s}")

    exit_code = 0 if report.score >= 3 else 1
    if not args.offline:
        try:
            count = pwned_count(password)
        except HIBPError as exc:
            print(f"Breach check failed: {exc}", file=sys.stderr)
            return 2
        if count:
            print(f"BREACHED: seen {count:,} times in known data breaches. Don't use it.")
            exit_code = 1
        else:
            print("Not found in known breaches (only the first 5 hash characters were sent).")
    return exit_code


def cmd_generate(args: argparse.Namespace) -> int:
    # TODO(milestone 6): call generator.generate with the parsed options and print it
    raise NotImplementedError


def cmd_init(args: argparse.Namespace) -> int:
    # TODO(milestone 6): ask for the master password twice, check its strength
    # (refuse score < 3?), then Vault.create
    raise NotImplementedError


def cmd_add(args: argparse.Namespace) -> int:
    # TODO(milestone 6): unlock, ask for the password or --generate one, add, save
    raise NotImplementedError


def cmd_get(args: argparse.Namespace) -> int:
    # TODO(milestone 6)
    raise NotImplementedError


def cmd_list(args: argparse.Namespace) -> int:
    # TODO(milestone 6): names, usernames, and how many days since each change
    raise NotImplementedError


def cmd_audit(args: argparse.Namespace) -> int:
    # TODO(milestone 6): rotation.audit and print the findings
    raise NotImplementedError


def cmd_rotate(args: argparse.Namespace) -> int:
    # TODO(milestone 6): for each due/flagged entry (or the named one), generate,
    # show it, confirm, rotation.rotate, save
    raise NotImplementedError


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pwguard", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"pwguard {__version__}")
    p.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="vault file (env: PWGUARD_VAULT)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("check", help="check a password's strength and whether it was breached")
    s.add_argument("--offline", action="store_true", help="skip the HIBP lookup")
    s.set_defaults(func=cmd_check)

    s = sub.add_parser("generate", help="generate a random password")
    s.add_argument("-n", "--length", type=int, default=20)
    s.add_argument("--no-symbols", action="store_true")
    s.add_argument("--avoid-ambiguous", action="store_true")
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("init", help="create a new vault")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("add", help="add an entry")
    s.add_argument("name")
    s.add_argument("-u", "--username", default="")
    s.add_argument("--url", default="")
    s.add_argument("--generate", action="store_true", help="generate the password instead of typing it")
    s.add_argument("--rotate-days", type=int, default=90)
    s.set_defaults(func=cmd_add)

    s = sub.add_parser("get", help="show one entry")
    s.add_argument("name")
    s.add_argument("--show", action="store_true", help="print the password")
    s.set_defaults(func=cmd_get)

    s = sub.add_parser("list", help="list entries")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("audit", help="find overdue, breached, weak and reused passwords")
    s.add_argument("--offline", action="store_true")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("rotate", help="generate new passwords for flagged entries")
    s.add_argument("name", nargs="?", help="rotate just this entry")
    s.add_argument("--due", action="store_true", help="rotate every overdue entry")
    s.set_defaults(func=cmd_rotate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except NotImplementedError:
        print(f"'{args.command}' isn't implemented yet. See the roadmap in README.md.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 2


if __name__ == "__main__":
    sys.exit(main())

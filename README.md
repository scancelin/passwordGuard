# pwguard

A command-line password toolkit, built step by step:

* **Breach check** against Have I Been Pwned, using k-anonymity so the password never leaves your machine
* **Strength estimate** that explains *why* a password is weak
* **Generator** for secure random passwords
* **Encrypted vault** only you can open (Argon2id + AES-256-GCM)
* **Rotation reminders** that flag overdue, breached, weak and reused passwords and generate replacements

> **Status: skeleton.** The structure, interfaces and tests are in place. The logic is yours to write.
> Every `TODO(milestone N)` in `src/` marks a piece to implement. When `pytest` is green, you're done.

## Getting started

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                       # 57 failing tests describe what to build
pytest tests/test_hibp.py    # work one milestone at a time
pwguard --help
```

## Layout

```
src/pwguard/
  hibp.py        milestone 1  k-anonymity breach lookup
  strength.py    milestone 2  offline strength estimate
  generator.py   milestone 3  secure password generator
  crypto.py      milestone 4  Argon2id key derivation + AES-GCM
  vault.py       milestone 4  encrypted vault file + entries
  rotation.py    milestone 5  rotation schedule and audit
  cli.py         milestone 6  command line (parser done, `check` is a worked example)
tests/           one test file per milestone
docs/THREAT_MODEL.md   fill this in as you go
```

## Roadmap

Do the milestones in order: each one builds on the previous. Commit after every green test file.

### Milestone 1: breach check (`hibp.py`, `tests/test_hibp.py`)
1. `sha1_hex` and `split_hash`: hash, uppercase, split at 5 characters.
2. `parse_range`: turn `SUFFIX:COUNT` lines into a dict.
3. `pwned_count`: glue the pieces together using the injected `fetch`.
4. `http_fetch`: the real network call. Validate the prefix first and send `Add-Padding: true`.
5. Try it for real: `pytest -m network`, then `pwguard check --offline` won't work yet (needs milestone 2).

*Hint:* the tests never hit the network. Notice how passing `fetch` in makes that possible; it's a pattern worth mentioning in an interview.

### Milestone 2: strength (`strength.py`, `tests/test_strength.py`)
1. `charset_size` and `score_for` (warm-ups).
2. `find_sequences`: slide a window of `min_len` over each "source" string (alphabet, digits, keyboard rows) and its reverse.
3. `estimate`: baseline entropy, then penalties, then score. The module docstring lists the penalties.
4. Now `pwguard check` works end to end. 🎉

*Stretch:* compare your scores with `zxcvbn` on a few hundred passwords and put a small table in this README.

### Milestone 3: generator (`generator.py`, `tests/test_generator.py`)
Use `secrets`, guarantee every class, avoid position bias (rejection sampling). *Stretch:* EFF-wordlist passphrases.

### Milestone 4: vault (`crypto.py` then `vault.py`)
1. `crypto.py` first: `new_salt`, `derive_key` (Argon2id), `encrypt`/`decrypt` (AES-GCM). Small functions, strong tests.
2. `vault.py`: the file format is specified in the module docstring. The parts people get wrong:
   * Authenticate the header as AAD (`test_tampering_with_kdf_params_is_detected`).
   * Atomic save: temp file → `fsync` → `os.replace`, mode `0o600`.
   * A wrong password and a tampered file must raise the same `DecryptionError`.
3. Write the vault sections of `docs/THREAT_MODEL.md` now, while the design is fresh.

### Milestone 5: rotation (`rotation.py`, `tests/test_rotation.py`)
`is_due`, `rotate` (with history and no reuse), and `audit` (overdue, breached, weak, reused).

**About "switching passwords automatically":** a local tool can't change your password *on a website*: every site has its own change-password flow and almost none expose an API for it. So pwguard rotates on a schedule: it tells you which passwords are due or compromised, generates the replacement, stores it with history, and you paste it into the site. *Stretch:* open the site's `/.well-known/change-password` URL for the user, and schedule `pwguard audit` with cron or Task Scheduler.

### Milestone 6: CLI (`cli.py`)
Fill in the `cmd_*` functions. `cmd_check` shows the conventions (getpass, exit codes).

### Milestone 7: polish for the portfolio
* GitHub Actions CI running `pytest` (and `ruff`) on every push
* A short demo GIF/asciinema of `check`, `add --generate`, `audit` in this README
* Finished threat model, and a "What I learned" section
* Stretch ideas: clipboard copy with auto-clear, import from a browser CSV export, a small TUI (Textual), a local web UI

## Security notes
* Never pass passwords as command-line arguments; always `getpass`.
* Never use `random` for secrets; use `secrets` / `os.urandom`.
* Don't invent crypto: only combine Argon2id and AES-GCM from `cryptography`.
* This is a learning project. For your real passwords, keep using an audited manager until you've finished and reviewed this one.

## License
MIT

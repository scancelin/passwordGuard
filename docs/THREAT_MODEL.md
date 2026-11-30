# Threat model (starter: fill in the TODOs as you build)

A good threat model says what you protect, from whom, how, and **what you don't protect against**.
The last part is what reviewers look for.

## Assets
* Stored passwords, usernames, URLs and notes (the list of services you use is sensitive too)
* The master password
* Passwords typed into `pwguard check`

## Adversaries and what they can do
| Adversary | Capability | In scope? |
|---|---|---|
| Thief of the vault file (stolen laptop, cloud backup leak) | Reads/modifies the file offline, unlimited time | Yes |
| Network observer / the HIBP API itself | Sees `check` traffic | Yes |
| Malware running as your user | Reads memory, logs keystrokes | **No**, explain why |
| Someone who knows your master password | Everything | No |
| TODO: anything else? (shoulder surfing, shell history, swap files...) | | |

## Mitigations
### Breach check privacy
* Only the first 5 hex chars of SHA-1 are sent (k-anonymity: ~800 other hashes share each prefix).
* `Add-Padding` hides the prefix from response-size analysis.
* TODO: what does HIBP still learn? (your IP, timing, that you checked *something*)

### Vault at rest
* Argon2id with parameters `TODO` (cite the OWASP recommendation you followed and the date).
* AES-256-GCM with a fresh random 96-bit nonce per save.
* Header (incl. KDF params) authenticated as AAD. TODO: describe the downgrade attack this prevents.
* Atomic writes and `0600` permissions.
* TODO: estimate the cost of guessing a 4-word passphrase vs an 8-char password against your Argon2 settings.

### On the machine
* Passwords read via `getpass`, never argv.
* TODO: Python can't reliably wipe strings from memory. Say so and what that means.

## Known limitations / non-goals
* No protection against malware or a compromised OS.
* No sync, no multi-device, no recovery if the master password is lost (by design: say why).
* Rotation is reminder-based; sites are not changed automatically.
* TODO

# 🔐 Password Strength Analyzer

A tool that evaluates how strong a password is, explains *why*, suggests stronger
alternatives, and can stop a user from reusing an old password — with a focus on
learning real password-security and cryptography concepts.

Ships in two flavours that share the same scoring model:

| | What it is | Best for |
|---|---|---|
| **`index.html`** | A polished, self-contained web app. No build step, no server, no dependencies. | Trying it visually. Open the file in any browser. |
| **`analyzer.py`** | A CLI with an optional SQLite password history. Pure Python standard library. | The database / reuse-prevention feature and cryptography. |

## Features

- **Length & complexity** — checks length, upper/lowercase, digits, symbols.
- **Entropy scoring** — estimates password entropy in *bits* (Shannon-style:
  `length × log₂(charset)`), then penalises predictable structure.
- **Pattern detection** — flags common passwords, dictionary words (incl. `l33t`
  substitutions), sequences (`abc`, `123`), keyboard walks (`qwerty`), and repeats.
- **Crack-time estimate** — translates entropy into an at-a-glance time-to-crack,
  assuming an offline attacker at ~10 billion guesses/sec.
- **Actionable suggestions** — tells you exactly what to change, and generates a
  strong random passphrase you can use instead.
- **Reuse prevention (optional)** — the CLI stores a per-user history so an old
  password can never be reused. Passwords are **never stored in plaintext**.

## Web app

```bash
open index.html          # macOS
# or just double-click the file
```
Everything runs locally in the browser — the password never leaves the page.

## CLI

```bash
python3 analyzer.py                        # analyze a password (input hidden)
python3 analyzer.py --check                # analyze + reject reuse, then remember it
python3 analyzer.py --user alice --check   # scope the history to a specific user
python3 analyzer.py --history --user alice # how many passwords are on record
python3 analyzer.py --suggest              # print a strong passphrase and exit
```

No third-party packages required (Python 3.8+).

## The cryptography, briefly

Storing a password so you can *detect reuse* without being able to *read it back*
is exactly the problem real login systems solve. This project uses the standard
approach:

1. **Never store plaintext.** We store a one-way hash instead.
2. **Salt every password.** Each entry gets 16 random bytes so identical passwords
   produce different hashes and precomputed ("rainbow table") attacks don't work.
3. **Use a slow KDF.** Hashing runs through **PBKDF2-HMAC-SHA256** with 200,000
   iterations, making brute-force guessing expensive.
4. **Compare in constant time.** `hmac.compare_digest` avoids timing side-channels.

To decide "has this password been used before?" we hash the new password with each
stored salt and compare — matching how a password history check works in practice.

> Note: PBKDF2 is used here because it's in Python's standard library. In production
> you'd typically reach for **bcrypt**, **scrypt**, or **Argon2**, which are
> memory-hard and even more resistant to GPU cracking.

## Files

```
password-strength-analyzer/
├── index.html          # web app (open in a browser)
├── analyzer.py         # CLI + reuse-prevention database
├── password_history.db # created on first --check run (gitignored)
└── README.md
```

## How strength is scored

| Entropy (bits) | Rating |
|---|---|
| 80+ | Strong |
| 60–79 | Good |
| 40–59 | Fair |
| 28–39 | Weak |
| < 28 | Very Weak |

Entropy is reduced when a password contains dictionary words, sequences, keyboard
walks, repeated characters, or low character diversity — because those make it far
easier to guess than its raw length suggests.

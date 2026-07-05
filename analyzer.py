#!/usr/bin/env python3
"""
Password Strength Analyzer — CLI edition.

Evaluates password strength (length, complexity, entropy, patterns) and,
optionally, checks a SQLite history so a user cannot reuse an old password.

Stored passwords are never kept in plaintext: they are hashed with PBKDF2-HMAC-SHA256
using a per-password random salt — the same family of technique real systems use.

Usage:
    python3 analyzer.py                      # interactive: analyze a password
    python3 analyzer.py --check              # analyze + reject if reused, then remember it
    python3 analyzer.py --user alice --check # scope history to a specific user
    python3 analyzer.py --suggest            # print a strong passphrase suggestion
    python3 analyzer.py --history --user alice   # show how many past passwords are stored

No third-party dependencies — pure Python standard library.
"""

import argparse
import getpass
import hashlib
import hmac
import math
import os
import secrets
import sqlite3
import string
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).with_name("password_history.db")
PBKDF2_ITERATIONS = 200_000

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "12345", "1234567", "qwerty",
    "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey", "dragon",
    "iloveyou", "sunshine", "princess", "football", "password1", "000000", "1234",
    "qwerty123", "1q2w3e4r", "qwertyuiop", "superman", "trustno1", "passw0rd",
    "zaq12wsx", "test", "guest", "changeme", "secret", "master", "shadow",
}
DICTIONARY = [
    "password", "admin", "welcome", "dragon", "master", "shadow", "letmein",
    "monkey", "sunshine", "princess", "summer", "winter", "spring", "autumn",
    "hello", "love", "money", "ninja", "superman", "batman", "football",
]
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}

WORDS = [
    "falcon", "copper", "tangent", "harbor", "velvet", "pixel", "meadow", "quartz",
    "ember", "nomad", "cobalt", "willow", "cipher", "lunar", "garnet", "thunder",
    "orchid", "basalt", "zephyr", "mango", "raven", "spruce", "drift", "onyx",
]


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #
def charset_size(pw: str) -> int:
    size = 0
    if any(c.islower() for c in pw):
        size += 26
    if any(c.isupper() for c in pw):
        size += 26
    if any(c.isdigit() for c in pw):
        size += 10
    if any(not c.isalnum() for c in pw):
        size += 33
    return size


def _normalise_leet(pw: str) -> str:
    return "".join(LEET.get(c, c) for c in pw.lower())


def has_sequence(pw: str) -> bool:
    seq = "abcdefghijklmnopqrstuvwxyz0123456789"
    low = pw.lower()
    for i in range(len(low) - 2):
        a = seq.find(low[i])
        if a == -1:
            continue
        if seq[a + 1:a + 3] == low[i + 1:i + 3]:                    # abc / 123
            return True
        if a >= 2 and seq[a - 1] == low[i + 1] and seq[a - 2] == low[i + 2]:  # cba / 321
            return True
    return False


def has_keyboard_walk(pw: str) -> bool:
    low = pw.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 2):
            if row[i:i + 3] in low:
                return True
    return False


def has_repeat(pw: str) -> bool:
    return any(pw[i] == pw[i + 1] == pw[i + 2] for i in range(len(pw) - 2))


def dictionary_word(pw: str):
    norm = _normalise_leet(pw)
    for w in DICTIONARY:
        if w in norm:
            return w
    return None


def entropy_bits(pw: str) -> float:
    if not pw:
        return 0.0
    pool = charset_size(pw) or 1
    bits = len(pw) * math.log2(pool)
    unique_ratio = len(set(pw)) / len(pw)
    bits *= 0.55 + 0.45 * unique_ratio
    if has_sequence(pw):
        bits *= 0.75
    if has_keyboard_walk(pw):
        bits *= 0.70
    if has_repeat(pw):
        bits *= 0.75
    if dictionary_word(pw):
        bits -= 10
    return max(0.0, bits)


def human_time(seconds: float) -> str:
    if seconds < 1e-3:
        return "instantly"
    units = [
        ("century", 3.15e9), ("year", 3.15e7), ("month", 2.63e6),
        ("day", 86_400), ("hour", 3_600), ("minute", 60), ("second", 1),
    ]
    for name, size in units:
        if seconds >= size:
            n = seconds / size
            if n >= 1e6:
                return f"{n:.1e} {name}s"
            n = round(n)
            return f"{n:,} {name}{'s' if n != 1 else ''}"
    return "less than a second"


def crack_time(bits: float) -> str:
    guesses_per_sec = 1e10  # offline GPU estimate
    return human_time((2 ** bits) / 2 / guesses_per_sec)


LEVELS = [
    (80, "Strong"), (60, "Good"), (40, "Fair"), (28, "Weak"), (0, "Very Weak"),
]


def strength_label(bits: float) -> str:
    for threshold, label in LEVELS:
        if bits >= threshold:
            return label
    return "Very Weak"


def requirements(pw: str):
    return [
        (len(pw) >= 12, "At least 12 characters"),
        (any(c.islower() for c in pw) and any(c.isupper() for c in pw),
         "Upper- and lower-case letters"),
        (any(c.isdigit() for c in pw), "Contains a number"),
        (any(not c.isalnum() for c in pw), "Contains a symbol"),
        (pw.lower() not in COMMON_PASSWORDS, "Not a well-known password"),
        (not (has_repeat(pw) or has_sequence(pw) or has_keyboard_walk(pw)),
         "No obvious patterns (abc, 111, qwerty)"),
    ]


def suggestions(pw: str):
    tips = []
    if len(pw) < 12:
        tips.append("Add more length — aim for 12+ characters (16+ is ideal).")
    if not any(c.isupper() for c in pw):
        tips.append("Mix in some upper-case letters.")
    if not any(c.isdigit() for c in pw):
        tips.append("Include at least one number.")
    if not any(not c.isalnum() for c in pw):
        tips.append("Add a symbol like !, @, # or %.")
    if pw.lower() in COMMON_PASSWORDS:
        tips.append("This is one of the most common passwords — never use it.")
    word = dictionary_word(pw)
    if word:
        tips.append(f'Avoid dictionary words like "{word}", even with letter substitutions.')
    if has_repeat(pw):
        tips.append("Avoid repeating the same character three or more times.")
    if has_sequence(pw):
        tips.append('Avoid sequences like "abc" or "123".')
    if has_keyboard_walk(pw):
        tips.append('Avoid keyboard walks like "qwerty" or "asdf".')
    if not tips:
        tips.append("Great password! Use a password manager so you never have to reuse it.")
    return tips


def suggest_passphrase() -> str:
    symbols = "!@#$%^&*?-+"
    sep = secrets.choice("-_.")
    parts = [
        secrets.choice(WORDS).capitalize(),
        secrets.choice(WORDS),
        secrets.choice(WORDS).capitalize(),
    ]
    return sep.join(parts) + str(secrets.randbelow(90) + 10) + secrets.choice(symbols)


# --------------------------------------------------------------------------- #
# Secure storage / reuse prevention
# --------------------------------------------------------------------------- #
def _hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS password_history (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            salt     BLOB NOT NULL,
            hash     BLOB NOT NULL,
            created  TEXT NOT NULL
        )
        """
    )
    conn.commit()


def is_reused(conn: sqlite3.Connection, username: str, password: str) -> bool:
    rows = conn.execute(
        "SELECT salt, hash FROM password_history WHERE username = ?", (username,)
    ).fetchall()
    for salt, stored in rows:
        if hmac.compare_digest(_hash(password, salt), stored):
            return True
    return False


def remember(conn: sqlite3.Connection, username: str, password: str) -> None:
    salt = secrets.token_bytes(16)
    conn.execute(
        "INSERT INTO password_history (username, salt, hash, created) VALUES (?, ?, ?, ?)",
        (username, salt, _hash(password, salt), datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()


def history_count(conn: sqlite3.Connection, username: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM password_history WHERE username = ?", (username,)
    ).fetchone()[0]


# --------------------------------------------------------------------------- #
# Presentation
# --------------------------------------------------------------------------- #
GREEN, RED, YELLOW, DIM, BOLD, RESET = (
    "\033[92m", "\033[91m", "\033[93m", "\033[90m", "\033[1m", "\033[0m"
)


def bar(bits: float) -> str:
    pct = min(1.0, bits / 90)
    filled = int(pct * 24)
    color = GREEN if bits >= 60 else YELLOW if bits >= 40 else RED
    return f"{color}{'█' * filled}{DIM}{'░' * (24 - filled)}{RESET}"


def report(pw: str) -> None:
    bits = entropy_bits(pw)
    label = strength_label(bits)
    color = GREEN if bits >= 60 else YELLOW if bits >= 40 else RED

    print()
    print(f"  {BOLD}Strength:{RESET} {bar(bits)} {color}{BOLD}{label}{RESET}")
    print(f"  {DIM}Length {len(pw)}  |  Entropy {round(bits)} bits  |  "
          f"Charset {charset_size(pw)}  |  Est. crack time: {crack_time(bits)}{RESET}")
    print()
    print(f"  {BOLD}Requirements{RESET}")
    for ok, text in requirements(pw):
        mark = f"{GREEN}✔{RESET}" if ok else f"{RED}✘{RESET}"
        print(f"    {mark} {text}")
    print()
    print(f"  {BOLD}Suggestions{RESET}")
    for tip in suggestions(pw):
        print(f"    {YELLOW}•{RESET} {tip}")
    print()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main() -> None:
    parser = argparse.ArgumentParser(description="Password Strength Analyzer")
    parser.add_argument("--check", action="store_true",
                        help="Reject reused passwords and remember accepted ones")
    parser.add_argument("--user", default="default", help="Username to scope history to")
    parser.add_argument("--suggest", action="store_true",
                        help="Print a strong passphrase suggestion and exit")
    parser.add_argument("--history", action="store_true",
                        help="Show stored password count for the user and exit")
    args = parser.parse_args()

    if args.suggest:
        print(suggest_passphrase())
        return

    conn = sqlite3.connect(DB_PATH)
    init_db(conn)

    if args.history:
        print(f"{args.user!r} has {history_count(conn, args.user)} stored password(s).")
        conn.close()
        return

    print(f"\n{DIM}(input hidden — nothing is echoed or stored in plaintext){RESET}")
    password = getpass.getpass("Enter a password to analyze: ")
    if not password:
        print("No password entered.")
        conn.close()
        return

    report(password)

    if args.check:
        if is_reused(conn, args.user, password):
            print(f"  {RED}{BOLD}✘ Rejected:{RESET} you have used this password before. "
                  f"Choose a new one.\n")
        elif strength_label(entropy_bits(password)) in ("Very Weak", "Weak"):
            print(f"  {YELLOW}Not stored — strengthen it before saving.{RESET}\n")
        else:
            remember(conn, args.user, password)
            print(f"  {GREEN}✔ Accepted and remembered{RESET} "
                  f"(now {history_count(conn, args.user)} on record for {args.user!r}).\n")

    conn.close()


if __name__ == "__main__":
    main()

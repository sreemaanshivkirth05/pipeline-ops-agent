"""
Password proofs.

The database checks passwords but never sees one. This process derives
proof = scrypt(password, salt); the database stores sha256(proof) and
compares. So the API's login cannot create a session without the right
password, and a copy of the users table cannot be used to log in.
"""

from __future__ import annotations

import hashlib
import secrets
import threading

MIN_LENGTH, MAX_LENGTH = 12, 128

# OWASP's scrypt setting for 32 MiB a hash.
_N, _R, _P = 2**15, 8, 3
# Hashing is deliberately expensive, and login is open to anyone. Four at
# a time bounds it to 128 MiB however many requests arrive.
_SLOTS = threading.BoundedSemaphore(4)


def new_salt() -> str:
    return secrets.token_hex(16)


def proof(password: str, salt: str) -> str:
    with _SLOTS:
        return hashlib.scrypt(password.encode(), salt=salt.encode(), n=_N, r=_R, p=_P,
                              maxmem=64 * 1024 * 1024, dklen=32).hex()


def verifier(password: str, salt: str) -> str:
    """What app.users stores. Matches ops.token_hash(proof)."""
    return hashlib.sha256(proof(password, salt).encode()).hexdigest()


def check_strength(password: str) -> None:
    if not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        raise ValueError(f"a password must be {MIN_LENGTH} to {MAX_LENGTH} characters")

"""Password hashing (Argon2id) and password policy.

Policy follows NIST SP 800-63B: length over composition rules, a deny list of common/contextual
passwords, and no forced periodic rotation.
"""
from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)
_DUMMY_HASH = _hasher.hash("emprit-timing-equaliser-not-a-real-password")

MIN_LENGTH = 12
MAX_LENGTH = 128

_DENY = {
    "password", "password123", "passw0rd", "123456789012", "qwertyuiop", "letmein", "welcome",
    "administrator", "changeme", "iloveyou", "admin12345", "emprit", "p@ssw0rd", "1q2w3e4r5t6y",
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def dummy_verify() -> None:
    """Spend the same time as a real verification so unknown accounts are not distinguishable."""
    verify_password(_DUMMY_HASH, "not-the-password")


def policy_violations(password: str, *, email: str, full_name: str = "") -> list[str]:
    problems: list[str] = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Password must be at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Password must be at most {MAX_LENGTH} characters.")
    lowered = password.lower()
    if lowered in _DENY or len(set(password)) < 5:
        problems.append("Password is too common or too repetitive.")
    local_part = email.split("@", 1)[0].lower()
    if len(local_part) >= 4 and local_part in lowered:
        problems.append("Password must not contain your email address.")
    for part in full_name.lower().split():
        if len(part) >= 4 and part in lowered:
            problems.append("Password must not contain your name.")
            break
    return problems

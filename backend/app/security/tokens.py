"""Opaque tokens, keyed hashing and authenticated encryption for secrets at rest."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import get_settings

_RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
_ENC_VERSION = b"\x01"


def keyed_hash(value: str, *, purpose: str) -> str:
    """HMAC-SHA256 with the installation secret and a purpose label for domain separation.
    Used for session tokens, activation/reset tokens and recovery codes, all of which are
    high-entropy, so a fast keyed hash is appropriate (no password-style stretching needed)."""
    key = get_settings().secret_key.encode()
    return hmac.new(key, f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()


def new_token(purpose: str) -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, keyed_hash(raw, purpose=purpose)


def new_recovery_codes(count: int = 10) -> list[str]:
    codes = []
    for _ in range(count):
        body = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(10))
        codes.append(f"{body[:5]}-{body[5:]}")
    return codes


def normalise_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    return keyed_hash(normalise_recovery_code(code), purpose="recovery")


def encrypt_secret(plaintext: str, *, bound_to: uuid.UUID) -> bytes:
    """AES-256-GCM; the owning record id is authenticated data so ciphertext cannot be moved
    between users."""
    nonce = os.urandom(12)
    ct = AESGCM(get_settings().data_key_bytes).encrypt(nonce, plaintext.encode(), bound_to.bytes)
    return _ENC_VERSION + nonce + ct


def decrypt_secret(blob: bytes, *, bound_to: uuid.UUID) -> str:
    if not blob or blob[:1] != _ENC_VERSION:
        raise ValueError("unsupported secret envelope")
    nonce, ct = blob[1:13], blob[13:]
    return AESGCM(get_settings().data_key_bytes).decrypt(nonce, ct, bound_to.bytes).decode()

"""Cryptographic auth primitives: Argon2 passwords, AES-GCM TOTP, HMAC sessions, rate limiter.

Requirements: FR-A-1, FR-A-4.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel

from tmp.core.common.exceptions import UnauthenticatedError
from tmp.core.model.enums import Role

_PASSWORD_HASHER = PasswordHasher()


class SessionClaims(BaseModel):
    """Authenticated session claims embedded in the signed session cookie."""

    jti: str
    user_id: uuid.UUID
    tenant_id: uuid.UUID
    role: Role
    csrf_token: str
    exp: int


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of one rate-limit check."""

    allowed: bool
    retry_after: int


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    if not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def encrypt_totp_secret(secret: str, key: bytes) -> bytes:
    """Encrypt a base32 TOTP secret using AES-256-GCM (nonce prepended)."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(key[:32]).encrypt(nonce, secret.encode("utf-8"), b"tmp-totp-v1")
    return nonce + ciphertext


def decrypt_totp_secret(ciphertext: bytes, key: bytes) -> str:
    """Decrypt an AES-256-GCM encrypted TOTP secret."""
    if len(ciphertext) < 28:
        raise ValueError("Invalid encrypted TOTP payload")
    nonce, body = ciphertext[:12], ciphertext[12:]
    try:
        plain = AESGCM(key[:32]).decrypt(nonce, body, b"tmp-totp-v1")
    except InvalidTag as exc:
        raise ValueError("Failed to decrypt TOTP secret") from exc
    return plain.decode("utf-8")


def verify_totp_code(encrypted_secret: bytes, code: str, key: bytes) -> bool:
    """Verify a 6-digit TOTP code against an encrypted secret."""
    if not code:
        return False
    secret = decrypt_totp_secret(encrypted_secret, key)
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def verify_totp_plaintext_secret(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code against a decrypted base32 TOTP secret."""
    return bool(pyotp.TOTP(secret).verify(code.strip(), valid_window=1))


def generate_api_token() -> tuple[str, str]:
    """Generate a new API token and its SHA-256 hex digest."""
    raw = f"tmp_{secrets.token_urlsafe(32)}"
    return raw, hash_api_token(raw)


def hash_api_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of an API token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def sign_session_token(
    *,
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    role: Role,
    csrf_token: str,
    secret_key: bytes,
    ttl_seconds: int,
    now: int | None = None,
) -> str:
    """Create an HMAC-SHA256 signed session cookie value."""
    current = int(time.time()) if now is None else now
    claims = SessionClaims(
        jti=secrets.token_hex(16),
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        csrf_token=csrf_token,
        exp=current + ttl_seconds,
    )
    payload_bytes = json.dumps(claims.model_dump(mode="json"), separators=(",", ":")).encode(
        "utf-8"
    )
    payload_b64 = _b64url_encode(payload_bytes)
    sig = hmac.new(secret_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_session_token(
    token: str,
    *,
    secret_key: bytes,
    now: int | None = None,
) -> SessionClaims:
    """Verify an HMAC-SHA256 signed session cookie and return its claims."""
    if "." not in token:
        raise UnauthenticatedError("Session token is malformed")
    payload_b64, sig_b64 = token.split(".", 1)
    expected_sig = hmac.new(secret_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(actual_sig, expected_sig):
            raise UnauthenticatedError("Session signature invalid")
        claims_data = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        claims = SessionClaims.model_validate(claims_data)
    except UnauthenticatedError:
        raise
    except Exception as exc:
        raise UnauthenticatedError("Session token could not be decoded") from exc

    current = int(time.time()) if now is None else now
    if claims.exp <= current:
        raise UnauthenticatedError("Session has expired")
    return claims


class SessionRevocationStore:
    """In-memory revocation store for logged-out session JTIs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked: dict[str, int] = {}

    def revoke(self, jti: str, exp: int) -> None:
        now = int(time.time())
        with self._lock:
            self._prune_locked(now)
            self._revoked[jti] = exp

    def is_revoked(self, jti: str) -> bool:
        now = int(time.time())
        with self._lock:
            self._prune_locked(now)
            return jti in self._revoked

    def _prune_locked(self, now: int) -> None:
        expired = [key for key, exp in self._revoked.items() if exp <= now]
        for key in expired:
            del self._revoked[key]


class FixedWindowRateLimiter:
    """Thread-safe per-key fixed-window rate limiter."""

    def __init__(
        self,
        *,
        max_requests: int,
        window_seconds: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_requests = max(1, max_requests)
        self._window_seconds = max(1, window_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, int]] = {}

    def check(self, key: str) -> RateLimitResult:
        now = self._clock()
        with self._lock:
            start, count = self._buckets.get(key, (now, 0))
            if now - start >= self._window_seconds:
                self._buckets[key] = (now, 1)
                return RateLimitResult(allowed=True, retry_after=0)
            if count >= self._max_requests:
                remaining = max(1, int(self._window_seconds - (now - start)))
                return RateLimitResult(allowed=False, retry_after=remaining)
            self._buckets[key] = (start, count + 1)
            return RateLimitResult(allowed=True, retry_after=0)

"""Step 2 unit tests for password hashing, TOTP encryption, session signing, and rate limiting.

Requirements: FR-A-1, FR-S-3.
"""

from __future__ import annotations

import os
import uuid

import pyotp
import pytest

from tmp.core.common.exceptions import UnauthenticatedError
from tmp.core.model.auth import (
    FixedWindowRateLimiter,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_api_token,
    hash_api_token,
    hash_password,
    sign_session_token,
    verify_password,
    verify_session_token,
    verify_totp_code,
)
from tmp.core.model.enums import Role


def test_FR_A_1_argon2_password_hash_and_verify() -> None:
    """FR-A-1: Passwords are hashed with Argon2id and verified securely."""
    pw = "Correct-Horse-Battery-Staple-99!"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2")
    assert pw not in hashed
    assert verify_password(pw, hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_FR_A_1_totp_encrypt_decrypt_and_verify() -> None:
    """FR-A-1: TOTP secrets are encrypted at rest and valid codes verify."""
    key = os.urandom(32)
    other_key = os.urandom(32)
    secret = pyotp.random_base32()

    encrypted = encrypt_totp_secret(secret, key)
    assert secret.encode("utf-8") not in encrypted
    assert decrypt_totp_secret(encrypted, key) == secret

    with pytest.raises(ValueError):
        decrypt_totp_secret(encrypted, other_key)

    valid_code = pyotp.TOTP(secret).now()
    assert verify_totp_code(encrypted, valid_code, key) is True
    assert verify_totp_code(encrypted, "000000", key) is False


def test_FR_A_1_session_cookie_sign_verify_and_expiry() -> None:
    """FR-A-1: Signed session tokens validate signature and expiration."""
    key = os.urandom(32)
    uid = uuid.uuid4()
    tid = uuid.uuid4()

    token = sign_session_token(
        user_id=uid,
        tenant_id=tid,
        role=Role.ANALYST,
        csrf_token="csrf-123",  # noqa: S106
        secret_key=key,
        ttl_seconds=60,
    )
    claims = verify_session_token(token, secret_key=key)
    assert claims.user_id == uid
    assert claims.tenant_id == tid
    assert claims.role == Role.ANALYST
    assert claims.csrf_token == "csrf-123"  # noqa: S105

    tampered = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    with pytest.raises(UnauthenticatedError):
        verify_session_token(tampered, secret_key=key)

    expired = sign_session_token(
        user_id=uid,
        tenant_id=tid,
        role=Role.ANALYST,
        csrf_token="csrf-123",  # noqa: S106
        secret_key=key,
        ttl_seconds=-5,
    )
    with pytest.raises(UnauthenticatedError):
        verify_session_token(expired, secret_key=key)


def test_FR_A_1_api_token_hash_only() -> None:
    """FR-A-1: API token generation separates raw secret from stored SHA-256 digest."""
    raw, digest = generate_api_token()
    assert raw.startswith("tmp_")
    assert raw != digest
    assert hash_api_token(raw) == digest


def test_FR_A_1_rate_limiter_enforces_window() -> None:
    """FR-A-1: Login rate limiter blocks bursts exceeding configured threshold."""
    now = 1000.0
    limiter = FixedWindowRateLimiter(max_requests=2, window_seconds=60, clock=lambda: now)
    assert limiter.check("127.0.0.1").allowed is True
    assert limiter.check("127.0.0.1").allowed is True
    blocked = limiter.check("127.0.0.1")
    assert blocked.allowed is False
    assert blocked.retry_after >= 1

    # Different key unaffected
    assert limiter.check("10.0.0.2").allowed is True

    # Advances past window
    now = 1061.0
    assert limiter.check("127.0.0.1").allowed is True


def test_FR_A_1_resolve_secret_key_and_openapi_routes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: os.PathLike[str]
) -> None:
    """FR-A-1, FR-S-3: Secret resolution fails closed in prod and OpenAPI exposes section 2."""
    from pathlib import Path

    from tmp.api.app import create_app
    from tmp.core.common.config import load_settings, resolve_secret_key
    from tmp.core.common.exceptions import ConfigurationError

    load_settings.cache_clear()
    base = load_settings()
    prod_missing = base.model_copy(update={"environment": "production"})
    with pytest.raises(ConfigurationError):
        resolve_secret_key(prod_missing)

    key_file = Path(tmp_path) / "secret.key"
    key_file.write_text("my-passphrase-secret", encoding="utf-8")
    monkeypatch.setenv("TMP_SECRET_KEY_FILE", str(key_file))
    monkeypatch.setenv("TMP_COOKIE_SECURE", "false")
    monkeypatch.setenv("TMP_LOGIN_RATE_LIMIT", "7")
    load_settings.cache_clear()
    loaded = load_settings()
    assert loaded.auth.cookie_secure is False
    assert loaded.rate_limits.login_max_attempts == 7
    assert len(resolve_secret_key(loaded)) == 32
    load_settings.cache_clear()

    openapi = create_app().openapi()
    paths = set(openapi["paths"].keys())
    for expected in (
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/setup-status",
        "/api/v1/auth/bootstrap",
        "/api/v1/me",
        "/api/v1/users",
        "/api/v1/users/{user_id}",
        "/api/v1/tokens",
        "/api/v1/tokens/{token_id}",
        "/api/v1/health",
        "/api/v1/ready",
        "/api/v1/version",
    ):
        assert expected in paths, f"Missing OpenAPI route: {expected}"

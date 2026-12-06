"""Unit tests for Step 43: Generic OIDC PKCE/state, ID-token crypto & adapter (FR-A-2)."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from tmp.core.common.config import OidcSettings
from tmp.core.common.exceptions import UnauthenticatedError, ValidationError
from tmp.core.model.oidc import (
    HttpxOidcAdapter,
    OidcReplayStore,
    create_oidc_authorize_request,
    safe_jit_role,
    verify_oidc_id_token,
    verify_oidc_state_token,
)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, object]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    n_bytes = pub_nums.n.to_bytes((pub_nums.n.bit_length() + 7) // 8, "big")
    e_bytes = pub_nums.e.to_bytes((pub_nums.e.bit_length() + 7) // 8, "big")
    jwk = {
        "kty": "RSA",
        "kid": "test-kid-1",
        "use": "sig",
        "alg": "RS256",
        "n": _b64u(n_bytes),
        "e": _b64u(e_bytes),
    }
    return priv, jwk


def _sign_rs256(priv: rsa.RSAPrivateKey, claims: dict[str, object], kid: str = "test-kid-1") -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(claims).encode())}"
    sig = priv.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{_b64u(sig)}"


def test_FR_A_2_oidc_authorize_pkce_state_and_single_use_replay_protection() -> None:
    """PKCE S256 challenge, signed state, expiry, tamper rejection & single-use anti-replay."""
    settings = OidcSettings(
        enabled=True,
        issuer="https://idp.example.com",
        client_id="tmp-web-client",
        authorization_endpoint="https://idp.example.com/authorize",
        token_endpoint="https://idp.example.com/oauth/token",  # noqa: S106
        redirect_uri="https://app.example.com/auth/oidc/callback",
    )
    secret = b"0123456789abcdef0123456789abcdef"
    replay = OidcReplayStore()
    tid = uuid.uuid4()

    auth_req = create_oidc_authorize_request(
        settings=settings,
        secret_key=secret,
        tenant_id=tid,
        ttl_seconds=300,
    )
    assert auth_req.authorization_url.startswith("https://idp.example.com/authorize?")
    assert auth_req.code_challenge in auth_req.authorization_url
    assert auth_req.nonce in auth_req.authorization_url

    # Tampered state signature fails cleanly
    tampered = auth_req.state[:-1] + ("A" if auth_req.state[-1] != "A" else "B")
    with pytest.raises(UnauthenticatedError):
        verify_oidc_state_token(tampered, secret_key=secret, replay_store=replay)

    # First verification succeeds and extracts bound PKCE + nonce + tenant_id
    claims = verify_oidc_state_token(auth_req.state, secret_key=secret, replay_store=replay)
    expected_challenge = _b64u(hashlib.sha256(claims.code_verifier.encode("ascii")).digest())
    assert auth_req.code_challenge == expected_challenge
    assert claims.nonce == auth_req.nonce
    assert claims.tenant_id == tid

    # Replaying the exact same state fails immediately
    with pytest.raises(UnauthenticatedError, match=r"replayed|used"):
        verify_oidc_state_token(auth_req.state, secret_key=secret, replay_store=replay)

    # Expired challenge is rejected
    expired_req = create_oidc_authorize_request(
        settings=settings,
        secret_key=secret,
        tenant_id=tid,
        ttl_seconds=-10,
    )
    with pytest.raises(UnauthenticatedError, match="expired"):
        verify_oidc_state_token(expired_req.state, secret_key=secret, replay_store=replay)


def test_FR_A_2_oidc_id_token_rs256_verification_and_rejects_downgrade_attacks() -> None:
    """ID token verifier enforces RS256/HS256 signatures, iss, aud, exp, nonce, email_verified."""
    priv, jwk = _generate_rsa_keypair()
    now = int(time.time())
    base_claims: dict[str, object] = {
        "iss": "https://idp.example.com",
        "aud": "tmp-web-client",
        "sub": "oidc-user-42",
        "email": "Alice@Example.com",
        "email_verified": True,
        "name": "Alice Security",
        "nonce": "nonce-xyz-1",
        "iat": now - 10,
        "exp": now + 300,
    }
    good_jwt = _sign_rs256(priv, base_claims)

    verified = verify_oidc_id_token(
        id_token=good_jwt,
        issuer="https://idp.example.com",
        client_id="tmp-web-client",
        expected_nonce="nonce-xyz-1",
        jwks={"keys": [jwk]},
    )
    assert verified.email == "alice@example.com"
    assert verified.sub == "oidc-user-42"

    # Reject alg=none bypass attempt
    none_header = _b64u(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    none_body = _b64u(json.dumps(base_claims).encode())
    with pytest.raises(UnauthenticatedError):
        verify_oidc_id_token(
            id_token=f"{none_header}.{none_body}.",
            issuer="https://idp.example.com",
            client_id="tmp-web-client",
            expected_nonce="nonce-xyz-1",
            jwks={"keys": [jwk]},
        )

    # Reject mismatched nonce, audience, issuer, expiry, or unverified email
    for mutated in (
        {**base_claims, "nonce": "wrong-nonce"},
        {**base_claims, "aud": "other-client"},
        {**base_claims, "iss": "https://evil.example.com"},
        {**base_claims, "exp": now - 60},
        {**base_claims, "email_verified": False},
    ):
        bad_jwt = _sign_rs256(priv, mutated)
        with pytest.raises(UnauthenticatedError):
            verify_oidc_id_token(
                id_token=bad_jwt,
                issuer="https://idp.example.com",
                client_id="tmp-web-client",
                expected_nonce="nonce-xyz-1",
                jwks={"keys": [jwk]},
            )


def test_FR_A_2_httpx_oidc_adapter_exchanges_code_and_verifies_jwks_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HttpxOidcAdapter exchanges auth code with MockTransport & verifies RS256 JWKS offline."""
    priv, jwk = _generate_rsa_keypair()
    now = int(time.time())
    id_token = _sign_rs256(
        priv,
        {
            "iss": "https://idp.example.com",
            "aud": "tmp-client",
            "sub": "sub-999",
            "email": "sso-user@example.com",
            "email_verified": True,
            "name": "SSO User",
            "nonce": "nonce-abc",
            "iat": now,
            "exp": now + 300,
        },
    )

    monkeypatch.setenv("TEST_OIDC_SECRET", "env-client-secret-value")

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://idp.example.com/oauth/token":
            assert b"code=good-auth-code" in request.content
            assert b"code_verifier=pkce-verifier-123" in request.content
            return httpx.Response(200, json={"id_token": id_token, "access_token": "tok"})
        if str(request.url) == "https://idp.example.com/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [jwk]})
        return httpx.Response(404)

    settings = OidcSettings(
        enabled=True,
        issuer="https://idp.example.com",
        client_id="tmp-client",
        client_secret_env="TEST_OIDC_SECRET",  # noqa: S106
        authorization_endpoint="https://idp.example.com/authorize",
        token_endpoint="https://idp.example.com/oauth/token",  # noqa: S106
        jwks_uri="https://idp.example.com/.well-known/jwks.json",
        redirect_uri="https://app.example.com/auth/oidc/callback",
    )
    adapter = HttpxOidcAdapter(
        settings=settings,
        client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)),
    )
    claims = adapter.exchange_code_for_claims(
        code="good-auth-code",
        code_verifier="pkce-verifier-123",
        redirect_uri=settings.redirect_uri,
        expected_nonce="nonce-abc",
    )
    assert claims.email == "sso-user@example.com"
    assert claims.sub == "sub-999"

    # HS256 symmetric OIDC verification & safe JIT role privilege-escalation clamp
    import hashlib as _hl
    import hmac as _hm

    hs_secret = b"shared-oidc-hs256-secret-32bytes!"
    monkeypatch.setenv("TEST_OIDC_HS256", hs_secret.decode("utf-8"))
    hs_hdr = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    hs_body = _b64u(
        json.dumps(
            {
                "iss": "https://idp.example.com",
                "aud": "tmp-client",
                "sub": "sub-hs256",
                "email": "hs@example.com",
                "email_verified": True,
                "nonce": "nonce-hs",
                "exp": now + 300,
            }
        ).encode()
    )
    hs_sig = _b64u(_hm.new(hs_secret, f"{hs_hdr}.{hs_body}".encode("ascii"), _hl.sha256).digest())
    hs_claims = verify_oidc_id_token(
        id_token=f"{hs_hdr}.{hs_body}.{hs_sig}",
        issuer="https://idp.example.com",
        client_id="tmp-client",
        expected_nonce="nonce-hs",
        hs256_secret=hs_secret,
    )
    assert hs_claims.email == "hs@example.com"
    with pytest.raises(UnauthenticatedError):
        verify_oidc_id_token(
            id_token=f"{hs_hdr}.{hs_body}.{hs_sig}",
            issuer="https://idp.example.com",
            client_id="tmp-client",
            expected_nonce="nonce-hs",
            hs256_secret=b"wrong-secret",
        )
    assert safe_jit_role("admin") == "analyst"
    assert safe_jit_role("viewer") == "viewer"

    # Missing JWKS URI without shared secret raises validation/config error cleanly
    bad_adapter = HttpxOidcAdapter(
        settings=OidcSettings(enabled=True, issuer="https://idp.example.com", client_id="x")
    )
    with pytest.raises(ValidationError):
        bad_adapter.exchange_code_for_claims(
            code="x",
            code_verifier="y",
            redirect_uri="https://app.example.com/cb",
            expected_nonce="n",
        )
    assert serialization.Encoding.PEM is not None

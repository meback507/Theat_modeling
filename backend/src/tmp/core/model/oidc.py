"""Generic OIDC PKCE challenge/state, ID-token signature verifier & adapter (FR-A-2).

Uses signed stateless PKCE/nonce challenges paired with a bounded replay cache,
plus cryptography-backed RS256 JWKS and HS256 JWT verification rejecting `alg=none`.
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
import urllib.parse
import uuid
from collections.abc import Callable, Mapping
from typing import Any, Protocol

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import BaseModel, ConfigDict

from tmp.core.common.config import OidcSettings
from tmp.core.common.exceptions import UnauthenticatedError, ValidationError

_ALLOWED_JIT_ROLES = frozenset({"viewer", "analyst", "security_lead"})


class OidcStateClaims(BaseModel):
    """Signed OIDC challenge state binding state, nonce, PKCE verifier, and optional tenant."""

    model_config = ConfigDict(frozen=True)

    state_id: str
    nonce: str
    code_verifier: str
    tenant_id: uuid.UUID | None = None
    exp: int


class OidcAuthorizeRequest(BaseModel):
    """Initiated OIDC PKCE authorization request returned to browser client."""

    model_config = ConfigDict(frozen=True)

    authorization_url: str
    state: str
    nonce: str
    code_challenge: str


class OidcVerifiedClaims(BaseModel):
    """Verified OIDC identity claims returned by an OIDC provider adapter."""

    model_config = ConfigDict(frozen=True)

    issuer: str
    sub: str
    email: str
    name: str | None = None
    nonce: str


class OidcProviderAdapter(Protocol):
    """Adapter contract for exchanging authorization codes into verified identity claims."""

    def exchange_code_for_claims(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str,
        expected_nonce: str,
    ) -> OidcVerifiedClaims: ...


class OidcReplayStore:
    """Thread-safe bounded store of consumed OIDC state nonces preventing callback replay."""

    def __init__(self, *, max_entries: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._consumed: dict[str, int] = {}
        self._max_entries = max_entries

    def consume(self, state_id: str, exp: int, *, now: int | None = None) -> bool:
        """Mark `state_id` as used; return False if already consumed (replay)."""
        current = int(now if now is not None else time.time())
        with self._lock:
            expired = [k for k, v in self._consumed.items() if v <= current]
            for k in expired:
                self._consumed.pop(k, None)
            if state_id in self._consumed:
                return False
            if len(self._consumed) >= self._max_entries:
                oldest = min(self._consumed, key=lambda k: self._consumed[k])
                self._consumed.pop(oldest, None)
            self._consumed[state_id] = exp
            return True


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(token_part: str) -> bytes:
    stripped = token_part.rstrip("=")
    pad_len = (-len(stripped)) % 4
    padded = stripped + ("=" * pad_len)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise UnauthenticatedError("Malformed base64url OIDC payload") from exc
    if _b64u_encode(raw) != stripped:
        raise UnauthenticatedError("Non-canonical base64url OIDC payload")
    return raw


def create_oidc_authorize_request(
    *,
    settings: OidcSettings,
    secret_key: bytes,
    tenant_id: uuid.UUID | None = None,
    ttl_seconds: int = 300,
) -> OidcAuthorizeRequest:
    """Build PKCE S256 authorization URL + HMAC-signed state envelope."""
    if not settings.authorization_endpoint or not settings.client_id:
        raise ValidationError("OIDC authorization_endpoint and client_id must be configured")

    code_verifier = _b64u_encode(secrets.token_bytes(32))
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = _b64u_encode(digest)
    nonce = secrets.token_urlsafe(24)
    state_id = secrets.token_urlsafe(18)

    claims = OidcStateClaims(
        state_id=state_id,
        nonce=nonce,
        code_verifier=code_verifier,
        tenant_id=tenant_id,
        exp=int(time.time()) + ttl_seconds,
    )
    body_b64 = _b64u_encode(claims.model_dump_json().encode("utf-8"))
    sig = hmac.new(secret_key, body_b64.encode("ascii"), hashlib.sha256).digest()
    state = f"{body_b64}.{_b64u_encode(sig)}"

    params = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": settings.client_id,
            "redirect_uri": settings.redirect_uri,
            "scope": " ".join(settings.scopes or ["openid", "email", "profile"]),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    sep = "&" if "?" in settings.authorization_endpoint else "?"
    return OidcAuthorizeRequest(
        authorization_url=f"{settings.authorization_endpoint}{sep}{params}",
        state=state,
        nonce=nonce,
        code_challenge=code_challenge,
    )


def verify_oidc_state_token(
    state: str,
    *,
    secret_key: bytes,
    replay_store: OidcReplayStore,
) -> OidcStateClaims:
    """Validate HMAC-signed state, expiration, and single-use replay protection."""
    parts = state.split(".")
    if len(parts) != 2:
        raise UnauthenticatedError("Malformed OIDC state parameter")
    body_b64, sig_b64 = parts
    expected_sig = hmac.new(secret_key, body_b64.encode("ascii"), hashlib.sha256).digest()
    actual_sig = _b64u_decode(sig_b64)
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise UnauthenticatedError("Invalid OIDC state signature")

    try:
        claims = OidcStateClaims.model_validate_json(_b64u_decode(body_b64).decode("utf-8"))
    except Exception as exc:
        raise UnauthenticatedError("Invalid OIDC state claims") from exc

    now = int(time.time())
    if claims.exp <= now:
        raise UnauthenticatedError("OIDC login challenge has expired")
    if not replay_store.consume(claims.state_id, claims.exp, now=now):
        raise UnauthenticatedError("OIDC state challenge was already used or replayed")
    return claims


def _rsa_public_key_from_jwk(jwk: Mapping[str, Any]) -> rsa.RSAPublicKey:
    if str(jwk.get("kty", "")) != "RSA":
        raise UnauthenticatedError("Unsupported JWK key type")
    n_raw = _b64u_decode(str(jwk.get("n", "")))
    e_raw = _b64u_decode(str(jwk.get("e", "")))
    n_int = int.from_bytes(n_raw, "big")
    e_int = int.from_bytes(e_raw, "big")
    return rsa.RSAPublicNumbers(e=e_int, n=n_int).public_key()


def verify_oidc_id_token(
    *,
    id_token: str,
    issuer: str,
    client_id: str,
    expected_nonce: str,
    jwks: Mapping[str, Any] | None = None,
    hs256_secret: bytes | None = None,
) -> OidcVerifiedClaims:
    """Cryptographically verify an OIDC ID token (`RS256` JWKS or `HS256`) and standard claims."""
    segments = id_token.split(".")
    if len(segments) != 3:
        raise UnauthenticatedError("Malformed OIDC ID token")
    hdr_b64, body_b64, sig_b64 = segments

    try:
        header = json.loads(_b64u_decode(hdr_b64).decode("utf-8"))
        payload = json.loads(_b64u_decode(body_b64).decode("utf-8"))
    except Exception as exc:
        raise UnauthenticatedError("Malformed OIDC ID token JSON") from exc

    if not isinstance(header, Mapping) or not isinstance(payload, Mapping):
        raise UnauthenticatedError("Malformed OIDC ID token structure")

    alg = str(header.get("alg", ""))
    signing_input = f"{hdr_b64}.{body_b64}".encode("ascii")
    sig_bytes = _b64u_decode(sig_b64)

    if alg == "RS256":
        if jwks is None or not isinstance(jwks.get("keys"), list):
            raise UnauthenticatedError("JWKS keys missing for RS256 OIDC verification")
        kid = header.get("kid")
        keys = [k for k in jwks["keys"] if isinstance(k, Mapping)]
        if kid is not None:
            keys = [k for k in keys if k.get("kid") == kid]
        if not keys:
            raise UnauthenticatedError("Matching OIDC JWK not found")
        verified_sig = False
        for jwk in keys:
            try:
                pub = _rsa_public_key_from_jwk(jwk)
                pub.verify(sig_bytes, signing_input, padding.PKCS1v15(), hashes.SHA256())
                verified_sig = True
                break
            except (InvalidSignature, UnauthenticatedError, ValueError):
                continue
        if not verified_sig:
            raise UnauthenticatedError("OIDC ID token RSA signature verification failed")
    elif alg == "HS256":
        if not hs256_secret:
            raise UnauthenticatedError("HS256 shared secret missing for OIDC verification")
        expected = hmac.new(hs256_secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, sig_bytes):
            raise UnauthenticatedError("OIDC ID token HMAC signature verification failed")
    else:
        raise UnauthenticatedError(f"Unsupported or disallowed OIDC token algorithm '{alg}'")

    now = int(time.time())
    iss = str(payload.get("iss", "")).rstrip("/")
    if not issuer or iss != issuer.rstrip("/"):
        raise UnauthenticatedError("OIDC token issuer mismatch")

    aud_raw = payload.get("aud")
    aud_list = [str(x) for x in aud_raw] if isinstance(aud_raw, list) else [str(aud_raw or "")]
    if not client_id or client_id not in aud_list:
        raise UnauthenticatedError("OIDC token audience mismatch")

    exp = payload.get("exp")
    if not isinstance(exp, int) or isinstance(exp, bool) or exp <= now:
        raise UnauthenticatedError("OIDC ID token has expired")

    nonce = str(payload.get("nonce", ""))
    if not expected_nonce or not hmac.compare_digest(nonce, expected_nonce):
        raise UnauthenticatedError("OIDC ID token nonce mismatch")

    if payload.get("email_verified") is not True:
        raise UnauthenticatedError("OIDC email must be verified by identity provider")

    email = str(payload.get("email", "")).strip().lower()
    sub = str(payload.get("sub", "")).strip()
    if not email or "@" not in email or not sub:
        raise UnauthenticatedError("OIDC token missing required email or subject claims")

    raw_name = payload.get("name")
    clean_name = str(raw_name).strip() if isinstance(raw_name, str) and raw_name.strip() else None
    return OidcVerifiedClaims(
        issuer=iss,
        sub=sub,
        email=email,
        name=clean_name,
        nonce=nonce,
    )


def safe_jit_role(raw_role: str) -> str:
    """Resolve configured JIT default role while blocking privilege escalation to admin."""
    clean = raw_role.strip().lower()
    return clean if clean in _ALLOWED_JIT_ROLES else "analyst"


class HttpxOidcAdapter:
    """Generic HTTP OIDC code-exchange and JWKS verifier reading credentials from env vars."""

    def __init__(
        self,
        *,
        settings: OidcSettings,
        client_factory: Callable[[], httpx.Client] | None = None,
    ) -> None:
        self._settings = settings
        self._client_factory = client_factory or (lambda: httpx.Client(timeout=10.0))

    def exchange_code_for_claims(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str,
        expected_nonce: str,
    ) -> OidcVerifiedClaims:
        if not self._settings.token_endpoint or not self._settings.issuer:
            raise ValidationError("OIDC token_endpoint and issuer must be configured")

        hs_secret_val = (
            os.environ.get(self._settings.shared_hs256_secret_env, "")
            if self._settings.shared_hs256_secret_env
            else ""
        )
        if not self._settings.jwks_uri and not hs_secret_val:
            raise ValidationError("OIDC requires jwks_uri or shared_hs256_secret_env")

        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self._settings.client_id,
            "code_verifier": code_verifier,
        }
        if self._settings.client_secret_env:
            secret_val = os.environ.get(self._settings.client_secret_env, "")
            if secret_val:
                form["client_secret"] = secret_val

        with self._client_factory() as client:
            tok_resp = client.post(self._settings.token_endpoint, data=form)
            if tok_resp.status_code != 200:
                raise UnauthenticatedError("OIDC authorization code exchange failed")
            tok_payload = tok_resp.json()
            if not isinstance(tok_payload, Mapping) or not isinstance(
                tok_payload.get("id_token"), str
            ):
                raise UnauthenticatedError("OIDC provider response missing id_token")
            id_token = str(tok_payload["id_token"])

            jwks_payload: Mapping[str, Any] | None = None
            if self._settings.jwks_uri:
                jwks_resp = client.get(self._settings.jwks_uri)
                if jwks_resp.status_code != 200:
                    raise UnauthenticatedError("Failed to fetch OIDC provider JWKS")
                raw_jwks = jwks_resp.json()
                if isinstance(raw_jwks, Mapping):
                    jwks_payload = raw_jwks

        return verify_oidc_id_token(
            id_token=id_token,
            issuer=self._settings.issuer,
            client_id=self._settings.client_id,
            expected_nonce=expected_nonce,
            jwks=jwks_payload,
            hs256_secret=hs_secret_val.encode("utf-8") if hs_secret_val else None,
        )

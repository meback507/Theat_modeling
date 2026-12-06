"""Per-tenant envelope encryption primitives (HKDF KEK + AES-256-GCM versioned DEKs).

Requirements: FR-A-6, NFR-1, NFR-14.
"""

from __future__ import annotations

import hashlib
import os
import struct
import uuid
from collections.abc import Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from tmp.core.common.exceptions import ValidationError

ENVELOPE_MAGIC = b"TMPK1"
_HEADER_FMT = ">5sI"
_HEADER_LEN = struct.calcsize(_HEADER_FMT)
_NONCE_LEN = 12
_KEY_LEN = 32
_DEFAULT_KEK_SALT = b"tmp-master-kek-salt-v1"
_DEFAULT_KEK_INFO = b"tmp-kek-v1"


def derive_kek(
    master_key: bytes,
    *,
    salt: bytes = _DEFAULT_KEK_SALT,
    info: bytes = _DEFAULT_KEK_INFO,
) -> bytes:
    """Derive a 256-bit Key Encryption Key (KEK) from the deployment master secret."""
    if len(master_key) < 16:
        raise ValidationError("Master secret key must be at least 16 bytes for KEK derivation")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=_KEY_LEN,
        salt=salt,
        info=info,
    ).derive(master_key)


def generate_tenant_dek() -> bytes:
    """Generate a cryptographically random 256-bit tenant Data Encryption Key (DEK)."""
    return os.urandom(_KEY_LEN)


def dek_fingerprint(wrapped_dek: bytes) -> str:
    """Return a non-secret 16-hex-character SHA-256 tag identifying a wrapped DEK."""
    return hashlib.sha256(wrapped_dek).hexdigest()[:16]


def _dek_aad(*, tenant_id: uuid.UUID, key_version: int) -> bytes:
    return f"tmp:dek:{tenant_id}:v{key_version}".encode()


def _payload_aad(*, purpose: str, tenant_id: uuid.UUID, key_version: int) -> bytes:
    clean_purpose = purpose.strip()
    if not clean_purpose:
        raise ValidationError("Encryption purpose must not be empty")
    return f"tmp:{clean_purpose}:{tenant_id}:v{key_version}".encode()


def wrap_dek(
    *,
    kek: bytes,
    dek: bytes,
    tenant_id: uuid.UUID,
    key_version: int,
) -> bytes:
    """Wrap a tenant DEK using AES-256-GCM authenticated against `(tenant_id, key_version)`."""
    if len(kek) != _KEY_LEN or len(dek) != _KEY_LEN:
        raise ValidationError("KEK and DEK must both be 32-byte keys")
    if key_version < 1:
        raise ValidationError("Key version must be >= 1")
    nonce = os.urandom(_NONCE_LEN)
    aad = _dek_aad(tenant_id=tenant_id, key_version=key_version)
    return nonce + AESGCM(kek).encrypt(nonce, dek, aad)


def unwrap_dek(
    *,
    kek: bytes,
    wrapped_dek: bytes,
    tenant_id: uuid.UUID,
    key_version: int,
) -> bytes:
    """Unwrap a tenant DEK, failing closed on cross-tenant or tampered envelopes."""
    if len(kek) != _KEY_LEN:
        raise ValidationError("KEK must be a 32-byte key")
    if key_version < 1 or len(wrapped_dek) <= _NONCE_LEN:
        raise ValidationError("Invalid wrapped tenant DEK envelope")
    nonce, body = wrapped_dek[:_NONCE_LEN], wrapped_dek[_NONCE_LEN:]
    aad = _dek_aad(tenant_id=tenant_id, key_version=key_version)
    try:
        dek = AESGCM(kek).decrypt(nonce, body, aad)
    except Exception as exc:
        raise ValidationError("Failed to unwrap tenant DEK") from exc
    if len(dek) != _KEY_LEN:
        raise ValidationError("Unwrapped tenant DEK has invalid key length")
    return dek


def inspect_envelope_key_version(ciphertext: bytes) -> int | None:
    """Return the envelope key_version if `ciphertext` uses TMPK1 framing, else None."""
    if len(ciphertext) < _HEADER_LEN:
        return None
    magic, version = struct.unpack(_HEADER_FMT, ciphertext[:_HEADER_LEN])
    if magic != ENVELOPE_MAGIC or version < 1:
        return None
    return int(version)


def encrypt_tenant_payload(
    *,
    dek: bytes,
    plaintext: bytes,
    tenant_id: uuid.UUID,
    key_version: int,
    purpose: str,
) -> bytes:
    """Encrypt bytes under a versioned per-tenant DEK bound to `(purpose, tenant_id, version)`."""
    if len(dek) != _KEY_LEN:
        raise ValidationError("Tenant DEK must be 32 bytes")
    if key_version < 1:
        raise ValidationError("Key version must be >= 1")
    nonce = os.urandom(_NONCE_LEN)
    aad = _payload_aad(purpose=purpose, tenant_id=tenant_id, key_version=key_version)
    ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return struct.pack(_HEADER_FMT, ENVELOPE_MAGIC, key_version) + nonce + ct


def decrypt_tenant_payload(
    *,
    ciphertext: bytes,
    key_resolver: Callable[[int], bytes],
    tenant_id: uuid.UUID,
    purpose: str,
) -> tuple[bytes, int]:
    """Decrypt a versioned per-tenant envelope using `key_resolver(key_version)`."""
    if len(ciphertext) <= _HEADER_LEN + _NONCE_LEN:
        raise ValidationError("Invalid encrypted tenant payload")
    magic, version = struct.unpack(_HEADER_FMT, ciphertext[:_HEADER_LEN])
    if magic != ENVELOPE_MAGIC or version < 1:
        raise ValidationError("Unsupported encrypted tenant payload header")
    nonce = ciphertext[_HEADER_LEN : _HEADER_LEN + _NONCE_LEN]
    body = ciphertext[_HEADER_LEN + _NONCE_LEN :]
    try:
        dek = key_resolver(int(version))
        if len(dek) != _KEY_LEN:
            raise ValidationError("Resolved tenant DEK has invalid length")
        aad = _payload_aad(purpose=purpose, tenant_id=tenant_id, key_version=int(version))
        plaintext = AESGCM(dek).decrypt(nonce, body, aad)
    except ValidationError:
        raise
    except KeyError as exc:
        raise ValidationError(f"Tenant DEK version {version} was not found") from exc
    except Exception as exc:
        raise ValidationError("Failed to decrypt tenant payload") from exc
    return plaintext, int(version)

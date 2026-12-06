"""Unit tests for Step 46 per-tenant HKDF/AES-256-GCM envelope crypto primitives.

Requirements: FR-A-6, NFR-1, NFR-14.
"""

from __future__ import annotations

import uuid

import pytest

from tmp.core.common.crypto import (
    decrypt_tenant_payload,
    dek_fingerprint,
    derive_kek,
    encrypt_tenant_payload,
    generate_tenant_dek,
    inspect_envelope_key_version,
    unwrap_dek,
    wrap_dek,
)
from tmp.core.common.exceptions import ValidationError


def test_FR_A_6_NFR_1_kek_wrap_and_cross_tenant_aad_isolation() -> None:
    """NFR-1/FR-A-6: KEK wrapping and envelope encryption bind tightly to tenant_id and version."""
    master = b"step46-test-master-secret-at-least-32-bytes"
    kek = derive_kek(master)
    assert len(kek) == 32
    assert derive_kek(master) == kek

    with pytest.raises(ValidationError, match=r"(?i)master"):
        derive_kek(b"too-short")

    tenant_a = uuid.UUID("01a24b6a-df63-7bb7-8e08-ba4e68d7f928")
    tenant_b = uuid.UUID("01a24b6a-dfcf-74c7-b702-e7e8830782c9")

    dek_a_v1 = generate_tenant_dek()
    dek_a_v2 = generate_tenant_dek()
    dek_b_v1 = generate_tenant_dek()
    assert len(dek_a_v1) == 32
    assert dek_a_v1 != dek_b_v1

    wrapped_a_v1 = wrap_dek(kek=kek, dek=dek_a_v1, tenant_id=tenant_a, key_version=1)
    wrapped_a_v2 = wrap_dek(kek=kek, dek=dek_a_v2, tenant_id=tenant_a, key_version=2)
    assert len(dek_fingerprint(wrapped_a_v1)) == 16

    assert (
        unwrap_dek(kek=kek, wrapped_dek=wrapped_a_v1, tenant_id=tenant_a, key_version=1) == dek_a_v1
    )

    # Cross-tenant unwrap or wrong version unwrap must fail authentication
    with pytest.raises(ValidationError, match=r"(?i)unwrap|decrypt"):
        unwrap_dek(kek=kek, wrapped_dek=wrapped_a_v1, tenant_id=tenant_b, key_version=1)

    with pytest.raises(ValidationError, match=r"(?i)unwrap|decrypt"):
        unwrap_dek(kek=kek, wrapped_dek=wrapped_a_v1, tenant_id=tenant_a, key_version=2)

    # Envelope encryption binds purpose + tenant_id + key_version
    ct_v1 = encrypt_tenant_payload(
        dek=dek_a_v1,
        plaintext=b"JBSWY3DPEHPK3PXP",
        tenant_id=tenant_a,
        key_version=1,
        purpose="totp",
    )
    ct_v2 = encrypt_tenant_payload(
        dek=dek_a_v2,
        plaintext=b"SECOND-SECRET",
        tenant_id=tenant_a,
        key_version=2,
        purpose="totp",
    )
    assert inspect_envelope_key_version(ct_v1) == 1
    assert inspect_envelope_key_version(ct_v2) == 2
    assert inspect_envelope_key_version(b"legacy-raw-blob") is None

    # Versioned resolver decrypts both v1 and v2 ciphertexts after online rotation
    keyring_a = {1: dek_a_v1, 2: dek_a_v2}
    pt1, ver1 = decrypt_tenant_payload(
        ciphertext=ct_v1,
        key_resolver=keyring_a.__getitem__,
        tenant_id=tenant_a,
        purpose="totp",
    )
    assert pt1 == b"JBSWY3DPEHPK3PXP"
    assert ver1 == 1

    pt2, ver2 = decrypt_tenant_payload(
        ciphertext=ct_v2,
        key_resolver=keyring_a.__getitem__,
        tenant_id=tenant_a,
        purpose="totp",
    )
    assert pt2 == b"SECOND-SECRET"
    assert ver2 == 2

    # Cross-tenant decryption attempt fails even if given Tenant A's key ring or Tenant B's DEK
    with pytest.raises(ValidationError, match=r"(?i)decrypt"):
        decrypt_tenant_payload(
            ciphertext=ct_v1,
            key_resolver=keyring_a.__getitem__,
            tenant_id=tenant_b,
            purpose="totp",
        )
    with pytest.raises(ValidationError, match=r"(?i)decrypt"):
        decrypt_tenant_payload(
            ciphertext=ct_v1,
            key_resolver={1: dek_b_v1}.__getitem__,
            tenant_id=tenant_a,
            purpose="totp",
        )

    # Purpose binding prevents cross-purpose ciphertext transplantation
    with pytest.raises(ValidationError, match=r"(?i)decrypt"):
        decrypt_tenant_payload(
            ciphertext=ct_v1,
            key_resolver=keyring_a.__getitem__,
            tenant_id=tenant_a,
            purpose="artifact",
        )
    assert (
        unwrap_dek(kek=kek, wrapped_dek=wrapped_a_v2, tenant_id=tenant_a, key_version=2) == dek_a_v2
    )

    # Edge-case guards across wrap/unwrap/encrypt/decrypt primitives
    with pytest.raises(ValidationError, match=r"(?i)32-byte"):
        wrap_dek(kek=b"short", dek=dek_a_v1, tenant_id=tenant_a, key_version=1)
    with pytest.raises(ValidationError, match=r"(?i)version"):
        wrap_dek(kek=kek, dek=dek_a_v1, tenant_id=tenant_a, key_version=0)
    with pytest.raises(ValidationError, match=r"(?i)32-byte"):
        unwrap_dek(kek=b"short", wrapped_dek=wrapped_a_v1, tenant_id=tenant_a, key_version=1)
    with pytest.raises(ValidationError, match=r"(?i)envelope"):
        unwrap_dek(kek=kek, wrapped_dek=b"tiny", tenant_id=tenant_a, key_version=1)
    with pytest.raises(ValidationError, match=r"(?i)purpose"):
        encrypt_tenant_payload(
            dek=dek_a_v1,
            plaintext=b"abc",
            tenant_id=tenant_a,
            key_version=1,
            purpose="   ",
        )
    with pytest.raises(ValidationError, match=r"(?i)32 bytes"):
        encrypt_tenant_payload(
            dek=b"short",
            plaintext=b"abc",
            tenant_id=tenant_a,
            key_version=1,
            purpose="totp",
        )
    with pytest.raises(ValidationError, match=r"(?i)version"):
        encrypt_tenant_payload(
            dek=dek_a_v1,
            plaintext=b"abc",
            tenant_id=tenant_a,
            key_version=0,
            purpose="totp",
        )
    assert inspect_envelope_key_version(b"short") is None
    with pytest.raises(ValidationError, match=r"(?i)invalid"):
        decrypt_tenant_payload(
            ciphertext=b"short",
            key_resolver=keyring_a.__getitem__,
            tenant_id=tenant_a,
            purpose="totp",
        )
    with pytest.raises(ValidationError, match=r"(?i)header"):
        decrypt_tenant_payload(
            ciphertext=b"BADHDR\x00\x00\x01" + b"x" * 20,
            key_resolver=keyring_a.__getitem__,
            tenant_id=tenant_a,
            purpose="totp",
        )
    with pytest.raises(ValidationError, match=r"(?i)not found"):
        decrypt_tenant_payload(
            ciphertext=ct_v2,
            key_resolver={1: dek_a_v1}.__getitem__,
            tenant_id=tenant_a,
            purpose="totp",
        )
    with pytest.raises(ValidationError, match=r"(?i)invalid length"):
        decrypt_tenant_payload(
            ciphertext=ct_v1,
            key_resolver=lambda _v: b"short-dek",
            tenant_id=tenant_a,
            purpose="totp",
        )

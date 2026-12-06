"""Per-tenant DEK envelope lifecycle, online rotation, and tenant operational summaries.

Requirements: FR-A-6, FR-S-2, FR-S-4, NFR-1, NFR-14.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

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
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import ServiceUnavailableError, ValidationError
from tmp.core.model.auth import decrypt_totp_secret
from tmp.core.model.orm import (
    AuditLogORM,
    ExportORM,
    InputORM,
    ModelVersionORM,
    ProjectORM,
    RunORM,
    TenantKeyORM,
    ThreatORM,
    UserORM,
)
from tmp.core.model.repos_identity import PlatformRepository


class TenantKeyMetadataDTO(BaseModel):
    """Non-secret metadata view of one per-tenant DEK version (`FR-A-6`, `NFR-1`)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    key_version: int
    algorithm: str
    dek_fingerprint: str
    status: str
    created_by: uuid.UUID | None = None
    created_at: dt.datetime
    rotated_at: dt.datetime | None = None


class TenantKeyRotationResultDTO(BaseModel):
    """Result returned by online tenant DEK rotation (`FR-A-6`, `FR-S-4`)."""

    new_key: TenantKeyMetadataDTO
    previous_version: int | None = None
    totp_secrets_rotated: int = 0
    rotated_at: dt.datetime


class TenantOpsSummaryDTO(BaseModel):
    """Tenant-scoped operational posture & backup metadata summary (`FR-S-2`, `FR-S-4`, `NFR-1`)."""

    tenant_id: uuid.UUID
    active_key_version: int | None = None
    key_versions_total: int = 0
    retention_settings: dict[str, Any] = Field(default_factory=dict)
    counts: dict[str, int] = Field(default_factory=dict)
    generated_at: dt.datetime


def _to_key_dto(row: TenantKeyORM) -> TenantKeyMetadataDTO:
    return TenantKeyMetadataDTO(
        id=row.id,
        tenant_id=row.tenant_id,
        key_version=row.key_version,
        algorithm=row.algorithm,
        dek_fingerprint=row.dek_fingerprint,
        status=row.status,
        created_by=row.created_by,
        created_at=row.created_at,
        rotated_at=row.rotated_at,
    )


class TenantKeyService:
    """Manages per-tenant wrapped DEKs, envelope crypto, key rotation, and ops metrics."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        master_secret: bytes,
    ) -> None:
        self._factory = session_factory
        self._master_secret = master_secret

    def _require_factory(self) -> sessionmaker[Session]:
        if self._factory is None:
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._factory

    def _kek(self) -> bytes:
        return derive_kek(self._master_secret)

    def ensure_active_key_in_session(
        self,
        session: Session,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID | None = None,
    ) -> tuple[TenantKeyORM, bytes]:
        """Return active `(TenantKeyORM, plaintext_dek)` for `tenant_id`, creating v1 if absent."""
        tid = require_tenant_id(session)
        if tid != tenant_id:
            raise ValidationError("Session tenant does not match requested key tenant")
        existing = session.scalar(
            select(TenantKeyORM)
            .where(TenantKeyORM.tenant_id == tid, TenantKeyORM.status == "active")
            .order_by(TenantKeyORM.key_version.desc())
            .limit(1)
        )
        kek = self._kek()
        if existing is not None:
            dek = unwrap_dek(
                kek=kek,
                wrapped_dek=existing.wrapped_dek,
                tenant_id=tid,
                key_version=existing.key_version,
            )
            return existing, dek

        max_ver = int(
            session.scalar(
                select(func.coalesce(func.max(TenantKeyORM.key_version), 0)).where(
                    TenantKeyORM.tenant_id == tid
                )
            )
            or 0
        )
        next_ver = max_ver + 1
        dek = generate_tenant_dek()
        wrapped = wrap_dek(kek=kek, dek=dek, tenant_id=tid, key_version=next_ver)
        row = TenantKeyORM(
            tenant_id=tid,
            key_version=next_ver,
            algorithm="AES-256-GCM",
            wrapped_dek=wrapped,
            dek_fingerprint=dek_fingerprint(wrapped),
            status="active",
            created_by=actor_user_id,
        )
        session.add(row)
        session.flush()
        return row, dek

    def unwrap_version_in_session(
        self,
        session: Session,
        *,
        tenant_id: uuid.UUID,
        key_version: int,
    ) -> bytes:
        """Unwrap an active or retired per-tenant DEK by version (revoked keys rejected)."""
        tid = require_tenant_id(session)
        if tid != tenant_id:
            raise ValidationError("Session tenant does not match requested key tenant")
        row = session.scalar(
            select(TenantKeyORM)
            .where(TenantKeyORM.tenant_id == tid, TenantKeyORM.key_version == key_version)
            .limit(1)
        )
        if row is None or row.status == "revoked":
            raise ValidationError(f"Tenant DEK version {key_version} is unavailable or revoked")
        return unwrap_dek(
            kek=self._kek(),
            wrapped_dek=row.wrapped_dek,
            tenant_id=tid,
            key_version=row.key_version,
        )

    def list_keys(self, *, tenant_id: uuid.UUID) -> list[TenantKeyMetadataDTO]:
        """List non-secret metadata for all key versions belonging to `tenant_id`."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            rows = list(
                session.scalars(select(TenantKeyORM).order_by(TenantKeyORM.key_version.asc())).all()
            )
            return [_to_key_dto(r) for r in rows]

    def encrypt_for_tenant(
        self,
        *,
        tenant_id: uuid.UUID,
        plaintext: bytes,
        purpose: str,
        actor_user_id: uuid.UUID | None = None,
    ) -> tuple[bytes, int]:
        """Encrypt payload under the tenant's active DEK, provisioning v1 if needed."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            key_row, dek = self.ensure_active_key_in_session(
                session,
                tenant_id=tenant_id,
                actor_user_id=actor_user_id,
            )
            ciphertext = encrypt_tenant_payload(
                dek=dek,
                plaintext=plaintext,
                tenant_id=tenant_id,
                key_version=key_row.key_version,
                purpose=purpose,
            )
            session.commit()
            return ciphertext, key_row.key_version

    def decrypt_for_tenant(
        self,
        *,
        tenant_id: uuid.UUID,
        ciphertext: bytes,
        purpose: str,
    ) -> tuple[bytes, int]:
        """Decrypt payload using the embedded key version from `tenant_id`'s key ring."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            return decrypt_tenant_payload(
                ciphertext=ciphertext,
                key_resolver=lambda ver: self.unwrap_version_in_session(
                    session,
                    tenant_id=tenant_id,
                    key_version=ver,
                ),
                tenant_id=tenant_id,
                purpose=purpose,
            )

    def decrypt_totp(
        self,
        *,
        tenant_id: uuid.UUID,
        ciphertext: bytes,
        legacy_secret_key: bytes,
    ) -> str:
        """Decrypt either TMPK1 per-tenant envelope TOTP secret or legacy `tmp-totp-v1` blob."""
        version = inspect_envelope_key_version(ciphertext)
        if version is None:
            return decrypt_totp_secret(ciphertext, legacy_secret_key)
        plaintext, _ = self.decrypt_for_tenant(
            tenant_id=tenant_id,
            ciphertext=ciphertext,
            purpose="totp",
        )
        return plaintext.decode("utf-8")

    def rotate_key(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        reencrypt_user_totp: bool = True,
        legacy_secret_key: bytes | None = None,
    ) -> TenantKeyRotationResultDTO:
        """Rotate tenant active DEK online, retiring prior key and upgrading TOTP blobs."""
        now = dt.datetime.now(dt.UTC)
        legacy_key = legacy_secret_key or self._master_secret
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            if tid != tenant_id:
                raise ValidationError("Session tenant does not match target key tenant")

            existing_rows = list(
                session.scalars(
                    select(TenantKeyORM).order_by(TenantKeyORM.key_version.desc())
                ).all()
            )
            previous_active = next((r for r in existing_rows if r.status == "active"), None)
            prev_ver = previous_active.key_version if previous_active is not None else None
            max_ver = max((r.key_version for r in existing_rows), default=0)

            old_deks: dict[int, bytes] = {}
            kek = self._kek()
            for r in existing_rows:
                if r.status != "revoked":
                    old_deks[r.key_version] = unwrap_dek(
                        kek=kek,
                        wrapped_dek=r.wrapped_dek,
                        tenant_id=tid,
                        key_version=r.key_version,
                    )
                if r.status == "active":
                    r.status = "retired"
                    r.rotated_at = now

            new_ver = max_ver + 1
            new_dek = generate_tenant_dek()
            new_wrapped = wrap_dek(kek=kek, dek=new_dek, tenant_id=tid, key_version=new_ver)
            new_row = TenantKeyORM(
                tenant_id=tid,
                key_version=new_ver,
                algorithm="AES-256-GCM",
                wrapped_dek=new_wrapped,
                dek_fingerprint=dek_fingerprint(new_wrapped),
                status="active",
                created_by=actor_user_id,
                created_at=now,
            )
            session.add(new_row)
            session.flush()

            totp_rotated = 0
            if reencrypt_user_totp:
                users = list(
                    session.scalars(
                        select(UserORM).where(UserORM.totp_secret_enc.is_not(None))
                    ).all()
                )
                for user in users:
                    blob = user.totp_secret_enc
                    if blob is None:
                        continue
                    env_ver = inspect_envelope_key_version(blob)
                    if env_ver is not None:
                        plain_bytes, _ = decrypt_tenant_payload(
                            ciphertext=blob,
                            key_resolver=old_deks.__getitem__,
                            tenant_id=tid,
                            purpose="totp",
                        )
                    else:
                        plain_bytes = decrypt_totp_secret(blob, legacy_key).encode("utf-8")
                    user.totp_secret_enc = encrypt_tenant_payload(
                        dek=new_dek,
                        plaintext=plain_bytes,
                        tenant_id=tid,
                        key_version=new_ver,
                        purpose="totp",
                    )
                    totp_rotated += 1

            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.keys.rotated",
                    target_kind="tenant_keys",
                    target_id=new_row.id,
                    summary={
                        "new_version": new_ver,
                        "previous_version": prev_ver,
                        "dek_fingerprint": new_row.dek_fingerprint,
                        "totp_secrets_rotated": totp_rotated,
                    },
                )
            )
            session.commit()
            return TenantKeyRotationResultDTO(
                new_key=_to_key_dto(new_row),
                previous_version=prev_ver,
                totp_secrets_rotated=totp_rotated,
                rotated_at=now,
            )

    def get_tenant_ops_summary(self, *, tenant_id: uuid.UUID) -> TenantOpsSummaryDTO:
        """Return RLS-scoped operational metrics & retention configuration for `tenant_id`."""
        now = dt.datetime.now(dt.UTC)
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            keys = list(
                session.scalars(
                    select(TenantKeyORM).order_by(TenantKeyORM.key_version.desc())
                ).all()
            )
            active_ver = next((k.key_version for k in keys if k.status == "active"), None)
            ret_row = PlatformRepository(session).get_setting("retention")
            ret_val = dict(ret_row.value) if ret_row and isinstance(ret_row.value, dict) else {}

            def _count(model: Any) -> int:
                return int(session.scalar(select(func.count()).select_from(model)) or 0)

            counts = {
                "users": _count(UserORM),
                "projects": _count(ProjectORM),
                "inputs": _count(InputORM),
                "runs": _count(RunORM),
                "model_versions": _count(ModelVersionORM),
                "threats": _count(ThreatORM),
                "exports": _count(ExportORM),
                "audit_log": _count(AuditLogORM),
                "tenant_keys": len(keys),
            }
            return TenantOpsSummaryDTO(
                tenant_id=tid,
                active_key_version=active_ver,
                key_versions_total=len(keys),
                retention_settings=ret_val,
                counts=counts,
                generated_at=now,
            )

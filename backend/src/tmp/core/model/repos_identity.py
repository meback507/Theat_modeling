"""Repositories for tenants, identity/access, and platform audit/settings aggregates.

Requirements: FR-A-1, FR-A-4, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import Role
from tmp.core.model.orm import (
    ApiTokenORM,
    AuditLogORM,
    ProjectMemberORM,
    SettingORM,
    TenantORM,
    UserORM,
)


class TenantRepository:
    """Repository for tenant records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create(self, *, name: str) -> TenantORM:
        tenant = TenantORM(id=uuid7(), name=name)
        self._session.add(tenant)
        self._session.flush()
        return tenant

    def get(self, tenant_id: uuid.UUID) -> TenantORM | None:
        stmt = select(TenantORM).where(TenantORM.id == tenant_id)
        return self._session.scalar(stmt)


class UserRepository:
    """Repository for users, project role memberships, and API tokens."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_user(
        self,
        *,
        email: str,
        name: str | None = None,
        password_hash: str | None = None,
        totp_secret_enc: bytes | None = None,
        role: Role = Role.ANALYST,
        is_active: bool = True,
    ) -> UserORM:
        tid = require_tenant_id(self._session)
        user = UserORM(
            id=uuid7(),
            tenant_id=tid,
            email=email.strip().lower(),
            name=name,
            password_hash=password_hash,
            totp_secret_enc=totp_secret_enc,
            role=role,
            is_active=is_active,
        )
        self._session.add(user)
        self._session.flush()
        return user

    def get_user(self, user_id: uuid.UUID) -> UserORM | None:
        return self._session.scalar(select(UserORM).where(UserORM.id == user_id))

    def lookup_by_email_system(self, email: str) -> UserORM | None:
        """System-session login lookup by globally unique email."""
        return self._session.scalar(select(UserORM).where(UserORM.email == email.strip().lower()))

    def list_users(self) -> list[UserORM]:
        return list(self._session.scalars(select(UserORM).order_by(UserORM.created_at)).all())

    def create_api_token(
        self,
        *,
        user_id: uuid.UUID,
        name: str | None,
        token_hash: str,
        scopes: list[str],
        expires_at: dt.datetime | None = None,
    ) -> ApiTokenORM:
        tid = require_tenant_id(self._session)
        token = ApiTokenORM(
            id=uuid7(),
            tenant_id=tid,
            user_id=user_id,
            name=name,
            token_hash=token_hash,
            scopes=scopes,
            expires_at=expires_at,
        )
        self._session.add(token)
        self._session.flush()
        return token

    def get_api_token(self, token_id: uuid.UUID) -> ApiTokenORM | None:
        return self._session.scalar(select(ApiTokenORM).where(ApiTokenORM.id == token_id))

    def lookup_api_token_by_hash_system(self, token_hash: str) -> ApiTokenORM | None:
        """System-session bearer token lookup by SHA-256 digest."""
        return self._session.scalar(select(ApiTokenORM).where(ApiTokenORM.token_hash == token_hash))

    def list_api_tokens(self, *, user_id: uuid.UUID | None = None) -> list[ApiTokenORM]:
        stmt = select(ApiTokenORM)
        if user_id is not None:
            stmt = stmt.where(ApiTokenORM.user_id == user_id)
        return list(self._session.scalars(stmt).all())

    def delete_api_token(self, token: ApiTokenORM) -> None:
        self._session.delete(token)
        self._session.flush()

    def add_project_member(
        self,
        *,
        project_id: uuid.UUID,
        user_id: uuid.UUID,
        role: Role,
    ) -> ProjectMemberORM:
        tid = require_tenant_id(self._session)
        member = ProjectMemberORM(
            tenant_id=tid,
            project_id=project_id,
            user_id=user_id,
            role=role,
        )
        self._session.add(member)
        self._session.flush()
        return member

    def list_project_members(self, project_id: uuid.UUID) -> list[ProjectMemberORM]:
        stmt = select(ProjectMemberORM).where(ProjectMemberORM.project_id == project_id)
        return list(self._session.scalars(stmt).all())


class PlatformRepository:
    """Repository for immutable audit log entries and tenant settings."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def append_audit(
        self,
        *,
        actor: uuid.UUID | None,
        action: str,
        target_kind: str | None = None,
        target_id: uuid.UUID | None = None,
        summary: dict[str, Any] | None = None,
    ) -> AuditLogORM:
        tid = require_tenant_id(self._session)
        row = AuditLogORM(
            tenant_id=tid,
            actor=actor,
            action=action,
            target_kind=target_kind,
            target_id=target_id,
            summary=summary,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_audit(self) -> list[AuditLogORM]:
        return list(self._session.scalars(select(AuditLogORM).order_by(AuditLogORM.id)).all())

    def set_setting(self, *, key: str, value: Any) -> SettingORM:
        tid = require_tenant_id(self._session)
        existing = self._session.scalar(
            select(SettingORM).where(SettingORM.tenant_id == tid, SettingORM.key == key)
        )
        if existing is not None:
            existing.value = value
            self._session.flush()
            return existing
        row = SettingORM(tenant_id=tid, key=key, value=value)
        self._session.add(row)
        self._session.flush()
        return row

    def get_setting(self, key: str) -> SettingORM | None:
        return self._session.scalar(select(SettingORM).where(SettingORM.key == key))

    def delete_setting(self, key: str) -> bool:
        tid = require_tenant_id(self._session)
        row = self._session.scalar(
            select(SettingORM).where(SettingORM.tenant_id == tid, SettingORM.key == key)
        )
        if row is None:
            return False
        self._session.delete(row)
        self._session.flush()
        return True

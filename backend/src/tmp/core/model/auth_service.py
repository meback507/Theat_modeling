"""Application services for authentication, RBAC users, API tokens, audit, and readiness.

Keeps SQLAlchemy isolated inside core/model while exposing typed DTOs to the API layer.
Requirements: FR-A-1, FR-A-3, FR-A-4, FR-A-5, FR-S-3.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import secrets
import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AuthSettings
from tmp.core.common.db import system_session, tenant_session
from tmp.core.common.exceptions import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    UnauthenticatedError,
    ValidationError,
)
from tmp.core.model.auth import (
    SessionRevocationStore,
    generate_api_token,
    hash_api_token,
    hash_password,
    sign_session_token,
    verify_password,
    verify_session_token,
    verify_totp_code,
    verify_totp_plaintext_secret,
)
from tmp.core.model.enums import Role
from tmp.core.model.oidc import (
    HttpxOidcAdapter,
    OidcAuthorizeRequest,
    OidcProviderAdapter,
    OidcReplayStore,
    OidcVerifiedClaims,
    create_oidc_authorize_request,
    safe_jit_role,
    verify_oidc_state_token,
)
from tmp.core.model.orm import AuditLogORM, TenantORM, UserORM
from tmp.core.model.repos_identity import PlatformRepository, TenantRepository, UserRepository
from tmp.core.model.tenant_keys import TenantKeyService


class Principal(BaseModel):
    """Authenticated caller context for a request."""

    user_id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    name: str | None
    role: Role
    auth_method: Literal["session", "bearer"]
    token_scopes: list[str] = []
    csrf_token: str | None = None
    session_jti: str | None = None
    session_exp: int | None = None


class LoginOutcome(BaseModel):
    """Result of successful password (+ optional TOTP) authentication."""

    principal: Principal
    session_token: str
    csrf_token: str


class UserDTO(BaseModel):
    """Safe user projection (never exposes password_hash or TOTP secret)."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    name: str | None
    role: Role
    is_active: bool
    totp_enabled: bool
    created_at: dt.datetime


class TokenDTO(BaseModel):
    """API token projection (never exposes raw secret or token_hash)."""

    id: uuid.UUID
    user_id: uuid.UUID
    name: str | None
    scopes: list[str]
    expires_at: dt.datetime | None
    last_used_at: dt.datetime | None


class TokenCreatedDTO(TokenDTO):
    """One-time response including the plaintext token secret."""

    secret: str


class UserUpdateOutcome(BaseModel):
    """Updated user plus redacted diff summary for audit logging."""

    user: UserDTO
    diff_summary: dict[str, Any]


def _require_factory(factory: sessionmaker[Session] | None) -> sessionmaker[Session]:
    if factory is None:
        raise ServiceUnavailableError("Database is not configured")
    return factory


class AuthService:
    """Handles password/TOTP login, cookie sessions, bearer tokens, and DB readiness."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        auth_settings: AuthSettings,
        secret_key: bytes,
        revocation_store: SessionRevocationStore,
        oidc_adapter: OidcProviderAdapter | None = None,
        tenant_key_service: TenantKeyService | None = None,
    ) -> None:
        self._factory = session_factory
        self._settings = auth_settings
        self._secret_key = secret_key
        self._revocations = revocation_store
        self._oidc_adapter = oidc_adapter
        self._tenant_key_service = tenant_key_service
        self._oidc_replay = OidcReplayStore()

    def set_oidc_adapter(self, adapter: OidcProviderAdapter) -> None:
        """Configure or override the OIDC code-exchange adapter (useful for tests/adapters)."""
        self._oidc_adapter = adapter

    @property
    def hmac_signing_key(self) -> bytes:
        """Expose configured server HMAC secret bytes for internal manifest signing."""
        return self._secret_key

    def _issue_session_login(self, user: UserORM) -> LoginOutcome:
        csrf_token = secrets.token_urlsafe(24)
        session_token = sign_session_token(
            user_id=user.id,
            tenant_id=user.tenant_id,
            role=user.role,
            csrf_token=csrf_token,
            secret_key=self._secret_key,
            ttl_seconds=self._settings.session_ttl_seconds,
        )
        principal = Principal(
            user_id=user.id,
            tenant_id=user.tenant_id,
            email=user.email,
            name=user.name,
            role=user.role,
            auth_method="session",
            csrf_token=csrf_token,
        )
        return LoginOutcome(
            principal=principal,
            session_token=session_token,
            csrf_token=csrf_token,
        )

    def authenticate_password(
        self,
        *,
        email: str,
        password: str,
        totp_code: str | None = None,
    ) -> LoginOutcome:
        factory = _require_factory(self._factory)
        with system_session(factory) as sys_sess:
            user = UserRepository(sys_sess).lookup_by_email_system(email)
            if user is None or not user.is_active:
                raise UnauthenticatedError("Email or password is incorrect")
            if not user.password_hash or not verify_password(password, user.password_hash):
                raise UnauthenticatedError("Email or password is incorrect")
            if user.totp_secret_enc is not None:
                totp_ok = False
                if totp_code:
                    if self._tenant_key_service is not None:
                        try:
                            plain_b32 = self._tenant_key_service.decrypt_totp(
                                tenant_id=user.tenant_id,
                                ciphertext=user.totp_secret_enc,
                                legacy_secret_key=self._secret_key,
                            )
                            totp_ok = verify_totp_plaintext_secret(plain_b32, totp_code)
                        except (ValidationError, ValueError):
                            totp_ok = False
                    else:
                        totp_ok = verify_totp_code(
                            user.totp_secret_enc, totp_code, self._secret_key
                        )
                if not totp_ok:
                    raise UnauthenticatedError("Invalid or missing verification code")
            return self._issue_session_login(user)

    def get_oidc_public_config(self) -> tuple[bool, str]:
        """Return whether OIDC SSO is enabled and its display provider name."""
        return bool(self._settings.oidc.enabled), self._settings.oidc.provider_name

    def needs_initial_setup(self) -> bool:
        """Return True only when the database has zero user accounts (FR-A-1)."""
        if self._factory is None:
            return False
        with system_session(self._factory) as sys_sess:
            count = sys_sess.scalar(select(func.count()).select_from(UserORM)) or 0
            return int(count) == 0

    def bootstrap_initial_admin(
        self,
        *,
        email: str,
        password: str,
        name: str | None = None,
        workspace_name: str = "default",
    ) -> LoginOutcome:
        """Atomically create the first tenant + Admin account when zero users exist (FR-A-1)."""
        factory = _require_factory(self._factory)
        clean_email = email.strip().lower()
        clean_name = name.strip() if name and name.strip() else None
        clean_workspace = workspace_name.strip() or "default"

        with system_session(factory) as sys_sess:
            # Serialize concurrent setup calls until initial user creation commits.
            sys_sess.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": 74001901})
            existing_users = sys_sess.scalar(select(func.count()).select_from(UserORM)) or 0
            if int(existing_users) > 0:
                raise ConflictError("Initial administrator account already exists")

            tenant = sys_sess.scalar(select(TenantORM).order_by(TenantORM.created_at))
            if tenant is None:
                tenant = TenantRepository(sys_sess).create(name=clean_workspace)
            tid = tenant.id

            sys_sess.info["tenant_id"] = tid
            sys_sess.execute(text("SET LOCAL ROLE tmp_runtime"))
            sys_sess.execute(
                text("SELECT set_config('app.tenant_id', :tid, true)"),
                {"tid": str(tid)},
            )
            user = UserRepository(sys_sess).create_user(
                email=clean_email,
                name=clean_name,
                password_hash=hash_password(password),
                role=Role.ADMIN,
                is_active=True,
            )
            sys_sess.commit()
            return self._issue_session_login(user)

    def begin_oidc_login(self, *, tenant_id: uuid.UUID | None = None) -> OidcAuthorizeRequest:
        """Create signed PKCE + nonce challenge URL when OIDC is enabled (FR-A-2)."""
        if not self._settings.oidc.enabled:
            raise NotFoundError("OIDC authentication is disabled")
        return create_oidc_authorize_request(
            settings=self._settings.oidc,
            secret_key=self._secret_key,
            tenant_id=tenant_id,
        )

    def authenticate_oidc(
        self,
        *,
        code: str,
        state: str,
    ) -> tuple[LoginOutcome, OidcVerifiedClaims]:
        """Verify OIDC state, exchange authorization code, and issue session cookies."""
        if not self._settings.oidc.enabled:
            raise NotFoundError("OIDC authentication is disabled")

        state_claims = verify_oidc_state_token(
            state,
            secret_key=self._secret_key,
            replay_store=self._oidc_replay,
        )
        adapter = self._oidc_adapter or HttpxOidcAdapter(settings=self._settings.oidc)
        verified = adapter.exchange_code_for_claims(
            code=code,
            code_verifier=state_claims.code_verifier,
            redirect_uri=self._settings.oidc.redirect_uri,
            expected_nonce=state_claims.nonce,
        )

        factory = _require_factory(self._factory)
        with system_session(factory) as sys_sess:
            repo = UserRepository(sys_sess)
            existing = repo.lookup_by_email_system(verified.email)
            if existing is not None:
                if not existing.is_active:
                    raise UnauthenticatedError("Account is inactive or disabled")
                if (
                    state_claims.tenant_id is not None
                    and existing.tenant_id != state_claims.tenant_id
                ):
                    raise UnauthenticatedError("Cross-tenant OIDC login denied")
                return self._issue_session_login(existing), verified

            if not self._settings.oidc.jit_provision:
                raise UnauthenticatedError("No active account provisioned for OIDC identity")

            target_tid = state_claims.tenant_id
            if target_tid is None:
                tenants = list(sys_sess.scalars(select(TenantORM).limit(2)).all())
                if len(tenants) != 1:
                    raise UnauthenticatedError("Tenant context required for OIDC JIT provisioning")
                target_tid = tenants[0].id
            elif TenantRepository(sys_sess).get(target_tid) is None:
                raise UnauthenticatedError("Target tenant was not found for OIDC login")

        jit_role = Role(safe_jit_role(self._settings.oidc.default_role))
        with tenant_session(factory, target_tid) as t_sess:
            created = UserRepository(t_sess).create_user(
                email=verified.email,
                name=verified.name,
                password_hash=None,
                role=jit_role,
                is_active=True,
            )
            t_sess.commit()
            return self._issue_session_login(created), verified

    def authenticate_session(self, session_token: str) -> Principal:
        claims = verify_session_token(session_token, secret_key=self._secret_key)
        if self._revocations.is_revoked(claims.jti):
            raise UnauthenticatedError("Session has been logged out")
        factory = _require_factory(self._factory)
        with tenant_session(factory, claims.tenant_id) as session:
            user = UserRepository(session).get_user(claims.user_id)
            if user is None or not user.is_active:
                raise UnauthenticatedError("Account is inactive or missing")
            return Principal(
                user_id=user.id,
                tenant_id=user.tenant_id,
                email=user.email,
                name=user.name,
                role=user.role,
                auth_method="session",
                csrf_token=claims.csrf_token,
                session_jti=claims.jti,
                session_exp=claims.exp,
            )

    def authenticate_bearer(self, raw_token: str) -> Principal:
        factory = _require_factory(self._factory)
        digest = hash_api_token(raw_token)
        with system_session(factory) as sys_sess:
            token = UserRepository(sys_sess).lookup_api_token_by_hash_system(digest)
            if token is None:
                raise UnauthenticatedError("Invalid API token")
            now = dt.datetime.now(dt.UTC)
            if token.expires_at is not None and token.expires_at <= now:
                raise UnauthenticatedError("API token has expired")
            token_id = token.id
            tenant_id = token.tenant_id
            user_id = token.user_id
            scopes = list(token.scopes)

        with tenant_session(factory, tenant_id) as session:
            repo = UserRepository(session)
            user = repo.get_user(user_id)
            if user is None or not user.is_active:
                raise UnauthenticatedError("Account is inactive or missing")
            db_token = repo.get_api_token(token_id)
            if db_token is not None:
                db_token.last_used_at = dt.datetime.now(dt.UTC)
            session.commit()
            return Principal(
                user_id=user.id,
                tenant_id=user.tenant_id,
                email=user.email,
                name=user.name,
                role=user.role,
                auth_method="bearer",
                token_scopes=scopes,
            )

    def logout(self, principal: Principal) -> None:
        if principal.session_jti is not None and principal.session_exp is not None:
            self._revocations.revoke(principal.session_jti, principal.session_exp)

    def check_database_ready(self) -> bool:
        if self._factory is None:
            return False
        try:
            with system_session(self._factory) as session:
                session.execute(text("SELECT 1"))
            return True
        except Exception:
            return False


class UserService:
    """Admin user management operations scoped to caller's tenant."""

    def __init__(self, session_factory: sessionmaker[Session] | None) -> None:
        self._factory = session_factory

    def list_users(self, *, tenant_id: uuid.UUID) -> list[UserDTO]:
        factory = _require_factory(self._factory)
        with tenant_session(factory, tenant_id) as session:
            users = UserRepository(session).list_users()
            return [
                UserDTO(
                    id=u.id,
                    tenant_id=u.tenant_id,
                    email=u.email,
                    name=u.name,
                    role=u.role,
                    is_active=u.is_active,
                    totp_enabled=u.totp_secret_enc is not None,
                    created_at=u.created_at,
                )
                for u in users
            ]

    def create_user(
        self,
        *,
        tenant_id: uuid.UUID,
        email: str,
        name: str | None,
        password: str,
        role: Role,
    ) -> UserDTO:
        factory = _require_factory(self._factory)
        with tenant_session(factory, tenant_id) as session:
            try:
                user = UserRepository(session).create_user(
                    email=email,
                    name=name,
                    password_hash=hash_password(password),
                    role=role,
                )
                session.commit()
            except IntegrityError as exc:
                raise ConflictError("A user with this email already exists") from exc
            return UserDTO(
                id=user.id,
                tenant_id=user.tenant_id,
                email=user.email,
                name=user.name,
                role=user.role,
                is_active=user.is_active,
                totp_enabled=user.totp_secret_enc is not None,
                created_at=user.created_at,
            )

    def update_user(
        self,
        *,
        tenant_id: uuid.UUID,
        user_id: uuid.UUID,
        role: Role | None = None,
        is_active: bool | None = None,
    ) -> UserUpdateOutcome:
        factory = _require_factory(self._factory)
        with tenant_session(factory, tenant_id) as session:
            user = UserRepository(session).get_user(user_id)
            if user is None:
                raise NotFoundError("User not found")
            diff: dict[str, Any] = {}
            if role is not None and role != user.role:
                diff["role"] = [user.role.value, role.value]
                user.role = role
            if is_active is not None and is_active != user.is_active:
                diff["is_active"] = [user.is_active, is_active]
                user.is_active = is_active
            session.commit()
            return UserUpdateOutcome(
                user=UserDTO(
                    id=user.id,
                    tenant_id=user.tenant_id,
                    email=user.email,
                    name=user.name,
                    role=user.role,
                    is_active=user.is_active,
                    totp_enabled=user.totp_secret_enc is not None,
                    created_at=user.created_at,
                ),
                diff_summary=diff,
            )


class TokenService:
    """API token lifecycle scoped by tenant and owner/admin rules."""

    def __init__(self, session_factory: sessionmaker[Session] | None) -> None:
        self._factory = session_factory

    def list_tokens(self, *, principal: Principal) -> list[TokenDTO]:
        factory = _require_factory(self._factory)
        with tenant_session(factory, principal.tenant_id) as session:
            target_uid = None if principal.role == Role.ADMIN else principal.user_id
            tokens = UserRepository(session).list_api_tokens(user_id=target_uid)
            return [
                TokenDTO(
                    id=t.id,
                    user_id=t.user_id,
                    name=t.name,
                    scopes=list(t.scopes),
                    expires_at=t.expires_at,
                    last_used_at=t.last_used_at,
                )
                for t in tokens
            ]

    def create_token(
        self,
        *,
        principal: Principal,
        name: str | None,
        scopes: list[str],
        expires_in_days: int | None = None,
    ) -> TokenCreatedDTO:
        factory = _require_factory(self._factory)
        raw_secret, digest = generate_api_token()
        expires_at = (
            dt.datetime.now(dt.UTC) + dt.timedelta(days=expires_in_days)
            if expires_in_days is not None
            else None
        )
        with tenant_session(factory, principal.tenant_id) as session:
            tok = UserRepository(session).create_api_token(
                user_id=principal.user_id,
                name=name,
                token_hash=digest,
                scopes=scopes,
                expires_at=expires_at,
            )
            session.commit()
            return TokenCreatedDTO(
                id=tok.id,
                user_id=tok.user_id,
                name=tok.name,
                scopes=list(tok.scopes),
                expires_at=tok.expires_at,
                last_used_at=tok.last_used_at,
                secret=raw_secret,
            )

    def revoke_token(self, *, principal: Principal, token_id: uuid.UUID) -> TokenDTO:
        factory = _require_factory(self._factory)
        with tenant_session(factory, principal.tenant_id) as session:
            repo = UserRepository(session)
            tok = repo.get_api_token(token_id)
            if tok is None:
                raise NotFoundError("API token not found")
            if tok.user_id != principal.user_id and principal.role != Role.ADMIN:
                raise ForbiddenError("Only the token owner or an admin can revoke this token")
            snapshot = TokenDTO(
                id=tok.id,
                user_id=tok.user_id,
                name=tok.name,
                scopes=list(tok.scopes),
                expires_at=tok.expires_at,
                last_used_at=tok.last_used_at,
            )
            repo.delete_api_token(tok)
            session.commit()
            return snapshot


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: object) -> str:
    text_val = "" if value is None else str(value)
    if text_val and text_val[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text_val
    return text_val


class AuditEntryDTO(BaseModel):
    """Typed immutable audit log row view (FR-A-5)."""

    id: int
    tenant_id: uuid.UUID
    actor: uuid.UUID | None = None
    action: str
    target_kind: str | None = None
    target_id: uuid.UUID | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    at: dt.datetime


class AuditPageDTO(BaseModel):
    """Cursor-paginated audit query result."""

    items: list[AuditEntryDTO]
    next_cursor: str | None = None
    total: int


class AuditService:
    """Immutable audit log writer and query/export service (FR-A-5)."""

    def __init__(self, session_factory: sessionmaker[Session] | None) -> None:
        self._factory = session_factory

    def record(
        self,
        *,
        tenant_id: uuid.UUID,
        actor: uuid.UUID | None,
        action: str,
        target_kind: str | None = None,
        target_id: uuid.UUID | None = None,
        summary: dict[str, Any] | None = None,
    ) -> None:
        if self._factory is None:
            return
        with tenant_session(self._factory, tenant_id) as session:
            PlatformRepository(session).append_audit(
                actor=actor,
                action=action,
                target_kind=target_kind,
                target_id=target_id,
                summary=summary,
            )
            session.commit()

    def list_entries(
        self,
        *,
        tenant_id: uuid.UUID,
        action: str | None = None,
        actor: uuid.UUID | None = None,
        target_kind: str | None = None,
        since: dt.datetime | None = None,
        until: dt.datetime | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> AuditPageDTO:
        factory = _require_factory(self._factory)
        clamped = max(1, min(200, limit))
        offset = 0
        if cursor is not None and cursor.strip():
            try:
                offset = max(0, int(cursor.strip()))
            except ValueError as exc:
                raise ValidationError("Invalid pagination cursor") from exc

        with tenant_session(factory, tenant_id) as session:
            filters: list[Any] = []
            if action:
                filters.append(AuditLogORM.action == action.strip())
            if actor is not None:
                filters.append(AuditLogORM.actor == actor)
            if target_kind:
                filters.append(AuditLogORM.target_kind == target_kind.strip())
            if since is not None:
                filters.append(AuditLogORM.at >= since)
            if until is not None:
                filters.append(AuditLogORM.at <= until)

            count_stmt = select(func.count()).select_from(AuditLogORM)
            list_stmt = select(AuditLogORM)
            if filters:
                count_stmt = count_stmt.where(*filters)
                list_stmt = list_stmt.where(*filters)

            total = int(session.scalar(count_stmt) or 0)
            rows = list(
                session.scalars(
                    list_stmt.order_by(AuditLogORM.id.desc()).offset(offset).limit(clamped)
                ).all()
            )
            next_cursor = str(offset + len(rows)) if (offset + len(rows)) < total else None
            return AuditPageDTO(
                items=[
                    AuditEntryDTO(
                        id=r.id,
                        tenant_id=r.tenant_id,
                        actor=r.actor,
                        action=r.action,
                        target_kind=r.target_kind,
                        target_id=r.target_id,
                        summary=dict(r.summary or {}),
                        at=r.at,
                    )
                    for r in rows
                ],
                next_cursor=next_cursor,
                total=total,
            )

    def export_csv(
        self,
        *,
        tenant_id: uuid.UUID,
        action: str | None = None,
        actor: uuid.UUID | None = None,
        target_kind: str | None = None,
        since: dt.datetime | None = None,
        until: dt.datetime | None = None,
        limit: int = 1000,
    ) -> str:
        """Render formula-safe CSV export of filtered tenant audit entries."""
        page = self.list_entries(
            tenant_id=tenant_id,
            action=action,
            actor=actor,
            target_kind=target_kind,
            since=since,
            until=until,
            limit=min(200, limit),
        )
        items = list(page.items)
        cursor = page.next_cursor
        while cursor is not None and len(items) < limit:
            nxt = self.list_entries(
                tenant_id=tenant_id,
                action=action,
                actor=actor,
                target_kind=target_kind,
                since=since,
                until=until,
                cursor=cursor,
                limit=min(200, limit - len(items)),
            )
            items.extend(nxt.items)
            cursor = nxt.next_cursor

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["id", "at", "actor", "action", "target_kind", "target_id", "summary"])
        for row in items:
            writer.writerow(
                [
                    row.id,
                    _safe_csv_cell(row.at.isoformat()),
                    _safe_csv_cell(str(row.actor) if row.actor else ""),
                    _safe_csv_cell(row.action),
                    _safe_csv_cell(row.target_kind or ""),
                    _safe_csv_cell(str(row.target_id) if row.target_id else ""),
                    _safe_csv_cell(str(row.summary)),
                ]
            )
        return buf.getvalue()

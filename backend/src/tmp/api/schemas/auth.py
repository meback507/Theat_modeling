"""API Pydantic schemas for auth, users, tokens, operational endpoints, and error envelopes.

Mirrors docs/spec/08-API-SPEC.md sections 1, 2, and 8.
Requirements: FR-A-1, FR-A-3, FR-A-4, FR-S-3.
"""

from __future__ import annotations

import datetime as dt
import uuid

from pydantic import BaseModel, Field, field_validator

from tmp.core.model.enums import Role


class ErrorDetail(BaseModel):
    field: str
    issue: str


class ErrorBody(BaseModel):
    code: str
    message: str
    details: list[ErrorDetail] = Field(default_factory=list)
    request_id: str


class ErrorEnvelope(BaseModel):
    error: ErrorBody


def _normalize_and_validate_email(value: str) -> str:
    cleaned = value.strip().lower()
    if "@" not in cleaned or "." not in cleaned.split("@", 1)[1]:
        raise ValueError("Invalid email address")
    return cleaned


class SetupStatusResponse(BaseModel):
    needs_setup: bool


class BootstrapAdminRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    name: str | None = Field(default=None, max_length=200)
    password: str = Field(min_length=8, max_length=256)
    workspace_name: str = Field(default="default", min_length=1, max_length=120)

    @field_validator("email")
    @classmethod
    def _validate_email_shape(cls, value: str) -> str:
        return _normalize_and_validate_email(value)


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=256)
    totp_code: str | None = Field(default=None, max_length=16)


class OidcConfigResponse(BaseModel):
    enabled: bool
    provider_name: str
    authorize_path: str = "/api/v1/auth/oidc/authorize"


class OidcAuthorizeResponse(BaseModel):
    authorization_url: str
    state: str
    nonce: str
    code_challenge: str


class OidcCallbackRequest(BaseModel):
    code: str = Field(min_length=1, max_length=4096)
    state: str = Field(min_length=8, max_length=4096)


class MeResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    name: str | None
    role: Role
    auth_method: str
    scopes: list[str] = Field(default_factory=list)


class UserCreateRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    name: str | None = Field(default=None, max_length=200)
    password: str = Field(min_length=8, max_length=256)
    role: Role = Role.ANALYST

    @field_validator("email")
    @classmethod
    def _validate_email_shape(cls, value: str) -> str:
        return _normalize_and_validate_email(value)


class UserPatchRequest(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    email: str
    name: str | None
    role: Role
    is_active: bool
    totp_enabled: bool
    created_at: dt.datetime


class UserListResponse(BaseModel):
    items: list[UserResponse]
    next_cursor: str | None = None
    total: int | None = None


class TokenCreateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    scopes: list[str] = Field(default_factory=list)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class TokenResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    name: str | None
    scopes: list[str]
    expires_at: dt.datetime | None
    last_used_at: dt.datetime | None


class TokenCreatedResponse(TokenResponse):
    secret: str


class TokenListResponse(BaseModel):
    items: list[TokenResponse]
    next_cursor: str | None = None
    total: int | None = None


class HealthResponse(BaseModel):
    status: str


class ReadyResponse(BaseModel):
    status: str
    checks: dict[str, str]


class VersionResponse(BaseModel):
    app: str
    version: str
    environment: str

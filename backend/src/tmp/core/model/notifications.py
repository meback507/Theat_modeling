"""In-app notifications and signed outbound webhook dispatching (FR-R-8, 08-API-SPEC §11).

Requirements: FR-R-8, FR-R-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError
from tmp.core.common.ids import uuid7
from tmp.core.model.orm import NotificationORM
from tmp.core.model.repos_identity import PlatformRepository

WEBHOOK_SETTINGS_KEY = "webhooks"

ALLOWED_WEBHOOK_EVENTS: frozenset[str] = frozenset(
    {
        "run.completed",
        "gate.opened",
        "threat.state_changed",
        "risk_acceptance.expiring",
        "vuln.import.completed",
        "threat.assigned",
        "design_vs_code.drift",
    }
)

_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "code",
        "source_code",
        "snippet",
        "excerpt",
        "excerpt_redacted",
        "content",
        "prompt",
        "response",
        "raw_response",
        "password",
        "token",
        "secret",
        "api_key",
    }
)

_ALLOWED_SUMMARY_KEYS: frozenset[str] = frozenset(
    {
        "event_id",
        "event_type",
        "occurred_at",
        "tenant_id",
        "project_id",
        "run_id",
        "version_id",
        "threat_id",
        "gate_item_id",
        "requirement_id",
        "assignee",
        "owner",
        "state",
        "previous_state",
        "status",
        "severity",
        "expires_on",
        "counts",
        "summary",
        "title",
    }
)


class WebhookEndpointConfig(BaseModel):
    """Validated outbound webhook endpoint configuration referencing a signing secret env var."""

    url: str = Field(min_length=8, max_length=512)
    events: list[str] = Field(default_factory=list)
    secret_env: str = Field(default="TMP_WEBHOOK_SECRET", min_length=1, max_length=128)
    enabled: bool = True

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        clean = value.strip()
        if not (clean.startswith("https://") or clean.startswith("http://")):
            raise ValueError("Webhook URL must use http:// or https://")
        return clean

    @field_validator("events")
    @classmethod
    def _validate_events(cls, events: list[str]) -> list[str]:
        out: list[str] = []
        for ev in events:
            clean = ev.strip()
            if clean not in ALLOWED_WEBHOOK_EVENTS:
                raise ValueError(f"Unsupported webhook event '{clean}'")
            if clean not in out:
                out.append(clean)
        return out

    @field_validator("secret_env")
    @classmethod
    def _validate_secret_env(cls, value: str) -> str:
        clean = value.strip()
        if not clean or not all(c.isupper() or c.isdigit() or c == "_" for c in clean):
            raise ValueError("secret_env must be an uppercase environment variable name")
        return clean


class WebhookSettingsPayload(BaseModel):
    """Tenant webhook dispatch configuration stored under settings['webhooks']."""

    enabled: bool = False
    endpoints: list[WebhookEndpointConfig] = Field(default_factory=list)


class NotificationDTO(BaseModel):
    """Typed representation of an in-app notification row."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    event_type: str
    title: str
    body: str
    target_kind: str | None = None
    target_id: uuid.UUID | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    read_at: dt.datetime | None = None
    created_at: dt.datetime


@dataclass(frozen=True)
class WebhookDeliveryRecord:
    """Captured webhook dispatch details."""

    url: str
    event_type: str
    headers: dict[str, str]
    body: bytes
    status_code: int = 200
    error: str | None = None


class WebhookDispatcher(Protocol):
    """Transport abstraction for outbound signed webhooks."""

    def deliver(
        self,
        *,
        url: str,
        event_type: str,
        headers: dict[str, str],
        body: bytes,
    ) -> WebhookDeliveryRecord:
        """Deliver a signed JSON webhook payload."""


class NoopWebhookDispatcher:
    """Default dispatcher used when webhook delivery is disabled or unconfigured."""

    def deliver(
        self,
        *,
        url: str,
        event_type: str,
        headers: dict[str, str],
        body: bytes,
    ) -> WebhookDeliveryRecord:
        return WebhookDeliveryRecord(
            url=url,
            event_type=event_type,
            headers=headers,
            body=body,
            status_code=204,
        )


@dataclass
class RecordedWebhookDispatcher:
    """In-memory dispatcher used in automated tests with zero network I/O."""

    deliveries: list[WebhookDeliveryRecord] = field(default_factory=list)

    def deliver(
        self,
        *,
        url: str,
        event_type: str,
        headers: dict[str, str],
        body: bytes,
    ) -> WebhookDeliveryRecord:
        rec = WebhookDeliveryRecord(
            url=url,
            event_type=event_type,
            headers=dict(headers),
            body=body,
            status_code=200,
        )
        self.deliveries.append(rec)
        return rec


class HttpxWebhookDispatcher:
    """Production HTTPS webhook dispatcher with short strict timeout."""

    def __init__(self, *, timeout_seconds: float = 5.0) -> None:
        self._timeout = timeout_seconds

    def deliver(
        self,
        *,
        url: str,
        event_type: str,
        headers: dict[str, str],
        body: bytes,
    ) -> WebhookDeliveryRecord:
        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.post(url, content=body, headers=headers)
            return WebhookDeliveryRecord(
                url=url,
                event_type=event_type,
                headers=dict(headers),
                body=body,
                status_code=int(resp.status_code),
            )
        except Exception as exc:
            return WebhookDeliveryRecord(
                url=url,
                event_type=event_type,
                headers=dict(headers),
                body=body,
                status_code=0,
                error=type(exc).__name__,
            )


def sanitize_webhook_payload(event_type: str, raw: dict[str, Any] | None) -> dict[str, Any]:
    """Strip code, excerpts, prompts, and secrets, retaining IDs and summaries only."""
    clean: dict[str, Any] = {
        "event_id": str(uuid7()),
        "event_type": event_type,
        "occurred_at": dt.datetime.now(dt.UTC).isoformat(),
    }
    if not raw:
        return clean
    for key, value in raw.items():
        if key in _FORBIDDEN_PAYLOAD_KEYS:
            continue
        if key not in _ALLOWED_SUMMARY_KEYS:
            continue
        if isinstance(value, str):
            clean[key] = value[:240]
        elif isinstance(value, uuid.UUID):
            clean[key] = str(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            clean[key] = value
        elif isinstance(value, dict):
            nested = {
                nk: nv
                for nk, nv in value.items()
                if nk not in _FORBIDDEN_PAYLOAD_KEYS and isinstance(nv, (int, float, bool, str))
            }
            clean[key] = nested
    return clean


def compute_webhook_signature(secret: bytes, timestamp: str, body: bytes) -> str:
    """Compute HMAC-SHA256 webhook signature over timestamp + payload."""
    msg = f"{timestamp}.".encode() + body
    digest = hmac.new(secret, msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    secret: bytes,
    timestamp: str,
    body: bytes,
    signature_header: str,
) -> bool:
    """Constant-time check for X-TMP-Signature header."""
    expected = compute_webhook_signature(secret, timestamp, body)
    return hmac.compare_digest(expected, signature_header.strip())


def load_webhook_settings_in_session(session: Session) -> WebhookSettingsPayload:
    row = PlatformRepository(session).get_setting(WEBHOOK_SETTINGS_KEY)
    if row is None or not isinstance(row.value, dict):
        return WebhookSettingsPayload()
    try:
        return WebhookSettingsPayload.model_validate(row.value)
    except Exception:
        return WebhookSettingsPayload()


def emit_notification_in_session(
    session: Session,
    *,
    event_type: str,
    title: str,
    body: str,
    project_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    target_kind: str | None = None,
    target_id: uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
    dispatcher: WebhookDispatcher | None = None,
) -> NotificationORM:
    """Persist an in-app notification row and dispatch matching signed webhooks (FR-R-8)."""
    tid = require_tenant_id(session)
    safe_payload = sanitize_webhook_payload(
        event_type,
        {
            "tenant_id": str(tid),
            "project_id": str(project_id) if project_id else None,
            **(payload or {}),
        },
    )
    row = NotificationORM(
        id=uuid7(),
        tenant_id=tid,
        project_id=project_id,
        user_id=user_id,
        event_type=event_type,
        title=title[:240],
        body=body[:500],
        target_kind=target_kind,
        target_id=target_id,
        payload=safe_payload,
    )
    session.add(row)
    session.flush()

    if dispatcher is not None:
        cfg = load_webhook_settings_in_session(session)
        if cfg.enabled and cfg.endpoints:
            timestamp = dt.datetime.now(dt.UTC).isoformat()
            raw_body = json.dumps(safe_payload, sort_keys=True).encode("utf-8")
            for ep in cfg.endpoints:
                if not ep.enabled:
                    continue
                if ep.events and event_type not in ep.events:
                    continue
                secret_raw = os.environ.get(ep.secret_env, "")
                headers: dict[str, str] = {
                    "Content-Type": "application/json",
                    "X-TMP-Event": event_type,
                    "X-TMP-Timestamp": timestamp,
                }
                if secret_raw:
                    headers["X-TMP-Signature"] = compute_webhook_signature(
                        secret_raw.encode("utf-8"),
                        timestamp,
                        raw_body,
                    )
                dispatcher.deliver(
                    url=ep.url,
                    event_type=event_type,
                    headers=headers,
                    body=raw_body,
                )

    return row


class NotificationService:
    """Service layer managing tenant notifications cleanly inside RLS transactions."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        dispatcher: WebhookDispatcher | None = None,
    ) -> None:
        self._factory = session_factory
        self._dispatcher = dispatcher or NoopWebhookDispatcher()

    def _require_factory(self) -> sessionmaker[Session]:
        if self._factory is None:
            raise NotFoundError("Database is not configured")
        return self._factory

    def list_notifications(
        self,
        *,
        tenant_id: uuid.UUID,
        user_id: uuid.UUID | None = None,
        unread_only: bool = False,
        limit: int = 50,
    ) -> list[NotificationDTO]:
        clamped = max(1, min(200, limit))
        with tenant_session(self._require_factory(), tenant_id) as session:
            stmt = select(NotificationORM)
            if user_id is not None:
                stmt = stmt.where(
                    (NotificationORM.user_id == user_id) | (NotificationORM.user_id.is_(None))
                )
            if unread_only:
                stmt = stmt.where(NotificationORM.read_at.is_(None))
            stmt = stmt.order_by(
                NotificationORM.created_at.desc(), NotificationORM.id.desc()
            ).limit(clamped)
            rows = list(session.scalars(stmt).all())
            return [
                NotificationDTO(
                    id=r.id,
                    tenant_id=r.tenant_id,
                    project_id=r.project_id,
                    user_id=r.user_id,
                    event_type=r.event_type,
                    title=r.title,
                    body=r.body,
                    target_kind=r.target_kind,
                    target_id=r.target_id,
                    payload=dict(r.payload or {}),
                    read_at=r.read_at,
                    created_at=r.created_at,
                )
                for r in rows
            ]

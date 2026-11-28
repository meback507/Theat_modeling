"""API application runtime container wiring core services without exposing SQLAlchemy to API.

Requirements: FR-A-1, FR-A-3, FR-A-5, FR-S-3.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tmp.core.common.config import AppSettings, load_settings, resolve_secret_key
from tmp.core.common.db import create_db_engine, create_session_factory
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.kb.service import KBQueryService
from tmp.core.model.auth import FixedWindowRateLimiter, SessionRevocationStore
from tmp.core.model.auth_service import (
    AuditService,
    AuthService,
    TokenService,
    UserService,
)
from tmp.core.model.gate_service import GateService
from tmp.core.model.project_service import ProjectService
from tmp.core.model.risk import RiskService
from tmp.core.model.run_service import RunService
from tmp.outputs.service import OutputsService
from tmp.review.service import ReviewService
from tmp.workers.dispatcher import CeleryRunDispatcher


@dataclass
class AppRuntime:
    """Container attached to app.state holding configured services."""

    settings: AppSettings
    engine: Any
    secret_key: bytes
    revocation_store: SessionRevocationStore
    login_limiter: FixedWindowRateLimiter
    upload_limiter: FixedWindowRateLimiter
    artifact_store: ArtifactStore
    auth_service: AuthService
    user_service: UserService
    token_service: TokenService
    audit_service: AuditService
    project_service: ProjectService
    run_service: RunService
    gate_service: GateService
    kb_service: KBQueryService
    risk_service: RiskService
    review_service: ReviewService
    outputs_service: OutputsService


def build_runtime(settings: AppSettings | None = None) -> AppRuntime:
    """Build service container from validated configuration."""
    cfg = settings or load_settings()
    secret_key = resolve_secret_key(cfg)
    engine = create_db_engine(cfg.database_url) if cfg.database_url else None
    session_factory = create_session_factory(engine) if engine is not None else None
    revocations = SessionRevocationStore()
    limiter = FixedWindowRateLimiter(
        max_requests=cfg.rate_limits.login_max_attempts,
        window_seconds=cfg.rate_limits.login_window_seconds,
    )
    upload_limiter = FixedWindowRateLimiter(
        max_requests=cfg.rate_limits.upload_max_requests,
        window_seconds=cfg.rate_limits.login_window_seconds,
    )
    artifact_store = FilesystemArtifactStore(artifact_uri=cfg.artifact_uri)
    dispatcher = CeleryRunDispatcher()
    run_service = RunService(
        session_factory=session_factory,
        settings=cfg,
        dispatcher=dispatcher,
    )
    gate_service = GateService(
        session_factory=session_factory,
        settings=cfg,
        dispatcher_provider=run_service.get_dispatcher,
    )
    kb_service = KBQueryService(session_factory=session_factory)
    return AppRuntime(
        settings=cfg,
        engine=engine,
        secret_key=secret_key,
        revocation_store=revocations,
        login_limiter=limiter,
        upload_limiter=upload_limiter,
        artifact_store=artifact_store,
        auth_service=AuthService(
            session_factory=session_factory,
            auth_settings=cfg.auth,
            secret_key=secret_key,
            revocation_store=revocations,
        ),
        user_service=UserService(session_factory),
        token_service=TokenService(session_factory),
        audit_service=AuditService(session_factory),
        project_service=ProjectService(
            session_factory=session_factory,
            artifact_store=artifact_store,
            settings=cfg,
        ),
        run_service=run_service,
        gate_service=gate_service,
        kb_service=kb_service,
        risk_service=RiskService(session_factory=session_factory, settings=cfg),
        review_service=ReviewService(session_factory=session_factory, settings=cfg),
        outputs_service=OutputsService(
            session_factory=session_factory,
            artifact_store=artifact_store,
            settings=cfg,
        ),
    )

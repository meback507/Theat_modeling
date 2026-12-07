"""FastAPI application factory wiring auth, RBAC, audit, error mapping, and routes.

Requirements: FR-A-1, FR-A-3, FR-A-5, FR-S-3, NFR-12.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request, Response

from tmp.api.deps.container import build_runtime
from tmp.api.errors import register_exception_handlers
from tmp.api.routers import (
    adapters as adapters_router,
)
from tmp.api.routers import (
    audit as audit_router,
)
from tmp.api.routers import (
    auth,
    kb,
    ops,
    projects,
    runs,
    tokens,
    users,
    versions,
)
from tmp.api.routers import (
    estate as estate_router,
)
from tmp.api.routers import (
    exports as exports_router,
)
from tmp.api.routers import (
    settings as settings_router,
)
from tmp.api.routers import (
    threats as threats_router,
)
from tmp.api.routers import (
    vuln as vuln_router,
)
from tmp.core.common.config import AppSettings


def create_app(settings: AppSettings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    runtime = build_runtime(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if runtime.engine is not None:
                runtime.engine.dispose()

    app = FastAPI(title=runtime.settings.app_name, version="0.1.0", lifespan=lifespan)
    app.state.runtime = runtime

    @app.middleware("http")
    async def request_id_middleware(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        req_id = request.headers.get("X-Request-Id") or uuid.uuid4().hex
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-Id"] = req_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    register_exception_handlers(app)

    v1 = APIRouter(prefix="/api/v1")
    v1.include_router(ops.router)
    v1.include_router(auth.router)
    v1.include_router(users.router)
    v1.include_router(tokens.router)
    v1.include_router(projects.router)
    v1.include_router(runs.router)
    v1.include_router(versions.router)
    v1.include_router(kb.router)
    v1.include_router(settings_router.router)
    v1.include_router(audit_router.router)
    v1.include_router(threats_router.router)
    v1.include_router(exports_router.router)
    v1.include_router(vuln_router.router)
    v1.include_router(adapters_router.router)
    v1.include_router(estate_router.router)
    app.include_router(v1)
    return app


app = create_app()

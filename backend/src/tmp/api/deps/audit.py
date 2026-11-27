"""Audit decorator applied to all mutating API endpoints (FR-A-5).

Requirements: FR-A-5.
"""

from __future__ import annotations

import functools
import inspect
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, ParamSpec, TypeVar, cast

from fastapi import Request

from tmp.api.deps.container import AppRuntime

P = ParamSpec("P")
R = TypeVar("R")


@dataclass
class AuditContext:
    """Structured audit details attached by a mutating handler before returning."""

    tenant_id: uuid.UUID
    actor: uuid.UUID | None
    target_id: uuid.UUID | None = None
    summary: dict[str, Any] | None = None
    action_override: str | None = None


def set_audit_context(
    request: Request,
    *,
    tenant_id: uuid.UUID,
    actor: uuid.UUID | None,
    target_id: uuid.UUID | None = None,
    summary: dict[str, Any] | None = None,
    action_override: str | None = None,
) -> None:
    """Attach safe, redacted audit metadata to the current request state."""
    request.state.audit_ctx = AuditContext(
        tenant_id=tenant_id,
        actor=actor,
        target_id=target_id,
        summary=summary,
        action_override=action_override,
    )


def _find_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request | None:
    req = kwargs.get("request")
    if isinstance(req, Request):
        return req
    for arg in args:
        if isinstance(arg, Request):
            return arg
    return None


def audited(
    *,
    action: str,
    target_kind: str,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorator ensuring every mutating endpoint writes an immutable audit record."""

    def _decorator(func: Callable[P, R]) -> Callable[P, R]:
        is_coro = inspect.iscoroutinefunction(func)

        def _flush_audit(request: Request | None) -> None:
            if request is None:
                return
            ctx = getattr(request.state, "audit_ctx", None)
            if not isinstance(ctx, AuditContext):
                return
            runtime: AppRuntime = request.app.state.runtime
            runtime.audit_service.record(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                action=ctx.action_override or action,
                target_kind=target_kind,
                target_id=ctx.target_id,
                summary=ctx.summary,
            )

        if is_coro:

            @functools.wraps(func)
            async def _async_wrapper(*args: P.args, **kwargs: P.kwargs) -> Any:
                request = _find_request(args, kwargs)
                result = await cast(Callable[..., Awaitable[Any]], func)(*args, **kwargs)
                _flush_audit(request)
                return result

            _async_wrapper._tmp_audited = True  # type: ignore[attr-defined]
            return cast(Callable[P, R], _async_wrapper)

        @functools.wraps(func)
        def _sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            request = _find_request(args, kwargs)
            result = func(*args, **kwargs)
            _flush_audit(request)
            return result

        _sync_wrapper._tmp_audited = True  # type: ignore[attr-defined]
        return _sync_wrapper

    return _decorator

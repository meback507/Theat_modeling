"""Centralized error handling matching 08-API-SPEC.md error format.

Requirements: FR-A-1, FR-S-3, NFR-12.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from tmp.api.schemas.auth import ErrorBody, ErrorDetail, ErrorEnvelope
from tmp.core.common.exceptions import DomainError, RateLimitedError

logger = logging.getLogger("tmp.api.errors")


def get_request_id(request: Request) -> str:
    req_id = getattr(request.state, "request_id", None)
    if isinstance(req_id, str) and req_id:
        return req_id
    generated = uuid.uuid4().hex
    request.state.request_id = generated
    return generated


def _error_response(
    *,
    request: Request,
    status_code: int,
    code: str,
    message: str,
    details: list[ErrorDetail] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    envelope = ErrorEnvelope(
        error=ErrorBody(
            code=code,
            message=message,
            details=details or [],
            request_id=get_request_id(request),
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=envelope.model_dump(mode="json"),
        headers=headers,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register domain, validation, HTTP, and fallback error handlers without leaking traces."""

    @app.exception_handler(DomainError)
    async def handle_domain_error(request: Request, exc: DomainError) -> JSONResponse:
        headers: dict[str, str] | None = None
        if isinstance(exc, RateLimitedError):
            headers = {"Retry-After": str(exc.retry_after)}
        details = [
            ErrorDetail(field=d.get("field", "unknown"), issue=d.get("issue", "invalid"))
            for d in exc.details
        ]
        return _error_response(
            request=request,
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=details,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            ErrorDetail(
                field=".".join(str(part) for part in err.get("loc", [])),
                issue=str(err.get("msg", "invalid")),
            )
            for err in exc.errors()
        ]
        return _error_response(
            request=request,
            status_code=422,
            code="validation_failed",
            message="Request validation failed.",
            details=details,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        code_map = {
            401: "unauthenticated",
            403: "forbidden",
            404: "not_found",
            409: "conflict",
            412: "precondition_failed",
            422: "validation_failed",
            429: "rate_limited",
            503: "llm_unavailable",
        }
        return _error_response(
            request=request,
            status_code=exc.status_code,
            code=code_map.get(exc.status_code, "internal_error"),
            message=str(exc.detail) if exc.status_code < 500 else "Service error.",
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled request error (%s)", type(exc).__name__)
        return _error_response(
            request=request,
            status_code=500,
            code="internal_error",
            message="An internal error occurred.",
        )

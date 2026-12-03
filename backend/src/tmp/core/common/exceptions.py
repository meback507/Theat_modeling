"""Typed domain exceptions mapped to API error codes (08-API-SPEC.md).

Requirements: FR-A-1, FR-A-3, FR-A-6, FR-M-1, NFR-12.
"""

from __future__ import annotations


class DomainError(Exception):
    """Base error for all domain and persistence boundary violations."""

    code: str = "internal_error"
    status_code: int = 500

    def __init__(
        self,
        message: str,
        *,
        details: list[dict[str, str]] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or []


class ProvenanceValidationError(DomainError):
    """Raised when a Fact or Threat violates evidence/searched provenance rules."""

    code = "validation_failed"
    status_code = 422


class ValidationError(DomainError):
    """Raised on semantic/input validation failure."""

    code = "validation_failed"
    status_code = 422


class UnauthenticatedError(DomainError):
    """Raised when credentials, session, or API token are missing or invalid."""

    code = "unauthenticated"
    status_code = 401


class ForbiddenError(DomainError):
    """Raised when an actor lacks permission or CSRF validation fails."""

    code = "forbidden"
    status_code = 403


class TenantContextError(DomainError):
    """Raised when a tenant-scoped operation runs without an active tenant_id."""

    code = "forbidden"
    status_code = 403


class NotFoundError(DomainError):
    """Raised when a requested aggregate does not exist in the current tenant."""

    code = "not_found"
    status_code = 404


class ConflictError(DomainError):
    """Raised on uniqueness or state transition conflict."""

    code = "conflict"
    status_code = 409


class PreconditionFailedError(DomainError):
    """Raised when ETag / If-Match optimistic lock verification fails."""

    code = "precondition_failed"
    status_code = 412


class RateLimitedError(DomainError):
    """Raised when an IP or token exceeds a configured rate limit."""

    code = "rate_limited"
    status_code = 429

    def __init__(self, message: str, *, retry_after: int = 60) -> None:
        super().__init__(message)
        self.retry_after = max(1, retry_after)


class ServiceUnavailableError(DomainError):
    """Raised when a required subsystem or LLM provider is unavailable."""

    code = "llm_unavailable"
    status_code = 503


class ConfigurationError(DomainError):
    """Raised when mandatory production security configuration is missing."""

    code = "internal_error"
    status_code = 500


class ExternalServiceError(DomainError):
    """Raised when an optional external adapter HTTP request fails."""

    code = "external_service_error"
    status_code = 502

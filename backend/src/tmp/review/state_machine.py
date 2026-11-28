"""Threat lifecycle state machine and mention parsing (FR-R-1, FR-R-2).

Requirements: FR-R-1, FR-R-2.
"""

from __future__ import annotations

import datetime as dt
import re

from tmp.core.common.exceptions import ConflictError, ForbiddenError, ValidationError
from tmp.core.model.enums import Role, ThreatState

ALLOWED_THREAT_TRANSITIONS: dict[ThreatState, frozenset[ThreatState]] = {
    ThreatState.PROPOSED: frozenset(
        {
            ThreatState.ACCEPTED,
            ThreatState.REJECTED,
            ThreatState.NEEDS_INFO,
            ThreatState.VERIFIED,
            ThreatState.RISK_ACCEPTED,
        }
    ),
    ThreatState.NEEDS_INFO: frozenset(
        {
            ThreatState.PROPOSED,
            ThreatState.ACCEPTED,
            ThreatState.REJECTED,
            ThreatState.VERIFIED,
            ThreatState.RISK_ACCEPTED,
        }
    ),
    ThreatState.VERIFIED: frozenset(
        {
            ThreatState.ACCEPTED,
            ThreatState.REJECTED,
            ThreatState.NEEDS_INFO,
            ThreatState.MITIGATED,
            ThreatState.RISK_ACCEPTED,
        }
    ),
    ThreatState.ACCEPTED: frozenset(
        {
            ThreatState.VERIFIED,
            ThreatState.MITIGATED,
            ThreatState.REJECTED,
            ThreatState.NEEDS_INFO,
            ThreatState.RISK_ACCEPTED,
        }
    ),
    ThreatState.MITIGATED: frozenset(
        {
            ThreatState.VERIFIED,
            ThreatState.ACCEPTED,
            ThreatState.REJECTED,
            ThreatState.NEEDS_INFO,
        }
    ),
    ThreatState.RISK_ACCEPTED: frozenset(
        {
            ThreatState.ACCEPTED,
            ThreatState.MITIGATED,
            ThreatState.REJECTED,
            ThreatState.NEEDS_INFO,
        }
    ),
    ThreatState.REJECTED: frozenset(
        {
            ThreatState.PROPOSED,
            ThreatState.ACCEPTED,
            ThreatState.NEEDS_INFO,
        }
    ),
}

_MENTION_RE = re.compile(
    r"(?<![A-Za-z0-9_.+-])@([A-Za-z0-9_.+-]+(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?)"
)


def validate_threat_transition(
    *,
    current: ThreatState,
    target: ThreatState,
    reason: str | None,
    expires_on: dt.date | None,
    actor_role: Role,
) -> None:
    """Validate threat status transitions, required reasons, expiry, and Security Lead RBAC."""
    if target != current:
        allowed = ALLOWED_THREAT_TRANSITIONS.get(current, frozenset())
        if target not in allowed:
            raise ConflictError(
                f"Illegal threat transition from '{current.value}' to '{target.value}'"
            )

    clean_reason = (reason or "").strip()
    if target == ThreatState.REJECTED and not clean_reason:
        raise ValidationError("Rejecting a threat requires a non-empty reason")

    if target == ThreatState.RISK_ACCEPTED:
        if actor_role != Role.SECURITY_LEAD:
            raise ForbiddenError("Risk acceptance requires Security Lead role")
        if not clean_reason:
            raise ValidationError("Risk acceptance requires a non-empty reason")
        if expires_on is None:
            raise ValidationError("Risk acceptance requires an expiry date")
        if expires_on < dt.date.today():
            raise ValidationError("Risk acceptance expiry date cannot be in the past")


def extract_mentions(body: str) -> list[str]:
    """Extract deduplicated @handle or @email mentions from comment text in appearance order."""
    seen: set[str] = set()
    ordered: list[str] = []
    for match in _MENTION_RE.finditer(body or ""):
        token = match.group(1)
        key = token.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(token)
    return ordered

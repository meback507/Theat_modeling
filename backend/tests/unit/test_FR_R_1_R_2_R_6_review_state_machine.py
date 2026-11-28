"""Step 19 unit tests: threat review state machine, mentions, requirements, OpenAPI §6 parity.

Requirements: FR-R-1, FR-R-2, FR-R-6, NFR-12.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest

from tmp.api.app import create_app
from tmp.core.common.exceptions import ConflictError, ForbiddenError, ValidationError
from tmp.core.model.enums import Role, ThreatState
from tmp.review.state_machine import extract_mentions, validate_threat_transition


def test_FR_R_1_threat_state_machine_transitions_and_guards() -> None:
    """FR-R-1: Legal transitions succeed; illegal transitions and missing reasons fail."""
    future_date = dt.date.today() + dt.timedelta(days=30)

    # Valid workflow transitions
    validate_threat_transition(
        current=ThreatState.PROPOSED,
        target=ThreatState.ACCEPTED,
        reason=None,
        expires_on=None,
        actor_role=Role.ANALYST,
    )
    validate_threat_transition(
        current=ThreatState.ACCEPTED,
        target=ThreatState.MITIGATED,
        reason="Patched handler",
        expires_on=None,
        actor_role=Role.ANALYST,
    )
    validate_threat_transition(
        current=ThreatState.PROPOSED,
        target=ThreatState.REJECTED,
        reason="False positive: dead test endpoint",
        expires_on=None,
        actor_role=Role.ANALYST,
    )
    validate_threat_transition(
        current=ThreatState.REJECTED,
        target=ThreatState.PROPOSED,
        reason="Reopened after code change",
        expires_on=None,
        actor_role=Role.ANALYST,
    )
    validate_threat_transition(
        current=ThreatState.ACCEPTED,
        target=ThreatState.RISK_ACCEPTED,
        reason="Compensating WAF controls documented for 30 days",
        expires_on=future_date,
        actor_role=Role.SECURITY_LEAD,
    )

    # Illegal state jumps raise ConflictError (409)
    for src, dst in [
        (ThreatState.PROPOSED, ThreatState.MITIGATED),
        (ThreatState.NEEDS_INFO, ThreatState.MITIGATED),
        (ThreatState.REJECTED, ThreatState.MITIGATED),
        (ThreatState.REJECTED, ThreatState.VERIFIED),
        (ThreatState.REJECTED, ThreatState.RISK_ACCEPTED),
        (ThreatState.MITIGATED, ThreatState.RISK_ACCEPTED),
    ]:
        with pytest.raises(ConflictError):
            validate_threat_transition(
                current=src,
                target=dst,
                reason="reason",
                expires_on=future_date,
                actor_role=Role.SECURITY_LEAD,
            )

    # Rejection without reason raises ValidationError (422)
    with pytest.raises(ValidationError):
        validate_threat_transition(
            current=ThreatState.PROPOSED,
            target=ThreatState.REJECTED,
            reason="   ",
            expires_on=None,
            actor_role=Role.ANALYST,
        )

    # Risk acceptance requires Security Lead role, reason, and future expiry
    with pytest.raises(ForbiddenError):
        validate_threat_transition(
            current=ThreatState.ACCEPTED,
            target=ThreatState.RISK_ACCEPTED,
            reason="Accepted by analyst",
            expires_on=future_date,
            actor_role=Role.ANALYST,
        )

    with pytest.raises(ValidationError):
        validate_threat_transition(
            current=ThreatState.ACCEPTED,
            target=ThreatState.RISK_ACCEPTED,
            reason="No expiry given",
            expires_on=None,
            actor_role=Role.SECURITY_LEAD,
        )

    with pytest.raises(ValidationError):
        validate_threat_transition(
            current=ThreatState.ACCEPTED,
            target=ThreatState.RISK_ACCEPTED,
            reason="Expired date",
            expires_on=dt.date.today() - dt.timedelta(days=1),
            actor_role=Role.SECURITY_LEAD,
        )


def test_FR_R_2_mention_extraction_handles_emails_and_handles() -> None:
    """FR-R-2: Comment parser extracts clean @mentions without duplicates."""
    body = (
        "Please review @alice.smith@alpha.example and @bob_sec; "
        "cc @alice.smith@alpha.example on this finding."
    )
    mentions = extract_mentions(body)
    assert mentions == ["alice.smith@alpha.example", "bob_sec"]
    assert extract_mentions("Plain comment with no mentions") == []


def test_FR_R_1_R_2_R_6_openapi_matches_08_api_spec_section_6() -> None:
    """NFR-12, FR-R-1, FR-R-2, FR-R-6: OpenAPI schema exposes all Section 6 review routes."""
    paths = create_app().openapi()["paths"]
    expected: dict[str, set[str]] = {
        "/api/v1/versions/{version_id}/threats": {"get"},
        "/api/v1/threats/{threat_id}": {"get", "patch"},
        "/api/v1/threats/{threat_id}/risk-accept": {"post"},
        "/api/v1/threats/{threat_id}/comments": {"get", "post"},
        "/api/v1/threats/bulk": {"post"},
        "/api/v1/projects/{project_id}/requirements": {"get", "post", "patch"},
        "/api/v1/threats/{threat_id}/tests": {"get"},
    }
    for path, methods in expected.items():
        assert path in paths, f"Missing OpenAPI route: {path}"
        assert methods <= set(paths[path].keys())
        _ = uuid  # keep unused import explicit if needed

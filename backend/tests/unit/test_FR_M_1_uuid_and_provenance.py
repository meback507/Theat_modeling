"""Step 1 unit tests for UUIDv7, enums, and provenance validation rules.

Requirements: FR-M-1, FR-A-6.
"""

from __future__ import annotations

import uuid

import pytest

from tmp.core.common.db import create_db_engine, require_tenant_id
from tmp.core.common.exceptions import ProvenanceValidationError, TenantContextError
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import (
    ConfidenceBand,
    FactStatus,
    Layer,
    Role,
    RunStatus,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
    confidence_band_for,
)
from tmp.core.model.provenance import (
    EvidenceInput,
    validate_fact_provenance,
    validate_threat_evidence,
)


def test_FR_M_1_uuid7_is_valid_and_monotonic() -> None:
    """FR-M-1: UUIDv7 generator produces RFC 9562 v7 UUIDs that sort chronologically."""
    generated = [uuid7() for _ in range(50)]
    for item in generated:
        assert isinstance(item, uuid.UUID)
        assert item.version == 7
    assert generated == sorted(generated)
    assert len(set(generated)) == 50


def test_FR_M_1_enums_match_data_model() -> None:
    """FR-M-1: Canonical enum values match docs/spec/03-DATA-MODEL.md section 1."""
    assert {e.value for e in SourceType} == {"deterministic", "llm", "human", "imported"}
    assert {e.value for e in FactStatus} == {"proposed", "confirmed", "rejected", "unknown"}
    assert {e.value for e in ConfidenceBand} == {"low", "medium", "high"}
    assert {e.value for e in ThreatState} == {
        "proposed",
        "accepted",
        "rejected",
        "needs_info",
        "mitigated",
        "verified",
        "risk_accepted",
    }
    assert {e.value for e in VerificationState} == {"verified", "plausible", "needs_info"}
    assert {e.value for e in RunStatus} == {
        "created",
        "queued",
        "ingesting",
        "modeling",
        "awaiting_gate",
        "threat_generation",
        "verifying",
        "scoring",
        "completed",
        "failed",
        "cancelled",
        "budget_exceeded",
    }
    assert {e.value for e in Layer} == {
        "business_context",
        "design_code",
        "data",
        "identity_access",
        "apis_integrations",
        "supply_chain",
        "deployment_env",
        "operations",
        "ai_components",
    }
    assert {e.value for e in Severity} == {"info", "low", "medium", "high", "critical"}
    assert {e.value for e in Role} == {"admin", "security_lead", "analyst", "viewer", "ci_client"}


def test_FR_M_1_provenance_validation_enforces_evidence_unless_unknown() -> None:
    """FR-M-1: Evidence is required unless status is unknown with searched present."""
    ev = [EvidenceInput(kind="file", ref="app/main.py", range={"start_line": 1, "end_line": 5})]

    validate_fact_provenance(status=FactStatus.PROPOSED, value=True, evidence=ev, searched=None)
    validate_fact_provenance(
        status=FactStatus.UNKNOWN,
        value={"unknown": True},
        evidence=[],
        searched=["middleware", "decorators"],
    )
    validate_fact_provenance(
        status=FactStatus.CONFIRMED,
        value=False,
        evidence=ev,
        searched=["decorators"],
    )

    with pytest.raises(ProvenanceValidationError, match="evidence"):
        validate_fact_provenance(status=FactStatus.PROPOSED, value=True, evidence=[], searched=None)

    with pytest.raises(ProvenanceValidationError, match="searched"):
        validate_fact_provenance(
            status=FactStatus.UNKNOWN,
            value={"unknown": True},
            evidence=[],
            searched=None,
        )

    with pytest.raises(ProvenanceValidationError, match="searched"):
        validate_fact_provenance(status=FactStatus.PROPOSED, value=False, evidence=ev, searched=[])

    with pytest.raises(ProvenanceValidationError, match="evidence"):
        validate_threat_evidence(evidence=[])

    validate_threat_evidence(evidence=ev)


def test_FR_M_1_confidence_band_and_db_guards() -> None:
    """FR-M-1, FR-A-6: Confidence band boundaries and missing tenant/URL guards work."""
    from unittest.mock import MagicMock

    assert confidence_band_for(0.39) == ConfidenceBand.LOW
    assert confidence_band_for(0.4) == ConfidenceBand.MEDIUM
    assert confidence_band_for(0.7) == ConfidenceBand.MEDIUM
    assert confidence_band_for(0.71) == ConfidenceBand.HIGH

    with pytest.raises(ValueError, match="database_url"):
        create_db_engine("")

    fake_session = MagicMock()
    fake_session.info = {}
    with pytest.raises(TenantContextError):
        require_tenant_id(fake_session)

"""Canonical enumerations matching docs/spec/03-DATA-MODEL.md section 1.

Requirements: FR-M-1.
"""

from __future__ import annotations

from enum import StrEnum


class SourceType(StrEnum):
    DETERMINISTIC = "deterministic"
    LLM = "llm"
    HUMAN = "human"
    IMPORTED = "imported"


class FactStatus(StrEnum):
    PROPOSED = "proposed"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    UNKNOWN = "unknown"


class ConfidenceBand(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ThreatState(StrEnum):
    PROPOSED = "proposed"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    NEEDS_INFO = "needs_info"
    MITIGATED = "mitigated"
    VERIFIED = "verified"
    RISK_ACCEPTED = "risk_accepted"


class VerificationState(StrEnum):
    VERIFIED = "verified"
    PLAUSIBLE = "plausible"
    NEEDS_INFO = "needs_info"


class RunStatus(StrEnum):
    CREATED = "created"
    QUEUED = "queued"
    INGESTING = "ingesting"
    MODELING = "modeling"
    AWAITING_GATE = "awaiting_gate"
    THREAT_GENERATION = "threat_generation"
    VERIFYING = "verifying"
    SCORING = "scoring"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    BUDGET_EXCEEDED = "budget_exceeded"


class NodeType(StrEnum):
    SYSTEM = "system"
    COMPONENT = "component"
    DATASTORE = "datastore"
    QUEUE = "queue"
    EXTERNAL_SYSTEM = "external_system"
    ACTOR = "actor"
    TRUST_BOUNDARY = "trust_boundary"
    ENTRY_POINT = "entry_point"
    DEPENDENCY = "dependency"
    DATA_ASSET = "data_asset"
    CONTROL = "control"
    ENV_ITEM = "env_item"


class EdgeType(StrEnum):
    DATA_FLOW = "data_flow"
    CALL = "call"
    CONTAINS = "contains"
    TRUSTS = "trusts"
    DEPENDS_ON = "depends_on"
    PROTECTS = "protects"
    PERMITS = "permits"


class Layer(StrEnum):
    BUSINESS_CONTEXT = "business_context"
    DESIGN_CODE = "design_code"
    DATA = "data"
    IDENTITY_ACCESS = "identity_access"
    APIS_INTEGRATIONS = "apis_integrations"
    SUPPLY_CHAIN = "supply_chain"
    DEPLOYMENT_ENV = "deployment_env"
    OPERATIONS = "operations"
    AI_COMPONENTS = "ai_components"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Role(StrEnum):
    ADMIN = "admin"
    SECURITY_LEAD = "security_lead"
    ANALYST = "analyst"
    VIEWER = "viewer"
    CI_CLIENT = "ci_client"


def confidence_band_for(confidence: float) -> ConfidenceBand:
    """Compute confidence band from numeric score per 03-DATA-MODEL.md."""
    if confidence < 0.4:
        return ConfidenceBand.LOW
    if confidence <= 0.7:
        return ConfidenceBand.MEDIUM
    return ConfidenceBand.HIGH

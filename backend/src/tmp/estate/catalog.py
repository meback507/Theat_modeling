"""Canonical IT Estate scope, node/edge catalog, provenance & opaque asset guards.

Requirements: FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.keys import make_node_stable_key

ProvenanceOrigin = Literal["design", "observed"]
EstateEnvType = Literal["on_prem", "cloud", "hybrid", "multi_cloud"]
CriticalityLevel = Literal["critical", "high", "medium", "low"]

ESTATE_NODE_TYPES: tuple[str, ...] = (
    "server",
    "workstation",
    "subnet",
    "firewall",
    "identity_provider",
    "privileged_account",
    "cloud_account",
    "cluster",
    "saas_tenant",
    "application_asset",
)

ESTATE_EDGE_TYPES: tuple[str, ...] = (
    "reachability",
    "permission_trust",
    "admin_access",
    "data_flow",
)

PROVENANCE_ORIGINS: tuple[str, ...] = ("design", "observed")

OPAQUE_APP_DISCLAIMER = (
    "Applications appear as opaque assets inside this IT Estate model; "
    "there is no application-level depth."
)

_NODE_ALIASES: dict[str, str] = {
    "server": "server",
    "host": "server",
    "vm": "server",
    "workstation": "workstation",
    "endpoint": "workstation",
    "laptop": "workstation",
    "subnet": "subnet",
    "vpc": "subnet",
    "vlan": "subnet",
    "network": "subnet",
    "firewall": "firewall",
    "waf": "firewall",
    "gateway": "firewall",
    "identity_provider": "identity_provider",
    "idp": "identity_provider",
    "ad": "identity_provider",
    "entra": "identity_provider",
    "privileged_account": "privileged_account",
    "service_account": "privileged_account",
    "admin_account": "privileged_account",
    "cloud_account": "cloud_account",
    "aws_account": "cloud_account",
    "subscription": "cloud_account",
    "cluster": "cluster",
    "k8s_cluster": "cluster",
    "saas_tenant": "saas_tenant",
    "saas": "saas_tenant",
    "application_asset": "application_asset",
    "app": "application_asset",
    "application": "application_asset",
}

_EDGE_ALIASES: dict[str, str] = {
    "reachability": "reachability",
    "reachable": "reachability",
    "network_path": "reachability",
    "permission_trust": "permission_trust",
    "permission": "permission_trust",
    "trust": "permission_trust",
    "trusts": "permission_trust",
    "permits": "permission_trust",
    "admin_access": "admin_access",
    "admin": "admin_access",
    "data_flow": "data_flow",
    "dataflow": "data_flow",
}

_FORBIDDEN_APP_DEPTH_PREFIXES: tuple[str, ...] = (
    "authz.object_level",
    "authz.function_level",
    "authn.endpoint",
    "http.route",
    "input.object_id",
    "code.",
)


def _normalize_token(raw: str) -> str:
    return raw.strip().lower().replace("-", "_").replace(" ", "_")


def normalize_estate_node_type(node_type: str) -> str:
    """Normalize and validate an IT Estate node type against the canonical FR-IT-3 catalog."""
    token = _normalize_token(node_type)
    resolved = _NODE_ALIASES.get(token)
    if resolved is None:
        raise ValidationError(
            f"Unsupported estate node type '{node_type}'",
            details=[{"field": "node_type", "value": node_type, "issue": "unsupported"}],
        )
    return resolved


def normalize_estate_edge_type(edge_type: str) -> str:
    """Normalize and validate an IT Estate edge type against FR-IT-3."""
    token = _normalize_token(edge_type)
    resolved = _EDGE_ALIASES.get(token)
    if resolved is None:
        raise ValidationError(
            f"Unsupported estate edge type '{edge_type}'",
            details=[{"field": "edge_type", "value": edge_type, "issue": "unsupported"}],
        )
    return resolved


class CrownJewelSpec(BaseModel):
    """High-value target asset tracked inside an IT Estate project scope (FR-IT-1)."""

    model_config = ConfigDict(extra="forbid")

    asset_key: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    criticality: CriticalityLevel = "high"
    data_classes: list[str] = Field(default_factory=list)


class EstateScope(BaseModel):
    """Validated IT Estate boundary specification (FR-IT-1)."""

    model_config = ConfigDict(extra="ignore")

    sites: list[str] = Field(default_factory=list)
    networks: list[str] = Field(default_factory=list)
    accounts: list[str] = Field(default_factory=list)
    environment_type: EstateEnvType = "hybrid"
    crown_jewels: list[CrownJewelSpec] = Field(default_factory=list)
    data_classes: list[str] = Field(default_factory=list)

    @classmethod
    def parse_and_validate(cls, payload: Mapping[str, Any]) -> EstateScope:
        """Validate estate scope rules and translate Pydantic errors to ValidationError."""
        try:
            scope = cls.model_validate(payload)
        except PydanticValidationError as exc:
            raise ValidationError(
                "Invalid IT Estate scope",
                details=[{"field": str(err["loc"]), "issue": err["msg"]} for err in exc.errors()],
            ) from exc

        sites = [s.strip() for s in scope.sites if s.strip()]
        networks = [n.strip() for n in scope.networks if n.strip()]
        accounts = [a.strip() for a in scope.accounts if a.strip()]
        if not (sites or networks or accounts):
            raise ValidationError(
                "Estate scope requires at least one site, network, or cloud/identity account",
                details=[{"field": "scope", "issue": "missing_topology_anchors"}],
            )
        if not scope.crown_jewels:
            raise ValidationError(
                "Estate scope requires at least one crown_jewel asset",
                details=[{"field": "scope.crown_jewels", "issue": "empty"}],
            )
        return scope.model_copy(
            update={
                "sites": sites,
                "networks": networks,
                "accounts": accounts,
                "data_classes": [d.strip().lower() for d in scope.data_classes if d.strip()],
            }
        )


def build_opaque_application_asset(
    *,
    identity: str,
    name: str,
    criticality: CriticalityLevel = "medium",
    data_classes: Sequence[str] = (),
    extra_attrs: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct an opaque application node inside an IT Estate model (FR-IT-6)."""
    clean_identity = identity.strip()
    if not clean_identity:
        raise ValidationError("Opaque application identity must not be empty")
    attrs: dict[str, Any] = dict(extra_attrs or {})
    attrs.update(
        {
            "opaque": True,
            "application_depth": "none",
            "opaque_notice": OPAQUE_APP_DISCLAIMER,
            "criticality": criticality,
            "data_classes": [d.strip().lower() for d in data_classes if d.strip()],
        }
    )
    return {
        "node_type": "application_asset",
        "stable_key": make_node_stable_key("application_asset", clean_identity),
        "name": name.strip() or clean_identity,
        "attrs": attrs,
    }


def validate_estate_fact_subject_depth(*, subject_node_type: str, fact_key: str) -> None:
    """Enforce FR-IT-6: opaque estate application assets never claim code/endpoint depth."""
    norm_type = normalize_estate_node_type(subject_node_type)
    lower_key = fact_key.strip().lower()
    if norm_type == "application_asset" and lower_key.startswith(_FORBIDDEN_APP_DEPTH_PREFIXES):
        raise ValidationError(
            "Opaque estate application assets cannot carry code-level or endpoint-level depth",
            details=[
                {
                    "field": "fact_key",
                    "value": fact_key,
                    "issue": "opaque_application_depth_forbidden",
                }
            ],
        )


class EstateProvenanceFact(BaseModel):
    """Typed design-vs-observed security fact marker for IT Estate ingestion (FR-IT-7)."""

    model_config = ConfigDict(frozen=True)

    key: str = Field(min_length=1)
    value: Any
    origin: ProvenanceOrigin
    source_kind: str = Field(min_length=1)
    searched: list[str] | None = None


class EstateOriginConflict(BaseModel):
    """Detected disagreement between declared design intent and observed reality (FR-IT-7)."""

    model_config = ConfigDict(frozen=True)

    subject_key: str
    fact_key: str
    design_value: Any
    observed_value: Any
    design_source: str
    observed_source: str


def annotate_estate_fact(
    *,
    key: str,
    value: Any,
    origin: ProvenanceOrigin,
    source_kind: str,
    searched: Sequence[str] | None = None,
) -> EstateProvenanceFact:
    """Build a design-vs-observed estate fact preserving unknown/absent safety rules."""
    if origin not in PROVENANCE_ORIGINS:
        raise ValidationError(f"Unsupported estate provenance origin '{origin}'")
    cleaned_searched = [s.strip() for s in searched if s.strip()] if searched is not None else None
    is_unknown = value == "unknown" or (isinstance(value, Mapping) and value.get("unknown") is True)
    if (value is False or is_unknown) and not cleaned_searched:
        raise ValidationError(
            "Absent or unknown estate facts require a non-empty searched[] list",
            details=[{"field": "searched", "key": key, "issue": "missing_searched"}],
        )
    return EstateProvenanceFact(
        key=key.strip(),
        value=value,
        origin=origin,
        source_kind=source_kind.strip(),
        searched=cleaned_searched,
    )


def detect_design_vs_observed_conflicts(
    facts: Sequence[EstateProvenanceFact],
    *,
    subject_key: str,
) -> list[EstateOriginConflict]:
    """Identify keys where declared IaC/design intent contradicts observed telemetry (FR-IT-7)."""
    by_key_origin: dict[str, dict[ProvenanceOrigin, EstateProvenanceFact]] = {}
    for item in facts:
        by_key_origin.setdefault(item.key, {})[item.origin] = item

    conflicts: list[EstateOriginConflict] = []
    for fact_key, pair in sorted(by_key_origin.items()):
        design = pair.get("design")
        observed = pair.get("observed")
        if design is None or observed is None:
            continue
        if design.value != observed.value:
            conflicts.append(
                EstateOriginConflict(
                    subject_key=subject_key,
                    fact_key=fact_key,
                    design_value=design.value,
                    observed_value=observed.value,
                    design_source=design.source_kind,
                    observed_source=observed.source_kind,
                )
            )
    return conflicts

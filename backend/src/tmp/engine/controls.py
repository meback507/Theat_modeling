"""Control mapping, verified control presence evaluation, and residual risk (FR-T-7).

Mirrors docs/spec/10-KNOWLEDGE-RULES.md sections 5 & 6.
Requirements: FR-T-7.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import FactStatus, Layer, Severity
from tmp.core.model.risk import compute_residual_risk_from_statuses

ControlPresenceStatus = Literal["present", "absent", "proposed"]

_WEAKNESS_TO_MITIGATIONS: dict[str, tuple[str, ...]] = {
    "broken_object_level_authorization": ("MIT-AUTHZ-OBJ",),
    "idor": ("MIT-AUTHZ-OBJ",),
    "bola": ("MIT-AUTHZ-OBJ",),
    "broken_function_level_authorization": ("MIT-AUTHZ-FUNC",),
    "bfla": ("MIT-AUTHZ-FUNC",),
    "missing_authentication": ("MIT-AUTHN-STRONG",),
    "weak_authentication": ("MIT-AUTHN-STRONG",),
    "missing_rate_limit": ("MIT-RATE-LIMIT",),
    "brute_force": ("MIT-RATE-LIMIT",),
    "sql_injection": ("MIT-INPUT-PARAM",),
    "command_injection": ("MIT-INPUT-PARAM",),
    "injection": ("MIT-INPUT-PARAM",),
    "cleartext_transport": ("MIT-TLS",),
    "missing_tls": ("MIT-TLS",),
    "unencrypted_at_rest": ("MIT-ENC-REST",),
    "hardcoded_secret": ("MIT-SECRETS",),
    "secrets_in_env": ("MIT-SECRETS",),
    "missing_audit_logging": ("MIT-AUDIT-LOG",),
    "missing_network_segmentation": ("MIT-SEGMENT",),
    "privileged_container": ("MIT-LEAST-PRIV",),
    "overprivileged_iam": ("MIT-LEAST-PRIV",),
    "unpinned_dependency": ("MIT-PIN-DEPS",),
    "unsigned_pipeline": ("MIT-PIPELINE",),
    "missing_backup": ("MIT-BACKUP",),
    "prompt_injection": ("MIT-LLM-GUARD",),
}

_LAYER_DEFAULT_MITIGATION: dict[Layer, str] = {
    Layer.BUSINESS_CONTEXT: "MIT-AUTHZ-FUNC",
    Layer.DESIGN_CODE: "MIT-INPUT-PARAM",
    Layer.DATA: "MIT-ENC-REST",
    Layer.IDENTITY_ACCESS: "MIT-AUTHZ-OBJ",
    Layer.APIS_INTEGRATIONS: "MIT-AUTHN-STRONG",
    Layer.SUPPLY_CHAIN: "MIT-PIN-DEPS",
    Layer.DEPLOYMENT_ENV: "MIT-SEGMENT",
    Layer.OPERATIONS: "MIT-AUDIT-LOG",
    Layer.AI_COMPONENTS: "MIT-LLM-GUARD",
}

# Maps each mitigation library control ID to (fact_key, expected_present_value)
_CONTROL_TO_FACT_RULES: dict[str, tuple[tuple[str, bool], ...]] = {
    "MIT-AUTHZ-OBJ": (("authz.object_level_check", True),),
    "MIT-AUTHZ-FUNC": (("authz.function_level_check", True), ("authz.role_check", True)),
    "MIT-AUTHN-STRONG": (("authn.required", True), ("authn.mfa", True)),
    "MIT-RATE-LIMIT": (("input.rate_limit", True), ("input.pagination_limit", True)),
    "MIT-INPUT-PARAM": (("input.validated", True), ("db.parameterized", True)),
    "MIT-TLS": (("transport.tls", True), ("network.tls", True)),
    "MIT-ENC-REST": (("storage.encryption_at_rest", True),),
    "MIT-SECRETS": (("deploy.secrets_in_env", False),),
    "MIT-AUDIT-LOG": (("ops.audit_logging", True),),
    "MIT-SEGMENT": (("deploy.network_policy", True),),
    "MIT-LEAST-PRIV": (("deploy.runs_as_root", False), ("deploy.iam_least_privilege", True)),
    "MIT-PIN-DEPS": (("deps.pinned", True),),
    "MIT-PIPELINE": (("pipeline.signed_artifacts", True),),
    "MIT-BACKUP": (("ops.backup_isolated", True),),
    "MIT-LLM-GUARD": (("llm.input_isolated", True),),
}


class ControlAssessment(BaseModel):
    """Evaluated mitigation control attached to a threat."""

    control_id: str
    status: ControlPresenceStatus
    evidence_fact_id: uuid.UUID | None = None
    standard_refs: list[str] = Field(default_factory=list)


def suggest_control_ids(
    *,
    weakness_class: str | None,
    layer: Layer,
    existing_control_ids: Iterable[str] = (),
) -> list[str]:
    """Return sorted mitigation library control IDs applicable to a threat."""
    chosen: list[str] = []
    seen: set[str] = set()

    def _add(cid: str) -> None:
        if cid and cid not in seen:
            seen.add(cid)
            chosen.append(cid)

    for cid in existing_control_ids:
        _add(cid)

    if weakness_class:
        norm_wc = weakness_class.strip().lower()
        for cid in _WEAKNESS_TO_MITIGATIONS.get(norm_wc, ()):
            _add(cid)
        if not chosen:
            for pattern, cids in _WEAKNESS_TO_MITIGATIONS.items():
                if pattern in norm_wc:
                    for cid in cids:
                        _add(cid)

    if not chosen:
        _add(_LAYER_DEFAULT_MITIGATION[layer])
    return chosen


def evaluate_threat_controls(
    *,
    threat_weakness_class: str | None,
    threat_layer: Layer,
    existing_control_ids: Iterable[str],
    target_node_ids: Sequence[uuid.UUID],
    node_facts: Sequence[tuple[uuid.UUID, uuid.UUID, str, Any, FactStatus]],
    control_node_facts: Sequence[tuple[set[uuid.UUID], uuid.UUID, str, Any, FactStatus]],
    catalog_standards: dict[str, list[str]],
) -> list[ControlAssessment]:
    """Read verified control presence/absence from facts without assuming safety (FR-T-7)."""
    target_set = set(target_node_ids)
    control_ids = suggest_control_ids(
        weakness_class=threat_weakness_class,
        layer=threat_layer,
        existing_control_ids=existing_control_ids,
    )
    results: list[ControlAssessment] = []

    for cid in control_ids:
        status: ControlPresenceStatus = "proposed"
        ev_fact_id: uuid.UUID | None = None

        # 1. Explicit `control` node with confirmed `control.present` fact (10-KNOWLEDGE-RULES §6)
        for covered_targets, fact_id, f_key, f_val, f_status in control_node_facts:
            if f_key != "control.present" or f_status != FactStatus.CONFIRMED:
                continue
            if target_set and covered_targets and not (target_set & covered_targets):
                continue
            if isinstance(f_val, dict):
                val_cid = str(f_val.get("control_id", "")).strip()
                if val_cid and val_cid != cid:
                    continue
                if f_val.get("present") is False:
                    status = "absent"
                    ev_fact_id = fact_id
                    break
                status = "present"
                ev_fact_id = fact_id
                break
            elif f_val is True:
                status = "present"
                ev_fact_id = fact_id
                break
            elif f_val is False:
                status = "absent"
                ev_fact_id = fact_id
                break

        # 2. Confirmed security facts directly on target nodes matching the control rule
        if status == "proposed":
            fact_rules = _CONTROL_TO_FACT_RULES.get(cid, ())
            for subj_id, fact_id, f_key, f_val, f_status in node_facts:
                if target_set and subj_id not in target_set:
                    continue
                if f_status != FactStatus.CONFIRMED:
                    continue
                for rule_key, expected_present_val in fact_rules:
                    if f_key != rule_key or not isinstance(f_val, bool):
                        continue
                    if f_val is expected_present_val:
                        status = "present"
                        ev_fact_id = fact_id
                    else:
                        status = "absent"
                        ev_fact_id = fact_id
                    break
                if status != "proposed":
                    break

        results.append(
            ControlAssessment(
                control_id=cid,
                status=status,
                evidence_fact_id=ev_fact_id,
                standard_refs=list(catalog_standards.get(cid, ())),
            )
        )

    return results


def compute_residual_risk(
    inherent_level: Severity,
    controls: Sequence[ControlAssessment],
) -> Severity:
    """Compute residual risk from evaluated control presence assessments (FR-T-7)."""
    return compute_residual_risk_from_statuses(inherent_level, [ctrl.status for ctrl in controls])

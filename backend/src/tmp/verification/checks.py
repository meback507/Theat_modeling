"""Additional verification checks: cross-source, contradiction, and stability sampling.

Requirements: FR-V-4, FR-V-5, FR-V-8.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from tmp.core.model.enums import FactStatus, SourceType


@dataclass(frozen=True)
class FactSnapshotForCheck:
    """Normalized fact metadata consumed by pure verification consistency checkers."""

    id: uuid.UUID
    subject_kind: str
    subject_id: uuid.UUID
    key: str
    value: Any
    source_type: SourceType
    origins: tuple[str, ...] = ()
    status: FactStatus = FactStatus.PROPOSED


@dataclass(frozen=True)
class CrossSourceConflict:
    """Disagreement between two independent evidence sources on the same fact key."""

    subject_kind: str
    subject_id: uuid.UUID
    key: str
    gate_reason: str
    values_by_origin: dict[str, str]
    affected_fact_ids: tuple[uuid.UUID, ...]


@dataclass(frozen=True)
class FactContradiction:
    """Pair of mutually incompatible known facts attached to the same subject."""

    subject_kind: str
    subject_id: uuid.UUID
    rule_id: str
    keys: tuple[str, ...]
    gate_reason: str
    reason: str
    affected_fact_ids: tuple[uuid.UUID, ...]


@dataclass(frozen=True)
class StabilityCheckOutcome:
    """Comparison result between pass-1 verifier verdict and alternate-seed stability sample."""

    threat_id: uuid.UUID
    stable: bool
    pass1_verdict: str
    pass2_verdict: str
    sample_seed: int
    temperature: float


def _norm_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, str):
        return val.strip().lower()
    if val is None:
        return "unknown"
    return json.dumps(val, sort_keys=True)


def _is_active_known_fact(f: FactSnapshotForCheck) -> bool:
    if f.status in {FactStatus.REJECTED, FactStatus.UNKNOWN}:
        return False
    return _norm_value(f.value) != "unknown"


def _origin_label(f: FactSnapshotForCheck) -> str:
    if f.origins:
        return "|".join(sorted(set(f.origins)))
    return f.source_type.value


def detect_cross_source_conflicts(facts: list[FactSnapshotForCheck]) -> list[CrossSourceConflict]:
    """Detect conflicting values across independent origins on the same subject & key (FR-V-4)."""
    grouped: dict[tuple[str, uuid.UUID, str], list[FactSnapshotForCheck]] = {}
    for fact in facts:
        if not _is_active_known_fact(fact):
            continue
        grouped.setdefault((fact.subject_kind, fact.subject_id, fact.key), []).append(fact)

    conflicts: list[CrossSourceConflict] = []
    for (skind, sid, key), group in sorted(
        grouped.items(), key=lambda kv: (kv[0][0], str(kv[0][1]), kv[0][2])
    ):
        values_by_origin: dict[str, str] = {}
        for item in group:
            orig = _origin_label(item)
            values_by_origin[orig] = _norm_value(item.value)
        distinct_values = set(values_by_origin.values())
        if len(values_by_origin) >= 2 and len(distinct_values) >= 2:
            conflicts.append(
                CrossSourceConflict(
                    subject_kind=skind,
                    subject_id=sid,
                    key=key,
                    gate_reason=f"cross_source_conflict:{key}:{sid}",
                    values_by_origin=values_by_origin,
                    affected_fact_ids=tuple(f.id for f in group),
                )
            )
    return conflicts


def detect_fact_contradictions(facts: list[FactSnapshotForCheck]) -> list[FactContradiction]:
    """Detect mutually exclusive fact combinations on the same subject (FR-V-8)."""
    by_subject: dict[tuple[str, uuid.UUID], dict[str, list[FactSnapshotForCheck]]] = {}
    for fact in facts:
        if not _is_active_known_fact(fact):
            continue
        by_subject.setdefault((fact.subject_kind, fact.subject_id), {}).setdefault(
            fact.key, []
        ).append(fact)

    findings: list[FactContradiction] = []
    for (skind, sid), key_map in sorted(
        by_subject.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))
    ):
        # 1. Duplicate conflicting values for same key on same subject
        for key, items in sorted(key_map.items()):
            distinct_vals = {_norm_value(i.value) for i in items}
            if len(distinct_vals) >= 2:
                findings.append(
                    FactContradiction(
                        subject_kind=skind,
                        subject_id=sid,
                        rule_id=f"conflicting_duplicate_{key}",
                        keys=(key,),
                        gate_reason=f"fact_contradiction:conflicting_duplicate_{key}:{sid}",
                        reason=(
                            f"Fact key '{key}' has conflicting values: "
                            f"{', '.join(sorted(distinct_vals))}"
                        ),
                        affected_fact_ids=tuple(i.id for i in items),
                    )
                )

        # 2. authn.required=false vs active authn.mechanism
        req_facts = key_map.get("authn.required", [])
        mech_facts = key_map.get("authn.mechanism", [])
        if any(_norm_value(f.value) == "false" for f in req_facts) and any(
            _norm_value(f.value) not in {"none", "anonymous", "false", "unknown", ""}
            for f in mech_facts
        ):
            affected = tuple(f.id for f in [*req_facts, *mech_facts])
            findings.append(
                FactContradiction(
                    subject_kind=skind,
                    subject_id=sid,
                    rule_id="authn_required_vs_mechanism",
                    keys=("authn.required", "authn.mechanism"),
                    gate_reason=f"fact_contradiction:authn_required_vs_mechanism:{sid}",
                    reason="authn.required=false contradicts active authn.mechanism",
                    affected_fact_ids=affected,
                )
            )

        # 3. transport.encrypted=false vs tls.enforced=true / https.required=true
        enc_facts = key_map.get("transport.encrypted", [])
        tls_facts = [*key_map.get("tls.enforced", []), *key_map.get("https.required", [])]
        if any(_norm_value(f.value) == "false" for f in enc_facts) and any(
            _norm_value(f.value) == "true" for f in tls_facts
        ):
            findings.append(
                FactContradiction(
                    subject_kind=skind,
                    subject_id=sid,
                    rule_id="transport_unencrypted_vs_tls_enforced",
                    keys=("transport.encrypted", "tls.enforced"),
                    gate_reason=f"fact_contradiction:transport_unencrypted_vs_tls_enforced:{sid}",
                    reason="transport.encrypted=false contradicts tls.enforced/https.required=true",
                    affected_fact_ids=tuple(f.id for f in [*enc_facts, *tls_facts]),
                )
            )

        # 4. deploy.exposure=internet/public vs network.isolated=true
        exp_facts = key_map.get("deploy.exposure", [])
        iso_facts = key_map.get("network.isolated", [])
        if any(_norm_value(f.value) in {"internet", "public"} for f in exp_facts) and any(
            _norm_value(f.value) == "true" for f in iso_facts
        ):
            findings.append(
                FactContradiction(
                    subject_kind=skind,
                    subject_id=sid,
                    rule_id="internet_exposure_vs_network_isolated",
                    keys=("deploy.exposure", "network.isolated"),
                    gate_reason=f"fact_contradiction:internet_exposure_vs_network_isolated:{sid}",
                    reason="deploy.exposure=internet contradicts network.isolated=true",
                    affected_fact_ids=tuple(f.id for f in [*exp_facts, *iso_facts]),
                )
            )

    return findings


def evaluate_stability_verdicts(
    *,
    threat_id: uuid.UUID,
    pass1_verdict: str,
    pass2_verdict: str,
    sample_seed: int,
    temperature: float,
) -> StabilityCheckOutcome:
    """Compare verification verdict stability across seeds/temperatures (FR-V-5)."""
    p1 = pass1_verdict.strip().lower()
    p2 = pass2_verdict.strip().lower()
    return StabilityCheckOutcome(
        threat_id=threat_id,
        stable=(p1 == p2),
        pass1_verdict=p1,
        pass2_verdict=p2,
        sample_seed=sample_seed,
        temperature=temperature,
    )

"""Threat verification engine: P-VERIFY-THREAT, contradiction gate items, min confidence.

Requirements: FR-V-1, FR-V-2, FR-V-3, FR-V-6, FR-V-7.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.model.enums import FactStatus, ThreatState, VerificationState
from tmp.core.model.orm import EvidenceORM
from tmp.core.model.provenance import EvidenceInput
from tmp.verification.evidence_checker import (
    EvidenceIssue,
    EvidenceSourceIndex,
    check_threat_evidence,
)
from tmp.verification.sanitizer import sanitize_free_text

_TERMINAL_HUMAN_STATES = {
    ThreatState.ACCEPTED,
    ThreatState.REJECTED,
    ThreatState.MITIGATED,
    ThreatState.RISK_ACCEPTED,
}


@dataclass(frozen=True)
class VerificationDecision:
    """Computed verification state, propagated confidence, and gate/sanitization actions."""

    blocked: bool
    verification: VerificationState
    state: ThreatState
    confidence: float
    sanitized_title: str
    sanitized_scenario: str
    sanitized_rationale: str | None = None
    contradicted: bool = False
    open_gate_item: bool = False
    gate_reason: str | None = None
    issues: list[EvidenceIssue] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    llm_called: bool = False
    llm_failed: bool = False
    llm_verdict: str | None = None


def propagate_min_confidence(
    current_confidence: float,
    supporting_fact_confidences: Sequence[float],
    *,
    cap: float | None = None,
) -> float:
    """Propagate confidence strictly by minimum across threat and supporting facts (FR-V-3)."""
    bounded = [max(0.0, min(1.0, float(current_confidence)))]
    for fc in supporting_fact_confidences:
        bounded.append(max(0.0, min(1.0, float(fc))))
    if cap is not None:
        bounded.append(max(0.0, min(1.0, float(cap))))
    return round(min(bounded), 2)


def _downgrade_state(current_state: ThreatState) -> ThreatState:
    if current_state in _TERMINAL_HUMAN_STATES:
        return current_state
    return ThreatState.NEEDS_INFO


def _promote_verified_state(current_state: ThreatState) -> ThreatState:
    if current_state in _TERMINAL_HUMAN_STATES:
        return current_state
    return ThreatState.VERIFIED


def _plausible_state(current_state: ThreatState) -> ThreatState:
    if current_state in _TERMINAL_HUMAN_STATES:
        return current_state
    return ThreatState.PROPOSED


def verify_threat_record(
    *,
    threat_key: str,
    title: str,
    scenario: str,
    evidence: Sequence[EvidenceORM | EvidenceInput],
    current_confidence: float,
    current_state: ThreatState,
    supporting_fact_confidences: Sequence[float],
    supporting_fact_statuses: Sequence[FactStatus],
    required_conditions: Sequence[str],
    source_index: EvidenceSourceIndex,
    gateway: LLMGateway | None = None,
    run_id: uuid.UUID | None = None,
    session: Session | None = None,
    risk_rationale: str | None = None,
) -> VerificationDecision:
    """Verify one threat record using evidence resolution, P-VERIFY-THREAT, and min-confidence."""
    clean_title = sanitize_free_text(title, fallback=f"Threat {threat_key}", max_length=300)
    clean_scenario = sanitize_free_text(scenario, fallback="Threat scenario redacted.")
    clean_risk_rat = (
        sanitize_free_text(risk_rationale, fallback="") if risk_rationale is not None else None
    )

    propagated_conf = propagate_min_confidence(current_confidence, supporting_fact_confidences)

    # FR-V-1: Verify every cited evidence item resolves cleanly
    ev_check = check_threat_evidence(evidence=evidence, source_index=source_index)
    if not ev_check.valid:
        return VerificationDecision(
            blocked=True,
            verification=VerificationState.NEEDS_INFO,
            state=_downgrade_state(current_state),
            confidence=propagated_conf,
            sanitized_title=clean_title,
            sanitized_scenario=clean_scenario,
            sanitized_rationale=clean_risk_rat,
            issues=list(ev_check.issues),
        )

    has_unknown_fact = any(status == FactStatus.UNKNOWN for status in supporting_fact_statuses)
    conditions = list(required_conditions) or [
        "Vulnerable component/behavior exists as described in cited evidence."
    ]

    # FR-V-2: Run P-VERIFY-THREAT through LLMGateway when available
    if gateway is not None:
        threat_summary = json.dumps(
            {
                "threat_key": threat_key,
                "title": clean_title,
                "scenario": clean_scenario[:600],
            },
            sort_keys=True,
        )
        try:
            outcome = gateway.invoke(
                GatewayRequest(
                    prompt_id="P-VERIFY-THREAT",
                    prompt_version="v1",
                    variables={
                        "threat": threat_summary,
                        "conditions": json.dumps(conditions),
                    },
                    data_blocks=list(ev_check.resolved_excerpts),
                    run_id=run_id,
                    stage="verifying",
                ),
                session=session,
            )
        except ServiceUnavailableError:
            return VerificationDecision(
                blocked=False,
                verification=(
                    VerificationState.NEEDS_INFO
                    if has_unknown_fact
                    else VerificationState.PLAUSIBLE
                ),
                state=(
                    _downgrade_state(current_state)
                    if has_unknown_fact
                    else _plausible_state(current_state)
                ),
                confidence=propagated_conf,
                sanitized_title=clean_title,
                sanitized_scenario=clean_scenario,
                sanitized_rationale=clean_risk_rat,
                llm_called=True,
                llm_failed=True,
            )

        if outcome.status == "unknown":
            return VerificationDecision(
                blocked=False,
                verification=VerificationState.NEEDS_INFO,
                state=_downgrade_state(current_state),
                confidence=propagated_conf,
                sanitized_title=clean_title,
                sanitized_scenario=clean_scenario,
                sanitized_rationale=clean_risk_rat,
                tokens_in=outcome.tokens_in,
                tokens_out=outcome.tokens_out,
                cost_usd=outcome.cost_usd,
                llm_called=True,
            )

        verdict_list = outcome.data.get("conditions")
        parsed_conds = verdict_list if isinstance(verdict_list, list) else []
        verdicts = [
            str(item.get("verdict", "unknown")) for item in parsed_conds if isinstance(item, dict)
        ]
        overall = str(outcome.data.get("overall", "needs_info")).lower()
        rationale = sanitize_free_text(
            str(outcome.data.get("rationale", "")),
            fallback="Verifier completed.",
            max_length=400,
        )

        # Guard: 'verified' requires at least one cited 'yes' verdict and no 'no' verdicts
        if overall == "verified":
            if "no" in verdicts or "yes" not in verdicts or has_unknown_fact:
                overall = "plausible" if "no" not in verdicts else "needs_info"

        if overall == "verified":
            return VerificationDecision(
                blocked=False,
                verification=VerificationState.VERIFIED,
                state=_promote_verified_state(current_state),
                confidence=propagated_conf,
                sanitized_title=clean_title,
                sanitized_scenario=clean_scenario,
                sanitized_rationale=clean_risk_rat,
                tokens_in=outcome.tokens_in,
                tokens_out=outcome.tokens_out,
                cost_usd=outcome.cost_usd,
                llm_called=True,
                llm_verdict=overall,
            )

        if overall == "contradicted":
            gate_msg = sanitize_free_text(
                f"verifier_contradicted:{threat_key}: {rationale}",
                fallback=f"verifier_contradicted:{threat_key}",
                max_length=300,
            )
            return VerificationDecision(
                blocked=False,
                verification=VerificationState.NEEDS_INFO,
                state=_downgrade_state(current_state),
                confidence=propagated_conf,
                sanitized_title=clean_title,
                sanitized_scenario=clean_scenario,
                sanitized_rationale=clean_risk_rat,
                contradicted=True,
                open_gate_item=True,
                gate_reason=gate_msg,
                tokens_in=outcome.tokens_in,
                tokens_out=outcome.tokens_out,
                cost_usd=outcome.cost_usd,
                llm_called=True,
                llm_verdict=overall,
            )

        if overall == "plausible" and not has_unknown_fact:
            return VerificationDecision(
                blocked=False,
                verification=VerificationState.PLAUSIBLE,
                state=_plausible_state(current_state),
                confidence=propagated_conf,
                sanitized_title=clean_title,
                sanitized_scenario=clean_scenario,
                sanitized_rationale=clean_risk_rat,
                tokens_in=outcome.tokens_in,
                tokens_out=outcome.tokens_out,
                cost_usd=outcome.cost_usd,
                llm_called=True,
                llm_verdict=overall,
            )

        return VerificationDecision(
            blocked=False,
            verification=VerificationState.NEEDS_INFO,
            state=_downgrade_state(current_state),
            confidence=propagated_conf,
            sanitized_title=clean_title,
            sanitized_scenario=clean_scenario,
            sanitized_rationale=clean_risk_rat,
            tokens_in=outcome.tokens_in,
            tokens_out=outcome.tokens_out,
            cost_usd=outcome.cost_usd,
            llm_called=True,
            llm_verdict=overall,
        )

    # Deterministic fallback without LLM verifier: valid evidence keeps PLAUSIBLE unless unknown
    fallback_state = (
        VerificationState.NEEDS_INFO if has_unknown_fact else VerificationState.PLAUSIBLE
    )
    return VerificationDecision(
        blocked=False,
        verification=fallback_state,
        state=(
            _downgrade_state(current_state) if has_unknown_fact else _plausible_state(current_state)
        ),
        confidence=propagated_conf,
        sanitized_title=clean_title,
        sanitized_scenario=clean_scenario,
        sanitized_rationale=clean_risk_rat,
    )


def sample_threat_stability(
    *,
    threat_key: str,
    title: str,
    scenario: str,
    evidence: Sequence[EvidenceORM | EvidenceInput],
    required_conditions: Sequence[str],
    source_index: EvidenceSourceIndex,
    gateway: LLMGateway,
    run_id: uuid.UUID | None,
    session: Session | None,
    sample_seed: int = 42,
    sample_temperature: float = 0.35,
) -> tuple[str | None, int, int, float]:
    """Re-run P-VERIFY-THREAT with an alternate seed/temperature for stability sampling (FR-V-5)."""
    ev_check = check_threat_evidence(evidence=evidence, source_index=source_index)
    if not ev_check.valid:
        return None, 0, 0, 0.0
    threat_summary = json.dumps(
        {
            "threat_key": threat_key,
            "title": sanitize_free_text(title, fallback=f"Threat {threat_key}", max_length=300),
            "scenario": sanitize_free_text(scenario, fallback="Threat scenario redacted.")[:600],
        },
        sort_keys=True,
    )
    conditions = list(required_conditions) or [
        "Vulnerable component/behavior exists as described in cited evidence."
    ]
    try:
        outcome = gateway.invoke(
            GatewayRequest(
                prompt_id="P-VERIFY-THREAT",
                prompt_version="v1",
                variables={
                    "threat": threat_summary,
                    "conditions": json.dumps(conditions),
                },
                data_blocks=list(ev_check.resolved_excerpts),
                run_id=run_id,
                stage="verifying",
                seed=sample_seed,
                temperature_override=sample_temperature,
            ),
            session=session,
        )
    except ServiceUnavailableError:
        return None, 0, 0, 0.0
    if outcome.status == "unknown":
        return "needs_info", outcome.tokens_in, outcome.tokens_out, outcome.cost_usd
    return (
        str(outcome.data.get("overall", "needs_info")).lower(),
        outcome.tokens_in,
        outcome.tokens_out,
        outcome.cost_usd,
    )

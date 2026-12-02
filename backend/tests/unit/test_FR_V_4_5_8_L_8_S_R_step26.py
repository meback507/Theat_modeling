"""Step 26 TDD unit tests: extra verification, rules-only mode, settings safety, webhooks.

Requirements: FR-V-4, FR-V-5, FR-V-8, FR-L-8, FR-S-1, FR-S-2, FR-R-8.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid

import pytest
from pydantic import ValidationError as PydanticValidationError

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings, load_settings
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import FactStatus, Layer, SourceType, ThreatState, VerificationState
from tmp.core.model.notifications import (
    HttpxWebhookDispatcher,
    NoopWebhookDispatcher,
    WebhookEndpointConfig,
    WebhookSettingsPayload,
    compute_webhook_signature,
    sanitize_webhook_payload,
    verify_webhook_signature,
)
from tmp.core.model.platform_settings import (
    FrameworkSettingsPayload,
    LLMProviderSetting,
    LLMSettingsUpdateInput,
    RetentionSettingsPayload,
)
from tmp.verification.checks import (
    FactSnapshotForCheck,
    detect_cross_source_conflicts,
    detect_fact_contradictions,
    evaluate_stability_verdicts,
)


def _fact(
    *,
    subject_id: uuid.UUID,
    key: str,
    value: object,
    source_type: SourceType = SourceType.DETERMINISTIC,
    origins: tuple[str, ...] = ("adapter:fastapi",),
    status: FactStatus = FactStatus.PROPOSED,
) -> FactSnapshotForCheck:
    return FactSnapshotForCheck(
        id=uuid7(),
        subject_kind="node",
        subject_id=subject_id,
        key=key,
        value=value,
        source_type=source_type,
        origins=origins,
        status=status,
    )


def test_FR_V_4_cross_source_checker_flags_disagreement_between_independent_sources() -> None:
    """FR-V-4: Code vs OpenAPI or deterministic vs LLM disagreements produce conflicts."""
    ep_id = uuid7()
    facts = [
        _fact(
            subject_id=ep_id,
            key="authn.required",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            origins=("adapter:fastapi",),
        ),
        _fact(
            subject_id=ep_id,
            key="authn.required",
            value=False,
            source_type=SourceType.IMPORTED,
            origins=("artifact:openapi",),
        ),
        # Equal values across sources must NOT be flagged
        _fact(
            subject_id=ep_id,
            key="transport.encrypted",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            origins=("adapter:k8s",),
        ),
        _fact(
            subject_id=ep_id,
            key="transport.encrypted",
            value=True,
            source_type=SourceType.LLM,
            origins=("llm:P-DOC-EXTRACT",),
        ),
        # Rejected/unknown facts must not participate
        _fact(
            subject_id=ep_id,
            key="data.pii",
            value=False,
            source_type=SourceType.LLM,
            origins=("llm",),
            status=FactStatus.REJECTED,
        ),
        _fact(
            subject_id=ep_id,
            key="data.pii",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            origins=("adapter:python",),
        ),
    ]

    conflicts = detect_cross_source_conflicts(facts)
    assert len(conflicts) == 1
    c = conflicts[0]
    assert c.subject_id == ep_id
    assert c.key == "authn.required"
    assert c.gate_reason.startswith("cross_source_conflict:authn.required:")
    assert len(c.affected_fact_ids) == 2


def test_FR_V_8_contradiction_detector_flags_impossible_fact_combinations() -> None:
    """FR-V-8: Mutually exclusive facts on the same subject trigger contradiction findings."""
    node_auth = uuid7()
    node_tls = uuid7()
    node_net = uuid7()
    node_clean = uuid7()

    facts = [
        # Pair 1: authn.required=False yet active jwt mechanism
        _fact(subject_id=node_auth, key="authn.required", value=False),
        _fact(subject_id=node_auth, key="authn.mechanism", value="jwt"),
        # Pair 2: transport.encrypted=False yet tls.enforced=True
        _fact(subject_id=node_tls, key="transport.encrypted", value=False),
        _fact(subject_id=node_tls, key="tls.enforced", value=True),
        # Pair 3: deploy.exposure=internet yet network.isolated=True
        _fact(subject_id=node_net, key="deploy.exposure", value="internet"),
        _fact(subject_id=node_net, key="network.isolated", value=True),
        # Clean node: coherent
        _fact(subject_id=node_clean, key="authn.required", value=True),
        _fact(subject_id=node_clean, key="authn.mechanism", value="oidc"),
    ]

    contradictions = detect_fact_contradictions(facts)
    rules_by_subject = {(c.subject_id, c.rule_id) for c in contradictions}
    assert (node_auth, "authn_required_vs_mechanism") in rules_by_subject
    assert (node_tls, "transport_unencrypted_vs_tls_enforced") in rules_by_subject
    assert (node_net, "internet_exposure_vs_network_isolated") in rules_by_subject
    assert all(c.subject_id != node_clean for c in contradictions)


def test_FR_V_5_stability_check_flags_divergent_verdicts() -> None:
    """FR-V-5: Different verifier verdicts across seeds flag unstable threats."""
    tid_stable = uuid7()
    tid_unstable = uuid7()

    res_stable = evaluate_stability_verdicts(
        threat_id=tid_stable,
        pass1_verdict="yes",
        pass2_verdict="yes",
        sample_seed=42,
        temperature=0.35,
    )
    assert res_stable.stable is True

    res_unstable = evaluate_stability_verdicts(
        threat_id=tid_unstable,
        pass1_verdict="yes",
        pass2_verdict="no",
        sample_seed=42,
        temperature=0.35,
    )
    assert res_unstable.stable is False
    assert res_unstable.pass1_verdict == "yes"
    assert res_unstable.pass2_verdict == "no"
    assert res_unstable.sample_seed == 42


def test_FR_L_8_rules_only_capabilities_reports_unavailable_features() -> None:
    """FR-L-8: Rules-only mode states clearly which LLM capabilities are unavailable."""
    base: AppSettings = load_settings()
    cap_empty = compute_rules_only_capabilities(base, db_llm_config=None)
    assert cap_empty.rules_only_mode is True
    assert "llm_threat_context_generation" in cap_empty.unavailable_capabilities
    assert "llm_evidence_verification" in cap_empty.unavailable_capabilities

    cap_toggle = compute_rules_only_capabilities(
        base,
        db_llm_config={
            "rules_only": True,
            "providers": [
                {
                    "name": "primary",
                    "kind": "openai_compatible",
                    "api_base": "https://llm.internal/v1",
                    "api_key_env": "LLM_API_KEY",
                    "redaction_required": True,
                }
            ],
        },
    )
    assert cap_toggle.rules_only_mode is True
    assert cap_toggle.reason == "admin_rules_only_enabled"

    cap_active = compute_rules_only_capabilities(
        base,
        db_llm_config={
            "rules_only": False,
            "providers": [
                {
                    "name": "primary",
                    "kind": "openai_compatible",
                    "api_base": "https://llm.internal/v1",
                    "api_key_env": "LLM_API_KEY",
                    "redaction_required": True,
                }
            ],
        },
    )
    assert cap_active.rules_only_mode is False
    assert cap_active.unavailable_capabilities == []


def test_FR_S_1_settings_validation_rejects_inline_secrets_and_bad_values() -> None:
    """FR-S-1: LLM settings forbid inline secrets and enforce valid schemas."""
    with pytest.raises(PydanticValidationError):
        LLMProviderSetting(
            name="primary",
            kind="openai",
            api_base="https://api.openai.com/v1",
            api_key_env="sk-live-inline-secret-leak",
        )

    with pytest.raises(PydanticValidationError):
        LLMSettingsUpdateInput.model_validate(
            {
                "providers": [
                    {
                        "name": "primary",
                        "kind": "openai",
                        "api_key": "sk-should-not-be-here",
                    }
                ]
            }
        )

    with pytest.raises(PydanticValidationError):
        FrameworkSettingsPayload(
            enabled_methodologies=["stride"],
            default_methodology="pasta",
            enabled_taxonomies=["cwe"],
        )

    with pytest.raises(PydanticValidationError):
        RetentionSettingsPayload(
            inputs_days=0, llm_prompts_days=30, audit_log_days=365, exports_days=30
        )


def test_FR_R_8_webhook_payload_sanitization_and_hmac_signature() -> None:
    """FR-R-8: Webhooks strip code/excerpts/secrets and produce verifiable HMAC-SHA256."""
    tid = uuid7()
    pid = uuid7()
    clean = sanitize_webhook_payload(
        "threat.state_changed",
        {
            "project_id": str(pid),
            "threat_id": str(tid),
            "state": ThreatState.ACCEPTED.value,
            "summary": "Accepted BOLA threat",
            "source_code": "def leak(): return secret",
            "excerpt": "AKIA1234567890EXAMPLE",
            "api_key": "must_be_dropped",
            "prompt": "do not send prompts",
        },
    )
    assert clean["project_id"] == str(pid)
    assert clean["threat_id"] == str(tid)
    assert clean["state"] == "accepted"
    assert "source_code" not in clean
    assert "excerpt" not in clean
    assert "api_key" not in clean
    assert "prompt" not in clean

    secret = b"webhook-hmac-signing-key-test"
    ts = dt.datetime(2026, 12, 2, 10, 0, 0, tzinfo=dt.UTC).isoformat()
    body = json.dumps(clean, sort_keys=True).encode("utf-8")
    sig = compute_webhook_signature(secret, ts, body)
    assert sig.startswith("sha256=")
    assert verify_webhook_signature(secret, ts, body, sig) is True
    assert verify_webhook_signature(secret, ts, body + b" ", sig) is False

    ep = WebhookEndpointConfig(
        url="https://hooks.internal.test/webhook",
        events=["run.completed", "gate.opened"],
        secret_env="TEST_HOOK_SECRET",  # noqa: S106
    )
    cfg = WebhookSettingsPayload(enabled=True, endpoints=[ep])
    assert len(cfg.endpoints) == 1
    noop = NoopWebhookDispatcher()
    delivery = noop.deliver(url=ep.url, event_type="run.completed", headers={}, body=body)
    assert delivery.status_code == 204
    _ = (HttpxWebhookDispatcher, Layer, VerificationState)

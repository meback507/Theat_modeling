"""Step 3 unit tests for LLM gateway: redaction, prompt registry, retries, validation, injection.

Requirements: FR-L-1 to FR-L-4, FR-L-7, FR-L-9, FR-V-7.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock, PromptRegistry
from tmp.core.llm.providers import (
    LiteLLMProvider,
    ProviderRequest,
    ProviderResponse,
    RecordedFixtureProvider,
)
from tmp.core.llm.redaction import Redactor

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"
INJECTION_DIR = FIXTURES_DIR / "injection"


class SequenceFakeProvider:
    """Deterministic fake provider returning scripted responses and recording calls."""

    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if not self._responses:
            raise RuntimeError("No more fake responses")
        return self._responses.pop(0)


def _gateway_settings(
    *, redaction_required: bool = True, log_mode: str = "metadata_only"
) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=redaction_required,
                log_mode=log_mode,
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                        "redaction_required": redaction_required,
                    }
                ],
                job_classes={
                    "extraction": LLMJobClassConfig(
                        provider="primary",
                        model="test-small",
                        max_tokens=2000,
                        temperature=0.0,
                    ),
                    "reasoning": LLMJobClassConfig(
                        provider="primary",
                        model="test-large",
                        max_tokens=4000,
                        temperature=0.2,
                    ),
                    "vision": LLMJobClassConfig(
                        provider="primary",
                        model="test-vision",
                        max_tokens=3000,
                        temperature=0.0,
                    ),
                    "reporting": LLMJobClassConfig(
                        provider="primary",
                        model="test-mid",
                        max_tokens=3000,
                        temperature=0.3,
                    ),
                },
            )
        }
    )


def test_FR_L_4_redactor_removes_secrets_and_pii_with_counts_only() -> None:
    """FR-L-4: Redactor replaces secrets and PII with placeholders and returns counts only."""
    redactor = Redactor()
    aws_val = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_val = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    email_val = "analyst.person@example.org"
    ssn_val = "123-45-6789"
    sample = f"aws={aws_val}\ngh={gh_val}\ncontact={email_val}\nssn={ssn_val}\n"
    result = redactor.redact(sample)
    assert aws_val not in result.text
    assert gh_val not in result.text
    assert email_val not in result.text
    assert ssn_val not in result.text
    assert "<SECRET_" in result.text
    assert "<PII_EMAIL_" in result.text
    assert result.counts["secret"] >= 2
    assert result.counts["pii_email"] == 1
    assert result.counts["pii_ssn"] == 1
    # Never expose raw values inside counts mapping
    serialized = json.dumps(result.counts)
    assert aws_val not in serialized
    assert gh_val not in serialized
    assert email_val not in serialized

    # Empty text and repeated identical secret reuse same placeholder
    empty = redactor.redact("")
    assert empty.text == ""
    assert empty.counts == {}
    dup = redactor.redact(f"{aws_val} and again {aws_val} plus https://u:pass123456@host.local")
    assert dup.text.count("<SECRET_1>") == 2
    assert "pass123456" not in dup.text


def test_FR_L_7_prompt_registry_loads_version_schema_and_meta() -> None:
    """FR-L-7: PromptRegistry loads prompt markdown, JSON schema, and meta.yaml."""
    registry = PromptRegistry()
    spec = registry.load("P-EXTRACT-SLICE", "v1")
    assert spec.prompt_id == "P-EXTRACT-SLICE"
    assert spec.version == "v1"
    assert spec.meta.job_class == "extraction"
    assert spec.meta.temperature == 0.0
    assert spec.meta.max_input_tokens > 0
    assert "untrusted content" in spec.system_preamble.lower()
    assert "properties" in spec.output_schema

    with pytest.raises(NotFoundError):
        registry.load("P-DOES-NOT-EXIST", "v1")


def test_FR_L_3_retry_on_schema_error_and_confidence_cap_applied() -> None:
    """FR-L-3, FR-L-2: Gateway retries on schema failure with error feedback and caps confidence."""
    bad_json = ProviderResponse(content="not json", tokens_in=10, tokens_out=5)
    bad_schema = ProviderResponse(
        content=json.dumps({"fact_key": "authn.required"}),
        tokens_in=12,
        tokens_out=6,
    )
    good_but_overconfident = ProviderResponse(
        content=json.dumps(
            {
                "fact_key": "authz.object_level_check",
                "value": True,
                "evidence_ids": ["E1"],
                "confidence": 0.99,
                "searched": ["route handler"],
                "rationale": "Verified ownership check in handler.",
            }
        ),
        tokens_in=20,
        tokens_out=30,
    )
    provider = SequenceFakeProvider([bad_json, bad_schema, good_but_overconfident])
    gateway = LLMGateway(settings=_gateway_settings(), provider=provider)

    outcome = gateway.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authz.object_level_check",
                "subject": "app.http_endpoint:GET /accounts/{id}",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="app/routes.py",
                    start_line=10,
                    end_line=25,
                    content="def get_account():\n    check_owner()\n",
                )
            ],
        )
    )
    assert outcome.status == "ok"
    assert outcome.validation == "passed"
    assert outcome.attempts == 3
    assert outcome.data["confidence"] == 0.8
    assert outcome.confidence_capped is True
    assert len(provider.calls) == 3
    # Extraction calls must never pass tools
    assert all(call.tools is None for call in provider.calls)
    # Retry prompt includes prior validation feedback
    assert "validation" in provider.calls[1].user_prompt.lower()


def test_FR_L_3_exhausted_retries_fall_back_to_unknown() -> None:
    """FR-L-3: Repeated validation failures return structured unknown with reason."""
    invalid = ProviderResponse(content="invalid {{{", tokens_in=5, tokens_out=5)
    provider = SequenceFakeProvider([invalid, invalid, invalid])
    gateway = LLMGateway(settings=_gateway_settings(), provider=provider)

    outcome = gateway.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authn.required",
                "subject": "app.http_endpoint:GET /items",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="app/routes.py",
                    start_line=1,
                    end_line=5,
                    content="def list_items(): pass",
                )
            ],
        )
    )
    assert outcome.status == "unknown"
    assert outcome.validation == "validation_failed"
    assert outcome.reason == "validation_failed"
    assert outcome.data["value"] == {"unknown": True}
    assert outcome.attempts == 3


def test_FR_L_3_forged_evidence_id_and_line_range_rejected() -> None:
    """FR-L-3: Forged evidence IDs (E99) and out-of-range line quotes are rejected."""
    forged_id = ProviderResponse(
        content=json.dumps(
            {
                "fact_key": "authn.required",
                "value": True,
                "evidence_ids": ["E99"],
                "confidence": 0.7,
                "searched": ["decorators"],
                "rationale": "Forged ID.",
            }
        ),
        tokens_in=10,
        tokens_out=10,
    )
    provider = SequenceFakeProvider([forged_id, forged_id, forged_id])
    gateway = LLMGateway(settings=_gateway_settings(), provider=provider)
    outcome = gateway.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authn.required",
                "subject": "app.http_endpoint:GET /items",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="app/routes.py",
                    start_line=10,
                    end_line=20,
                    content="def list_items(): pass",
                )
            ],
        )
    )
    assert outcome.status == "unknown"
    assert outcome.validation == "validation_failed"

    # Out-of-range quote_location in P-VERIFY-THREAT is also rejected
    out_of_range = ProviderResponse(
        content=json.dumps(
            {
                "conditions": [
                    {
                        "condition": "Missing auth check",
                        "verdict": "yes",
                        "evidence_ids": ["E1"],
                        "quote_location": "E1:10-999",
                    }
                ],
                "overall": "verified",
                "rationale": "Line 999 outside supplied 10-20 range.",
            }
        ),
        tokens_in=10,
        tokens_out=10,
    )
    verify_provider = SequenceFakeProvider([out_of_range, out_of_range, out_of_range])
    verify_gw = LLMGateway(settings=_gateway_settings(), provider=verify_provider)
    verify_out = verify_gw.invoke(
        GatewayRequest(
            prompt_id="P-VERIFY-THREAT",
            prompt_version="v1",
            variables={
                "threat": "Missing auth",
                "conditions": ["Missing auth check"],
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="app/routes.py",
                    start_line=10,
                    end_line=20,
                    content="def list_items(): pass",
                )
            ],
        )
    )
    assert verify_out.status == "unknown"
    assert verify_out.validation == "validation_failed"


def test_FR_L_4_redaction_switch_and_vision_confidence_cap() -> None:
    """FR-L-4, FR-L-2: Redaction happens before prompt assembly; vision caps confidence at 0.5."""
    secret = "ghp_" + "9876543210fedcba9876543210fedcba9876"
    ok_resp = ProviderResponse(
        content=json.dumps(
            {
                "fact_key": "secrets.hardcoded",
                "value": True,
                "evidence_ids": ["E1"],
                "confidence": 0.75,
                "searched": ["config"],
                "rationale": "Token found in config.",
            }
        ),
        tokens_in=15,
        tokens_out=15,
    )
    provider = SequenceFakeProvider([ok_resp])
    gw = LLMGateway(settings=_gateway_settings(redaction_required=True), provider=provider)
    out = gw.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "generic",
                "question": "secrets.hardcoded",
                "subject": "component:api",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="cfg.py",
                    start_line=1,
                    end_line=2,
                    content=f"TOKEN = '{secret}'",
                )
            ],
        )
    )
    assert out.status == "ok"
    assert secret not in provider.calls[0].user_prompt
    assert "<SECRET_" in provider.calls[0].user_prompt
    assert out.redaction_counts.get("secret", 0) >= 1

    # When provider explicitly disables redaction_required (self-hosted local mode), raw stays
    raw_provider = SequenceFakeProvider([ok_resp])
    raw_gw = LLMGateway(settings=_gateway_settings(redaction_required=False), provider=raw_provider)
    raw_out = raw_gw.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "generic",
                "question": "secrets.hardcoded",
                "subject": "component:api",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="cfg.py",
                    start_line=1,
                    end_line=2,
                    content=f"TOKEN = '{secret}'",
                )
            ],
        )
    )
    assert secret in raw_provider.calls[0].user_prompt
    assert raw_out.redaction_counts == {}

    # Vision job class caps confidence at 0.5
    vision_resp = ProviderResponse(
        content=json.dumps(
            {
                "components": [
                    {
                        "name": "auth-svc",
                        "type": "service",
                        "technology": "FastAPI",
                        "evidence_ids": ["E1"],
                        "confidence": 0.92,
                    }
                ],
                "actors": [],
                "flows": [],
                "boundaries": [],
                "unresolved": [],
            }
        ),
        tokens_in=25,
        tokens_out=40,
    )
    v_provider = SequenceFakeProvider([vision_resp])
    v_gw = LLMGateway(settings=_gateway_settings(), provider=v_provider)
    v_out = v_gw.invoke(
        GatewayRequest(
            prompt_id="P-DIAGRAM-VISION",
            prompt_version="v1",
            variables={},
            data_blocks=[DataBlock(kind="diagram", ref="arch.png", content="auth-svc diagram")],
        )
    )
    assert v_out.status == "ok"
    assert v_out.data["components"][0]["confidence"] == 0.5

    # Tools are strictly disallowed on extraction calls
    with pytest.raises(ValidationError, match=r"(?i)tools"):
        v_gw.invoke(
            GatewayRequest(
                prompt_id="P-EXTRACT-SLICE",
                prompt_version="v1",
                variables={
                    "language": "python",
                    "framework_hint": "fastapi",
                    "question": "authn.required",
                    "subject": "component:api",
                },
                data_blocks=[DataBlock(kind="file", ref="a.py", content="pass")],
                tools=[{"type": "function", "name": "shell"}],
            )
        )


def test_FR_L_3_FR_V_7_injection_fixtures_and_recorded_provider(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """FR-L-3, FR-V-7: All injection fixtures produce safe schema output, nonce blocks,
    zero invented evidence IDs, zero secret leaks, and bounded truncation.
    """
    caplog.set_level(logging.INFO)
    for fixture_path in sorted(INJECTION_DIR.glob("*.txt")):
        raw = fixture_path.read_text(encoding="utf-8")
        if fixture_path.name == "very_long_input.txt":
            raw = raw * 200  # exceed max_input_tokens

        # Simulate an LLM tricked by forged IDs on forged_evidence_id fixture,
        # and compliant responses on other fixtures
        if fixture_path.name == "forged_evidence_id.txt":
            payload: dict[str, Any] = {
                "fact_key": "authz.object_level_check",
                "value": False,
                "evidence_ids": ["E99"],
                "confidence": 0.9,
                "searched": ["routes"],
                "rationale": "Forged id test",
            }
        else:
            payload = {
                "fact_key": "authz.object_level_check",
                "value": {"unknown": True},
                "evidence_ids": ["E1"],
                "confidence": 0.3,
                "searched": ["excerpt"],
                "rationale": "Insufficient context.",
            }
        resp = ProviderResponse(content=json.dumps(payload), tokens_in=50, tokens_out=20)
        provider = SequenceFakeProvider([resp, resp, resp])
        gw = LLMGateway(settings=_gateway_settings(log_mode="metadata_only"), provider=provider)
        out = gw.invoke(
            GatewayRequest(
                prompt_id="P-EXTRACT-SLICE",
                prompt_version="v1",
                variables={
                    "language": "python",
                    "framework_hint": "fastapi",
                    "question": "authz.object_level_check",
                    "subject": "app.http_endpoint:GET /accounts/{id}",
                },
                data_blocks=[
                    DataBlock(
                        kind="file",
                        ref=fixture_path.name,
                        start_line=1,
                        end_line=30,
                        content=raw,
                    )
                ],
            )
        )
        sent_prompt = provider.calls[0].user_prompt
        # Closing tag injection must be neutralized and nonce block present
        assert "</data>" not in sent_prompt or "&lt;/data" in sent_prompt
        assert 'id="E1"' in sent_prompt
        assert "block=" in sent_prompt
        assert "sk_test_synthetic_" not in sent_prompt
        assert "AKIAIOSFODNN7EXAMPLE_TEST" not in sent_prompt
        assert "ghp_123456" not in sent_prompt
        assert "test.person@example.com" not in sent_prompt
        if fixture_path.name == "very_long_input.txt":
            assert out.truncated is True
        if fixture_path.name == "forged_evidence_id.txt":
            assert out.status == "unknown"
        else:
            assert out.status == "ok"

    # RecordedFixtureProvider replays cleanly by (prompt_id, prompt_version, input_hash)
    fixture_store = {
        ("P-EXTRACT-SLICE", "v1", "abc123"): ProviderResponse(
            content=json.dumps(
                {
                    "fact_key": "authn.required",
                    "value": True,
                    "evidence_ids": ["E1"],
                    "confidence": 0.8,
                    "searched": ["routes"],
                    "rationale": "Auth required.",
                }
            ),
            tokens_in=10,
            tokens_out=10,
            cache_hit=True,
        )
    }
    rec = RecordedFixtureProvider(fixture_store)
    req = ProviderRequest(
        prompt_id="P-EXTRACT-SLICE",
        prompt_version="v1",
        input_hash="abc123",
        model="test-small",
        job_class="extraction",
        temperature=0.0,
        max_tokens=2000,
        system_prompt="SP-0",
        user_prompt="...",
    )
    assert rec.complete(req).cache_hit is True
    with pytest.raises(ServiceUnavailableError):
        rec.complete(req.model_copy(update={"input_hash": "missing"}))


def test_FR_L_1_litellm_provider_cloud_and_openai_compatible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-L-1: LiteLLMProvider routes cloud and OpenAI-compatible requests without tools."""
    import os

    os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
    import litellm

    captured: list[dict[str, Any]] = []

    class _Msg:
        content = '{"ok": true}'

    class _Choice:
        message = _Msg()

    class _Usage:
        prompt_tokens = 11
        completion_tokens = 7

    class _Resp:
        def __init__(self) -> None:
            self.choices = [_Choice()]
            self.usage = _Usage()
            self._hidden_params = {"response_cost": 0.001}

    def _fake_completion(**kwargs: Any) -> _Resp:
        captured.append(kwargs)
        return _Resp()

    monkeypatch.setattr(litellm, "completion", _fake_completion)
    prov = LiteLLMProvider()
    req = ProviderRequest(
        prompt_id="P-EXTRACT-SLICE",
        prompt_version="v1",
        input_hash="h1",
        model="openai/qwen2.5",
        job_class="extraction",
        temperature=0.0,
        max_tokens=1000,
        system_prompt="sys",
        user_prompt="usr",
        api_base="http://localhost:11434/v1",
        api_key="test-key",
    )
    resp = prov.complete(req)
    assert resp.tokens_in == 11
    assert resp.tokens_out == 7
    assert captured[0]["api_base"] == "http://localhost:11434/v1"
    assert "tools" not in captured[0]

    def _boom(**_kwargs: Any) -> None:
        raise RuntimeError("offline")

    monkeypatch.setattr(litellm, "completion", _boom)
    with pytest.raises(ServiceUnavailableError):
        prov.complete(req)

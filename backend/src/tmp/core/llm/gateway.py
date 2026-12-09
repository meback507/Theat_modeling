"""Central LLM gateway handling redaction, assembly, retries, validation, and accounting.

Every in-product LLM call passes through this module (`AGENTS.md`).
Requirements: FR-L-1 to FR-L-4, FR-L-7, FR-L-9.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
import uuid
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from tmp.core.common.config import AppSettings, LLMJobClassConfig
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.prompts import DataBlock, PromptRegistry, PromptSpec, assemble_prompt
from tmp.core.llm.providers import LiteLLMProvider, LLMProvider, ProviderRequest
from tmp.core.llm.redaction import Redactor
from tmp.core.llm.repositories import LLMCallRepository
from tmp.core.llm.validator import validate_llm_output

logger = logging.getLogger("tmp.core.llm.gateway")


class GatewayRequest(BaseModel):
    """Input specification for an LLM gateway invocation."""

    prompt_id: str
    prompt_version: str = "v1"
    variables: dict[str, Any] = Field(default_factory=dict)
    data_blocks: list[DataBlock] = Field(default_factory=list)
    run_id: uuid.UUID | None = None
    stage: str | None = None
    tools: list[dict[str, Any]] | None = None
    seed: int | None = None
    temperature_override: float | None = None


class GatewayOutcome(BaseModel):
    """Validated result returned from the LLM gateway."""

    status: Literal["ok", "unknown"]
    data: dict[str, Any]
    validation: str
    reason: str | None = None
    attempts: int
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    redaction_counts: dict[str, int] = Field(default_factory=dict)
    confidence_capped: bool = False
    truncated: bool = False


class LLMGateway:
    """Single entry point for all LLM invocations."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        provider: LLMProvider | None = None,
        registry: PromptRegistry | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self._settings = settings
        self._provider: LLMProvider = provider or LiteLLMProvider()
        self._registry = registry or PromptRegistry()
        self._redactor = redactor or Redactor()

    def _resolve_job_config(self, spec: PromptSpec) -> tuple[LLMJobClassConfig, dict[str, Any]]:
        job_cfg = self._settings.llm.job_classes.get(spec.meta.job_class)
        if job_cfg is None:
            job_cfg = LLMJobClassConfig(
                provider="primary",
                model="configured-in-settings",
                max_tokens=2000,
                temperature=spec.meta.temperature,
            )
        provider_cfg: dict[str, Any] = {}
        for item in self._settings.llm.providers:
            if item.get("name") == job_cfg.provider:
                provider_cfg = dict(item)
                break
        if not provider_cfg and len(self._settings.llm.providers) == 1:
            provider_cfg = dict(self._settings.llm.providers[0])
        return job_cfg, provider_cfg

    def _confidence_cap_for(self, job_class: str) -> float:
        if job_class == "vision":
            return self._settings.llm.vision_confidence_cap
        return self._settings.llm.llm_confidence_cap

    def _fallback_unknown(self, spec: PromptSpec, variables: dict[str, Any]) -> dict[str, Any]:
        payload = json.loads(json.dumps(spec.meta.unknown_template))
        if isinstance(payload, dict) and "fact_key" in payload and "question" in variables:
            payload["fact_key"] = str(variables["question"])
        return dict(payload)

    def invoke(
        self,
        request: GatewayRequest,
        *,
        session: Session | None = None,
    ) -> GatewayOutcome:
        """Execute a schema-constrained, redacted, validated LLM call."""
        spec = self._registry.load(request.prompt_id, request.prompt_version)
        if request.tools is not None and not spec.meta.allow_tools:
            raise ValidationError(
                f"Tools are forbidden for prompt {spec.prompt_id} ({spec.meta.job_class})"
            )

        job_cfg, provider_cfg = self._resolve_job_config(spec)
        must_redact = bool(
            provider_cfg.get("redaction_required", self._settings.llm.redaction_required)
        )

        total_redactions: dict[str, int] = {}
        clean_blocks: list[DataBlock] = []
        for block in request.data_blocks:
            if must_redact:
                red = self._redactor.redact(block.content)
                for cat, cnt in red.counts.items():
                    total_redactions[cat] = total_redactions.get(cat, 0) + cnt
                clean_blocks.append(block.model_copy(update={"content": red.text}))
            else:
                clean_blocks.append(block)

        clean_vars: dict[str, Any] = {}
        for k, v in request.variables.items():
            if must_redact and isinstance(v, str):
                red = self._redactor.redact(v)
                for cat, cnt in red.counts.items():
                    total_redactions[cat] = total_redactions.get(cat, 0) + cnt
                clean_vars[k] = red.text
            else:
                clean_vars[k] = v

        assembled = assemble_prompt(
            spec=spec,
            variables=clean_vars,
            data_blocks=clean_blocks,
        )
        hash_dict: dict[str, Any] = {
            "prompt_id": spec.prompt_id,
            "version": spec.version,
            "model": job_cfg.model,
            "vars": clean_vars,
            "blocks": [b.model_dump() for b in clean_blocks],
        }
        if request.seed is not None:
            hash_dict["seed"] = request.seed
        if request.temperature_override is not None:
            hash_dict["temperature_override"] = request.temperature_override
        hash_payload = json.dumps(hash_dict, sort_keys=True).encode("utf-8")
        input_hash = hashlib.sha256(hash_payload).hexdigest()

        api_key_env = provider_cfg.get("api_key_env")
        api_key = os.environ.get(str(api_key_env)) if api_key_env else None
        api_base = provider_cfg.get("api_base")
        model_name = job_cfg.model
        provider_kind = provider_cfg.get("kind")
        if provider_kind == "openai_compatible" and not model_name.startswith("openai/"):
            model_name = f"openai/{model_name}"
        elif provider_kind == "gemini":
            if "/" not in model_name:
                model_name = f"gemini/{model_name}"
            if api_base:
                # LiteLLM's Gemini adapter appends v1beta/models/* onto api_base automatically.
                clean_base = str(api_base).strip().rstrip("/")
                if clean_base.endswith("/v1beta") or clean_base.endswith("/v1"):
                    clean_base = clean_base.rsplit("/", 1)[0]
                api_base = clean_base or None

        if request.temperature_override is not None:
            temperature = request.temperature_override
        else:
            temperature = (
                0.0 if spec.meta.job_class in {"extraction", "vision"} else spec.meta.temperature
            )
        cap = self._confidence_cap_for(spec.meta.job_class)

        start_ms = time.monotonic()
        total_in = 0
        total_out = 0
        total_cost = 0.0
        last_error = ""
        current_user_prompt = assembled.user_prompt
        max_attempts = 1 + spec.meta.max_retries

        for attempt in range(1, max_attempts + 1):
            prov_req = ProviderRequest(
                prompt_id=spec.prompt_id,
                prompt_version=spec.version,
                input_hash=input_hash,
                model=model_name,
                job_class=spec.meta.job_class,
                temperature=temperature,
                max_tokens=job_cfg.max_tokens,
                system_prompt=assembled.system_prompt,
                user_prompt=current_user_prompt,
                api_base=str(api_base) if api_base else None,
                api_key=api_key,
                tools=None if not spec.meta.allow_tools else request.tools,
                seed=request.seed,
            )
            prov_resp = self._provider.complete(prov_req)
            total_in += prov_resp.tokens_in
            total_out += prov_resp.tokens_out
            total_cost += prov_resp.cost_usd

            try:
                validated = validate_llm_output(
                    raw_content=prov_resp.content,
                    schema=spec.output_schema,
                    evidence_blocks=assembled.evidence_blocks,
                    confidence_cap=cap,
                )
                latency_ms = int((time.monotonic() - start_ms) * 1000)
                outcome = GatewayOutcome(
                    status="ok",
                    data=validated.data,
                    validation="passed",
                    attempts=attempt,
                    tokens_in=total_in,
                    tokens_out=total_out,
                    cost_usd=total_cost,
                    redaction_counts=total_redactions,
                    confidence_capped=validated.confidence_capped,
                    truncated=assembled.truncated,
                )
                self._record_and_log(
                    session=session,
                    request=request,
                    spec=spec,
                    model=job_cfg.model,
                    outcome=outcome,
                    cache_hit=prov_resp.cache_hit,
                    latency_ms=latency_ms,
                )
                return outcome
            except ValidationError as exc:
                last_error = exc.message
                current_user_prompt = (
                    f"{assembled.user_prompt}\n\n"
                    f"Previous response failed validation: {last_error}. "
                    "Any quote_location must use 1-based line numbers within the data ref range. "
                    "Return a single valid JSON object matching the schema."
                )

        latency_ms = int((time.monotonic() - start_ms) * 1000)
        fallback = self._fallback_unknown(spec, clean_vars)
        outcome = GatewayOutcome(
            status="unknown",
            data=fallback,
            validation="validation_failed",
            reason="validation_failed",
            attempts=max_attempts,
            tokens_in=total_in,
            tokens_out=total_out,
            cost_usd=total_cost,
            redaction_counts=total_redactions,
            confidence_capped=False,
            truncated=assembled.truncated,
        )
        self._record_and_log(
            session=session,
            request=request,
            spec=spec,
            model=job_cfg.model,
            outcome=outcome,
            cache_hit=False,
            latency_ms=latency_ms,
        )
        return outcome

    def _record_and_log(
        self,
        *,
        session: Session | None,
        request: GatewayRequest,
        spec: PromptSpec,
        model: str,
        outcome: GatewayOutcome,
        cache_hit: bool,
        latency_ms: int,
    ) -> None:
        if session is not None:
            LLMCallRepository(session).record_call(
                run_id=request.run_id,
                stage=request.stage,
                prompt_id=spec.prompt_id,
                prompt_version=spec.version,
                model=model,
                job_class=spec.meta.job_class,
                tokens_in=outcome.tokens_in,
                tokens_out=outcome.tokens_out,
                cost_usd=Decimal(f"{outcome.cost_usd:.5f}"),
                cache_hit=cache_hit,
                validation=outcome.validation,
                redactions=outcome.redaction_counts,
                latency_ms=latency_ms,
            )

        # Log metadata and redaction counts only — never prompt/repo content or values
        logger.info(
            json.dumps(
                {
                    "event": "llm_call",
                    "run_id": str(request.run_id) if request.run_id else None,
                    "prompt_id": spec.prompt_id,
                    "prompt_version": spec.version,
                    "model": model,
                    "job_class": spec.meta.job_class,
                    "validation": outcome.validation,
                    "tokens_in": outcome.tokens_in,
                    "tokens_out": outcome.tokens_out,
                    "redactions": outcome.redaction_counts,
                    "truncated": outcome.truncated,
                    "log_mode": self._settings.llm.log_mode,
                }
            )
        )

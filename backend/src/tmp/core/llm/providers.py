"""Provider abstraction for cloud LLM APIs, OpenAI-compatible servers, and recorded fixtures.

Requirements: FR-L-1, FR-L-2.
"""

from __future__ import annotations

import os
from typing import Any, Protocol

from pydantic import BaseModel

from tmp.core.common.exceptions import ServiceUnavailableError


class ProviderRequest(BaseModel):
    """Normalized request sent to an LLM provider."""

    prompt_id: str
    prompt_version: str
    input_hash: str
    model: str
    job_class: str
    temperature: float
    max_tokens: int
    system_prompt: str
    user_prompt: str
    api_base: str | None = None
    api_key: str | None = None
    tools: list[dict[str, Any]] | None = None
    seed: int | None = None


class ProviderResponse(BaseModel):
    """Normalized provider response."""

    content: str
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    cache_hit: bool = False


class LLMProvider(Protocol):
    """Provider-agnostic completion interface."""

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        """Execute a single completion request."""


class LiteLLMProvider:
    """LiteLLM provider supporting cloud APIs and OpenAI-compatible self-hosted endpoints."""

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
        import litellm

        kwargs: dict[str, Any] = {
            "model": request.model,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_prompt},
            ],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "response_format": {"type": "json_object"},
        }
        if request.api_base:
            kwargs["api_base"] = request.api_base
        if request.api_key:
            kwargs["api_key"] = request.api_key

        try:
            resp = litellm.completion(**kwargs)
        except Exception as exc:
            raise ServiceUnavailableError(f"LLM provider error: {type(exc).__name__}") from exc

        choices = getattr(resp, "choices", [])
        if not choices:
            raise ServiceUnavailableError("LLM provider returned empty choices")
        content = getattr(choices[0].message, "content", "") or ""
        usage = getattr(resp, "usage", None)
        tokens_in = int(getattr(usage, "prompt_tokens", 0) or 0)
        tokens_out = int(getattr(usage, "completion_tokens", 0) or 0)
        cost = float(getattr(resp, "_hidden_params", {}).get("response_cost", 0.0) or 0.0)
        return ProviderResponse(
            content=str(content),
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost,
        )


class RecordedFixtureProvider:
    """Deterministic fixture provider keyed by (prompt_id, prompt_version, input_hash)."""

    def __init__(self, fixtures: dict[tuple[str, str, str], ProviderResponse]) -> None:
        self._fixtures = fixtures

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        key = (request.prompt_id, request.prompt_version, request.input_hash)
        if key not in self._fixtures:
            raise ServiceUnavailableError(f"No recorded fixture for {key}")
        return self._fixtures[key]

"""Step 3 integration tests: llm_calls DB accounting, metadata-only logs, and tenant RLS.

Requirements: FR-L-7, FR-L-9, FR-A-6.
"""

from __future__ import annotations

import json
import logging

import pytest
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.llm.repositories import LLMCallRepository
from tmp.core.model.repositories import ProjectRepository, RunRepository


class _StaticFakeProvider:
    def __init__(self, content: str) -> None:
        self._content = content

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        return ProviderResponse(
            content=self._content,
            tokens_in=42,
            tokens_out=18,
            cost_usd=0.0005,
        )


def _settings(log_mode: str = "metadata_only") -> AppSettings:
    return load_settings().model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode=log_mode,
                providers=[{"name": "primary", "kind": "openai_compatible"}],
                job_classes={
                    "extraction": LLMJobClassConfig(
                        provider="primary",
                        model="test-small",
                        max_tokens=2000,
                        temperature=0.0,
                    )
                },
            )
        }
    )


def test_FR_L_7_FR_L_9_gateway_persists_llm_call_and_respects_metadata_only_logs(
    migrated_engine: Engine,
    tenant: TenantPair,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """FR-L-7, FR-L-9: Every gateway call writes llm_calls row with redaction counts only
    and omits source/prompt content from logs when log_mode=metadata_only.
    """
    caplog.set_level(logging.INFO, logger="tmp.core.llm")
    factory = create_session_factory(migrated_engine)
    secret_tok = "ghp_" + "abcdef1234567890abcdef1234567890abcd"
    src_marker = "UNIQUE_REPO_FUNCTION_NAME_DO_NOT_LOG"

    with tenant_session(factory, tenant.tenant_a) as session:
        proj = ProjectRepository(session).create_project(kind="application", name="demo")
        run = RunRepository(session).create_run(project_id=proj.id, approach="code")
        session.commit()
        run_id = run.id

    payload = json.dumps(
        {
            "fact_key": "authn.required",
            "value": True,
            "evidence_ids": ["E1"],
            "confidence": 0.9,
            "searched": ["decorators"],
            "rationale": "Auth decorator present.",
        }
    )
    gw = LLMGateway(
        settings=_settings(log_mode="metadata_only"),
        provider=_StaticFakeProvider(payload),
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        out = gw.invoke(
            GatewayRequest(
                prompt_id="P-EXTRACT-SLICE",
                prompt_version="v1",
                variables={
                    "language": "python",
                    "framework_hint": "fastapi",
                    "question": "authn.required",
                    "subject": "app.http_endpoint:GET /secret",
                },
                data_blocks=[
                    DataBlock(
                        kind="file",
                        ref="app/routes.py",
                        start_line=1,
                        end_line=10,
                        content=f"def {src_marker}():\n    key = '{secret_tok}'\n",
                    )
                ],
                run_id=run_id,
                stage="gap_fill",
            ),
            session=session,
        )
        session.commit()
        assert out.status == "ok"
        assert out.data["confidence"] == 0.8

        calls = LLMCallRepository(session).list_by_run(run_id)
        assert len(calls) == 1
        row = calls[0]
        assert row.prompt_id == "P-EXTRACT-SLICE"
        assert row.prompt_version == "v1"
        assert row.model == "test-small"
        assert row.job_class == "extraction"
        assert row.tokens_in == 42
        assert row.tokens_out == 18
        assert row.validation == "passed"
        assert row.redactions == {"secret": 1}

    # Verify Tenant B cannot read Tenant A's llm_calls row
    with tenant_session(factory, tenant.tenant_b) as session_b:
        assert LLMCallRepository(session_b).list_by_run(run_id) == []

    # Verify logs contain zero source code, zero secrets, zero prompt content
    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert src_marker not in all_logs
    assert secret_tok not in all_logs
    assert "P-EXTRACT-SLICE" in all_logs

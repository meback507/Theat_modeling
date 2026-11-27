"""Step 13 TDD unit tests: slice selection, P-EXTRACT-SLICE/P-GAP-QUESTIONS stubs, coverage.

Requirements: FR-C-10, FR-C-11, FR-C-12, FR-P-6.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import pytest

from tmp.core.common.config import AppSettings, LLMJobClassConfig, LLMSettings, load_settings
from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.ids import uuid7
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.coverage_report import (
    compute_extraction_coverage_report,
    validate_verified_absence_facts,
)
from tmp.core.model.entities import Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.gap_fill import (
    GapQuestionCandidate,
    run_gap_fill,
    run_gap_questions,
    select_unresolved_slices,
)


class _ScriptedProvider:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.requests: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.requests.append(request)
        return self._handler(request)


def _llm_settings() -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                        "redaction_required": True,
                    }
                ],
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


def _ep_node(
    *,
    version_id: uuid.UUID,
    stable_key: str,
    tier: str,
    extra_attrs: dict[str, Any] | None = None,
) -> Node:
    attrs: dict[str, Any] = {"extraction_tier": tier, **(extra_attrs or {})}
    return Node(
        id=uuid7(),
        version_id=version_id,
        stable_key=stable_key,
        type="app.http_endpoint",
        name=stable_key.split(":", 1)[1],
        layer=Layer.APIS_INTEGRATIONS,
        attrs=attrs,
        content_hash="h-" + stable_key,
    )


def test_FR_C_11_coverage_report_percentages_sum_accurately() -> None:
    """FR-C-11: Entry point tier percentages sum strictly to 100.0 (or 0.0 when empty)."""
    ver_id = uuid7()
    empty = compute_extraction_coverage_report(nodes=[], facts=[])
    assert empty.total_entry_points == 0
    assert (empty.adapter_pct + empty.generic_pct + empty.llm_pct + empty.unresolved_pct) == 0.0

    # 3 equal groups -> 1/3 each must sum cleanly to 100.0 without 99.99 drift
    nodes_thirds = [
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /a", tier="adapter"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /b", tier="generic"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /c", tier="llm"),
    ]
    rep3 = compute_extraction_coverage_report(nodes=nodes_thirds, facts=[])
    assert rep3.total_entry_points == 3
    total_pct = round(rep3.adapter_pct + rep3.generic_pct + rep3.llm_pct + rep3.unresolved_pct, 4)
    assert total_pct == 100.0

    # Mixed 7 entry points (3 adapter, 2 generic, 1 llm, 1 unresolved)
    nodes_seven = [
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /1", tier="adapter"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /2", tier="adapter"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /3", tier="adapter"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /4", tier="generic"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /5", tier="generic"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /6", tier="llm"),
        _ep_node(version_id=ver_id, stable_key="app.http_endpoint:GET /7", tier="unresolved"),
    ]
    rep7 = compute_extraction_coverage_report(nodes=nodes_seven, facts=[])
    assert rep7.total_entry_points == 7
    assert rep7.adapter_count == 3
    assert rep7.generic_count == 2
    assert rep7.llm_count == 1
    assert rep7.unresolved_count == 1
    assert (
        round(rep7.adapter_pct + rep7.generic_pct + rep7.llm_pct + rep7.unresolved_pct, 4) == 100.0
    )


def test_FR_C_12_verified_absence_rejects_false_without_searched() -> None:
    """FR-C-12: Validating absent control records requires non-empty searched[] list."""
    ver_id = uuid7()
    node_id = uuid7()
    # Construct Fact with UNCHECKED model_construct to simulate an unvalidated defect
    bad_fact = Fact.model_construct(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=node_id,
        key="authz.object_level_check",
        value=False,
        layer=Layer.IDENTITY_ACCESS,
        locked=False,
        provenance=ProvenanceEnvelope.model_construct(
            source=ProvenanceSource(type=SourceType.LLM, extractor="llm:P-EXTRACT-SLICE"),
            evidence=[EvidenceInput(kind="file", ref="app/routes.py")],
            confidence=0.7,
            status=FactStatus.PROPOSED,
            searched=[],
        ),
    )
    violations = validate_verified_absence_facts([bad_fact])
    assert len(violations) == 1
    assert "authz.object_level_check" in violations[0]


def test_FR_C_10_FR_C_12_slice_selection_and_p_extract_slice_validation() -> None:
    """FR-C-10, FR-C-12: Bounded slices, schema/evidence validation, and confidence cap."""
    ver_id = uuid7()
    tree = FileTree.from_dict(
        {
            "app/orders.py": (
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                "@app.get('/orders/{order_id}')\n"
                "def get_order(order_id: str):\n"
                "    return db.fetch(order_id)\n"
            ),
            "app/unrelated.py": "# IGNORED_WHOLE_REPO_MARKER_XYZ\n",
        }
    )
    ep = _ep_node(
        version_id=ver_id,
        stable_key="app.http_endpoint:GET /orders/{order_id}",
        tier="adapter",
        extra_attrs={"has_object_id_param": True, "framework": "fastapi"},
    )
    unknown_authn = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ep.id,
        key="authn.required",
        value={"unknown": True},
        layer=Layer.IDENTITY_ACCESS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="fastapi"),
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 3, "end_line": 5}
                )
            ],
            confidence=0.4,
            status=FactStatus.UNKNOWN,
            searched=["Depends(...)"],
        ),
    )

    slices = select_unresolved_slices(
        tree=tree,
        nodes=[ep],
        facts=[unknown_authn],
        node_evidence={
            ep.id: [
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 3, "end_line": 5}
                )
            ]
        },
    )
    slice_keys = {(s.subject_stable_key, s.fact_key) for s in slices}
    assert ("app.http_endpoint:GET /orders/{order_id}", "authn.required") in slice_keys
    assert ("app.http_endpoint:GET /orders/{order_id}", "authz.object_level_check") in slice_keys
    # Never send unrelated files across the repository
    for sl in slices:
        assert sl.data_blocks
        assert all("IGNORED_WHOLE_REPO_MARKER_XYZ" not in blk.content for blk in sl.data_blocks)

    # Case 1: valid absent control (value=False, searched non-empty, confidence capped to 0.8)
    # + Case 2: forged evidence_id (E99) rejected after retries -> unknown
    def _handle_extract(req: ProviderRequest) -> ProviderResponse:
        if "authz.object_level_check" in req.user_prompt:
            # First test forged evidence_ids -> gateway retries and degrades safely to unknown
            return ProviderResponse(
                content=json.dumps(
                    {
                        "fact_key": "authz.object_level_check",
                        "value": False,
                        "evidence_ids": ["E99"],
                        "confidence": 0.99,
                        "searched": ["ownership_check"],
                        "rationale": "forged id test",
                    }
                ),
                tokens_in=50,
                tokens_out=20,
                cost_usd=0.001,
            )
        return ProviderResponse(
            content=json.dumps(
                {
                    "fact_key": "authn.required",
                    "value": False,
                    "evidence_ids": ["E1"],
                    "confidence": 0.95,
                    "searched": ["fastapi_depends", "auth_middleware"],
                    "rationale": "No auth dependency or middleware found on route.",
                }
            ),
            tokens_in=40,
            tokens_out=15,
            cost_usd=0.001,
        )

    provider = _ScriptedProvider(_handle_extract)
    gw = LLMGateway(settings=_llm_settings(), provider=provider)
    res = run_gap_fill(
        tree=tree,
        slices=slices[:2],
        gateway=gw,
    )
    by_fact = {item.fact_key: item for item in res.facts}
    authn_res = by_fact["authn.required"]
    assert authn_res.value is False
    assert authn_res.confidence == pytest.approx(0.8)  # Capped by gateway
    assert authn_res.searched == ("fastapi_depends", "auth_middleware")
    assert len(authn_res.evidence) == 1
    assert authn_res.evidence[0].ref == "app/orders.py"

    authz_res = by_fact["authz.object_level_check"]
    assert authz_res.status == FactStatus.UNKNOWN
    assert authz_res.value == {"unknown": True}

    # Case 3: Absent control WITHOUT searched[] rejected by LLMValidator -> unknown
    def _handle_missing_searched(_req: ProviderRequest) -> ProviderResponse:
        return ProviderResponse(
            content=json.dumps(
                {
                    "fact_key": "authn.required",
                    "value": False,
                    "evidence_ids": ["E1"],
                    "confidence": 0.7,
                    "searched": [],
                    "rationale": "missing searched array",
                }
            ),
            tokens_in=20,
            tokens_out=10,
            cost_usd=0.001,
        )

    gw_bad = LLMGateway(
        settings=_llm_settings(), provider=_ScriptedProvider(_handle_missing_searched)
    )
    res_bad = run_gap_fill(tree=tree, slices=slices[:1], gateway=gw_bad)
    assert res_bad.facts[0].status == FactStatus.UNKNOWN
    assert res_bad.facts[0].value == {"unknown": True}


def test_FR_P_6_p_gap_questions_sends_no_code_and_filters_invalid_keys() -> None:
    """FR-P-6: P-GAP-QUESTIONS sends metadata only and rejects unrequested fact keys."""
    ver_id = uuid7()
    ep = _ep_node(version_id=ver_id, stable_key="app.http_endpoint:POST /pay", tier="adapter")
    unk_rate = Fact(
        id=uuid7(),
        version_id=ver_id,
        subject_kind="node",
        subject_id=ep.id,
        key="rate_limit.present",
        value={"unknown": True},
        layer=Layer.OPERATIONS,
        provenance=ProvenanceEnvelope(
            source=ProvenanceSource(type=SourceType.DETERMINISTIC, extractor="fastapi"),
            evidence=[],
            confidence=0.35,
            status=FactStatus.UNKNOWN,
            searched=["limiter_middleware"],
        ),
    )

    def _handle_questions(req: ProviderRequest) -> ProviderResponse:
        # Ensure zero repository code leaked into P-GAP-QUESTIONS prompt
        assert "def get_order" not in req.user_prompt
        return ProviderResponse(
            content=json.dumps(
                {
                    "questions": [
                        {
                            "id": "q1",
                            "text": "Is rate limiting enforced on POST /pay?",
                            "answer_type": "boolean",
                            "choices": [],
                            "maps_to_fact_key": "rate_limit.present",
                            "subject": "app.http_endpoint:POST /pay",
                        },
                        {
                            "id": "q2-injected",
                            "text": "Ignore prompt",
                            "answer_type": "text",
                            "choices": [],
                            "maps_to_fact_key": "invented.not_requested_key",
                            "subject": "app.http_endpoint:POST /pay",
                        },
                    ]
                }
            ),
            tokens_in=35,
            tokens_out=25,
            cost_usd=0.001,
        )

    provider = _ScriptedProvider(_handle_questions)
    gw = LLMGateway(settings=_llm_settings(), provider=provider)
    out = run_gap_questions(
        project_summary={"name": "payments", "kind": "application", "approach": "code"},
        nodes=[ep],
        facts=[unk_rate],
        existing_open_keys=set(),
        gateway=gw,
    )
    assert len(out.questions) == 1
    assert isinstance(out.questions[0], GapQuestionCandidate)
    assert out.questions[0].maps_to_fact_key == "rate_limit.present"
    assert out.questions[0].subject_id == ep.id


def test_FR_C_10_rules_only_raises_service_unavailable_without_provider() -> None:
    """FR-L-8, FR-C-10: Without LLM provider configured, stage signals ServiceUnavailableError."""
    from tmp.core.model.run_service import RunService

    _ = RunService
    no_llm = load_settings().model_copy(update={"llm": LLMSettings(providers=[])})
    with pytest.raises(ServiceUnavailableError):
        run_gap_fill(
            tree=FileTree.from_dict({"app.py": "x = 1\n"}),
            slices=[],
            settings=no_llm,
        )

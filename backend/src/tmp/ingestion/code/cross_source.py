"""Cross-source comparator between framework code adapters and API/route specifications.

Requirements: FR-C-6, 11-BUILD-PLAN Step 10.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.models import (
    AdapterExtractionResult,
    CodeEvidence,
    ExtractedEntryPoint,
    ExtractedFactSpec,
)

MismatchKind = Literal["spec_only_endpoint", "code_only_endpoint", "auth_mismatch"]

_SPEC_SOURCE_KINDS = frozenset({"openapi", "route_dump", "ingress"})


class CrossSourceMismatch(BaseModel):
    """Detected discrepancy between code adapters and OpenAPI/route specifications."""

    model_config = ConfigDict(frozen=True)

    kind: MismatchKind
    subject_stable_key: str
    method: str
    path: str
    reason: str
    priority: float = Field(ge=0.0, le=1.0)
    evidence: tuple[CodeEvidence, ...] = ()


class CrossSourceReport(BaseModel):
    """Cross-source mismatches and gate candidate facts produced during ingestion."""

    model_config = ConfigDict(frozen=True)

    mismatches: tuple[CrossSourceMismatch, ...] = ()
    candidate_facts: tuple[ExtractedFactSpec, ...] = ()


def _norm_path(path: str) -> str:
    stripped = path.strip()
    return stripped.rstrip("/") if stripped != "/" else "/"


def _index_auth_by_subject(
    results: list[AdapterExtractionResult],
) -> dict[str, bool]:
    auth_map: dict[str, bool] = {}
    for res in results:
        for fact in res.facts:
            if fact.key == "authn.required" and isinstance(fact.value, bool):
                auth_map[fact.subject_stable_key] = fact.value
    return auth_map


def compare_code_and_specs(
    *,
    adapter_results: list[AdapterExtractionResult],
    generic_result: AdapterExtractionResult,
) -> CrossSourceReport:
    """Compare code-derived endpoints/auth against OpenAPI/route specs for gate candidates."""
    code_eps: dict[tuple[str, str], ExtractedEntryPoint] = {}
    for res in adapter_results:
        for ep in res.entry_points:
            code_eps[(ep.method.upper(), _norm_path(ep.path))] = ep

    spec_eps: dict[tuple[str, str], ExtractedEntryPoint] = {}
    for ep in generic_result.entry_points:
        source_kind = str(ep.meta.get("source_kind", ""))
        if source_kind not in _SPEC_SOURCE_KINDS:
            continue
        spec_eps[(ep.method.upper(), _norm_path(ep.path))] = ep

    # Only perform cross-source comparison when both code AND spec HTTP routes exist
    if not code_eps or not spec_eps:
        return CrossSourceReport()

    code_auth = _index_auth_by_subject(adapter_results)
    spec_auth = _index_auth_by_subject([generic_result])

    mismatches: list[CrossSourceMismatch] = []
    facts: list[ExtractedFactSpec] = []

    def _find_spec_match(method: str, norm_p: str) -> ExtractedEntryPoint | None:
        if (method, norm_p) in spec_eps:
            return spec_eps[(method, norm_p)]
        if ("ANY", norm_p) in spec_eps:
            return spec_eps[("ANY", norm_p)]
        if method == "ANY":
            for (sm, sp), sep in spec_eps.items():
                if sp == norm_p:
                    _ = sm
                    return sep
        return None

    def _find_code_match(method: str, norm_p: str) -> ExtractedEntryPoint | None:
        if (method, norm_p) in code_eps:
            return code_eps[(method, norm_p)]
        if ("ANY", norm_p) in code_eps:
            return code_eps[("ANY", norm_p)]
        if method == "ANY":
            for (cm, cp), cep in code_eps.items():
                if cp == norm_p:
                    _ = cm
                    return cep
        return None

    for (method, norm_p), c_ep in sorted(code_eps.items()):
        s_ep = _find_spec_match(method, norm_p)
        if s_ep is None:
            reason = (
                f"Code endpoint '{c_ep.method} {c_ep.path}' is undocumented in API specification"
            )
            mm = CrossSourceMismatch(
                kind="code_only_endpoint",
                subject_stable_key=c_ep.stable_key,
                method=c_ep.method,
                path=c_ep.path,
                reason=reason,
                priority=0.7,
                evidence=(c_ep.evidence,),
            )
            mismatches.append(mm)
        else:
            c_req = code_auth.get(c_ep.stable_key)
            s_req = spec_auth.get(s_ep.stable_key)
            if c_req is not None and s_req is not None and c_req != s_req:
                reason = (
                    f"Auth mismatch on '{c_ep.method} {c_ep.path}': "
                    f"code authn.required={c_req} vs spec authn.required={s_req}"
                )
                mm = CrossSourceMismatch(
                    kind="auth_mismatch",
                    subject_stable_key=c_ep.stable_key,
                    method=c_ep.method,
                    path=c_ep.path,
                    reason=reason,
                    priority=0.9,
                    evidence=(c_ep.evidence, s_ep.evidence),
                )
                mismatches.append(mm)

    for (method, norm_p), s_ep in sorted(spec_eps.items()):
        if _find_code_match(method, norm_p) is None:
            reason = f"Spec endpoint '{s_ep.method} {s_ep.path}' was not matched by code adapters"
            mm = CrossSourceMismatch(
                kind="spec_only_endpoint",
                subject_stable_key=s_ep.stable_key,
                method=s_ep.method,
                path=s_ep.path,
                reason=reason,
                priority=0.75,
                evidence=(s_ep.evidence,),
            )
            mismatches.append(mm)

    for mm in mismatches:
        facts.append(
            ExtractedFactSpec(
                subject_stable_key=mm.subject_stable_key,
                subject_kind="node",
                key="api.spec_mismatch",
                value={
                    "kind": mm.kind,
                    "method": mm.method,
                    "path": mm.path,
                    "reason": mm.reason,
                },
                status=FactStatus.PROPOSED,
                confidence=0.6,
                layer=Layer.APIS_INTEGRATIONS,
                extractor="cross_source:code_vs_spec",
                evidence=mm.evidence,
            )
        )

    return CrossSourceReport(
        mismatches=tuple(mismatches),
        candidate_facts=tuple(facts),
    )

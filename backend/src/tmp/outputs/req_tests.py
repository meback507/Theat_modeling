"""Requirements & test-case generation (P-REQ-TESTS) and grouped ZIP export (FR-T-8, FR-O-6).

Requirements: FR-T-8, FR-O-6, FR-O-9, FR-L-3, AGENTS.md Rules 1, 3, 7.
"""

from __future__ import annotations

import io
import json
import re
import uuid
import zipfile
from collections.abc import Sequence
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.ids import uuid7
from tmp.core.common.redaction import Redactor
from tmp.core.kb.orm import KBItemORM
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.model.enums import Layer
from tmp.core.model.orm import (
    ControlAppliedORM,
    EvidenceORM,
    NodeORM,
    RequirementORM,
    TestCaseORM,
    ThreatORM,
    ThreatTargetORM,
)
from tmp.outputs.exporters import ExportBundleMetadata

_REQTEST_REDACTOR = Redactor()
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class ReqTestThreatInput(BaseModel):
    """Structured threat summary provided to deterministic & LLM test/requirement generators."""

    model_config = ConfigDict(frozen=True)

    threat_id: uuid.UUID
    threat_key: str
    title: str
    scenario: str
    weakness_class: str | None = None
    layer: Layer
    target_refs: list[str] = Field(default_factory=list)
    controls: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class GeneratedRequirement(BaseModel):
    """Normalized security requirement backed by a valid KB standard reference when available."""

    model_config = ConfigDict(frozen=True)

    title: str
    body: str
    standard_ref: str | None = None


class GeneratedTestCase(BaseModel):
    """Normalized security verification test case or scanning hint."""

    model_config = ConfigDict(frozen=True)

    kind: str  # authorization | injection | config | zap_context | semgrep_rule
    title: str
    steps: list[str] = Field(default_factory=list)
    expected: str = ""
    spec: dict[str, Any] = Field(default_factory=dict)


class ReqTestsGenerationOutcome(BaseModel):
    """Result returned after generating requirements & tests for one threat."""

    model_config = ConfigDict(frozen=True)

    requirements: list[GeneratedRequirement] = Field(default_factory=list)
    test_cases: list[GeneratedTestCase] = Field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    llm_used: bool = False


class VersionReqTestsResult(BaseModel):
    """Aggregate persistence counts for a version."""

    model_config = ConfigDict(frozen=True)

    threats_processed: int
    requirements_created: int
    test_cases_created: int
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0


def _clean(text: str) -> str:
    return _REQTEST_REDACTOR.redact(text).text


def _clean_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _clean(obj)
    if isinstance(obj, list):
        return [_clean_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _clean_obj(v) for k, v in obj.items()}
    return obj


def filter_valid_standard_refs(raw_ref: str | None, *, allowed_refs: set[str]) -> str | None:
    """Return canonical standard_ref ONLY if present in supplied KB mitigation items (FR-T-8)."""
    if not raw_ref or not raw_ref.strip():
        return None
    norm = raw_ref.strip()
    if norm in allowed_refs:
        return norm
    lower_map = {a.lower(): a for a in allowed_refs}
    return lower_map.get(norm.lower())


def _extract_allowed_standard_refs(mitigation_items: Sequence[dict[str, Any]]) -> set[str]:
    allowed: set[str] = set()
    for item in mitigation_items:
        for key in ("standard_ref", "code", "id"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                allowed.add(val.strip())
        refs = item.get("standard_refs")
        if isinstance(refs, list):
            for r in refs:
                if isinstance(r, str) and r.strip():
                    allowed.add(r.strip())
    return allowed


def _deterministic_req_tests(
    threat: ReqTestThreatInput,
    *,
    allowed_refs: set[str],
) -> tuple[list[GeneratedRequirement], list[GeneratedTestCase]]:
    wc = (threat.weakness_class or "").upper()
    target = threat.target_refs[0] if threat.target_refs else "target-component"
    default_ref = next(iter(sorted(allowed_refs)), None)

    reqs = [
        GeneratedRequirement(
            title=_clean(f"Mitigate {threat.title}"),
            body=_clean(
                f"Enforce defense-in-depth controls for {target} addressing {threat.threat_key}."
            ),
            standard_ref=default_ref,
        )
    ]

    tcs: list[GeneratedTestCase] = []
    if threat.layer == Layer.IDENTITY_ACCESS or any(
        k in wc for k in ("284", "285", "639", "862", "863", "BOLA", "AUTH")
    ):
        tcs.append(
            GeneratedTestCase(
                kind="authorization",
                title=_clean(f"Authorization boundary test for {threat.threat_key}"),
                steps=[
                    "Authenticate as a non-owner tenant/user principal",
                    f"Invoke operation on {target} targeting another owner's resource ID",
                ],
                expected="Server rejects access with HTTP 403/404 and leaks no record fields.",
                spec={"target": target, "expect_status": [403, 404]},
            )
        )
    if any(k in wc for k in ("89", "79", "78", "94", "77", "SQL", "INJ")):
        tcs.append(
            GeneratedTestCase(
                kind="injection",
                title=_clean(f"Injection payload verification for {threat.threat_key}"),
                steps=[
                    f"Submit syntax metacharacter payload to {target}",
                    "Inspect DB/runtime logs and HTTP response body",
                ],
                expected="Input is parameterized/encoded safely with no backend syntax errors.",
                spec={"target": target, "weakness_class": threat.weakness_class},
            )
        )
    if not tcs:
        tcs.append(
            GeneratedTestCase(
                kind="config",
                title=_clean(f"Security configuration check for {threat.threat_key}"),
                steps=[f"Verify hardened control configuration on {target}"],
                expected="Required security control evaluates present and enabled.",
                spec={"target": target, "controls": list(threat.controls)},
            )
        )

    tcs.append(
        GeneratedTestCase(
            kind="zap_context",
            title=_clean(f"OWASP ZAP context hint for {threat.threat_key}"),
            steps=["Import generated context into OWASP ZAP active scanner"],
            expected="Active scan covers target scope with weakness policy enabled.",
            spec={
                "context": threat.threat_key,
                "targets": list(threat.target_refs) or [target],
                "weakness_class": threat.weakness_class,
            },
        )
    )
    tcs.append(
        GeneratedTestCase(
            kind="semgrep_rule",
            title=_clean(f"Semgrep stub rule for {threat.threat_key}"),
            steps=["Run semgrep --config on target repository slice"],
            expected="Pattern check reports zero unsafe occurrences.",
            spec={
                "rules": [
                    {
                        "id": f"tmp-{_SAFE_SLUG_RE.sub('-', threat.threat_key.lower())}",
                        "message": _clean(threat.title),
                        "severity": "WARNING",
                        "languages": ["python", "java"],
                        "pattern": "...",
                    }
                ]
            },
        )
    )
    return reqs, tcs


def generate_req_tests_with_gateway(
    *,
    threat: ReqTestThreatInput,
    mitigation_items: Sequence[dict[str, Any]],
    gateway: LLMGateway | None,
    run_id: uuid.UUID | None = None,
    session: Session | None = None,
) -> ReqTestsGenerationOutcome:
    """Generate validated requirements & test cases via P-REQ-TESTS + deterministic fallback."""
    allowed_refs = _extract_allowed_standard_refs(mitigation_items)
    det_reqs, det_tcs = _deterministic_req_tests(threat, allowed_refs=allowed_refs)
    if gateway is None:
        return ReqTestsGenerationOutcome(requirements=det_reqs, test_cases=det_tcs, llm_used=False)

    threat_payload = {
        "threat_key": _clean(threat.threat_key),
        "title": _clean(threat.title),
        "scenario": _clean(threat.scenario)[:600],
        "weakness_class": threat.weakness_class,
        "layer": threat.layer.value,
        "target_refs": [_clean(t) for t in threat.target_refs],
        "controls": [_clean(c) for c in threat.controls],
    }
    try:
        outcome = gateway.invoke(
            GatewayRequest(
                prompt_id="P-REQ-TESTS",
                prompt_version="v1",
                variables={
                    "threat_json": json.dumps(threat_payload, sort_keys=True),
                    "mitigation_items_json": json.dumps(
                        list(mitigation_items)[:16], sort_keys=True
                    ),
                },
                data_blocks=[
                    DataBlock(
                        kind="file",
                        ref=ev,
                        content=f"Evidence ref for {threat.threat_key}: {ev}",
                    )
                    for ev in threat.evidence_refs[:3]
                ],
                run_id=run_id,
                stage="req_tests",
            ),
            session=session,
        )
    except ServiceUnavailableError:
        return ReqTestsGenerationOutcome(requirements=det_reqs, test_cases=det_tcs, llm_used=False)

    if outcome.status != "ok":
        return ReqTestsGenerationOutcome(
            requirements=det_reqs,
            test_cases=det_tcs,
            tokens_in=outcome.tokens_in,
            tokens_out=outcome.tokens_out,
            cost_usd=outcome.cost_usd,
            llm_used=False,
        )

    reqs: list[GeneratedRequirement] = []
    for raw_r in outcome.data.get("requirements") or []:
        if not isinstance(raw_r, dict):
            continue
        title = _clean(str(raw_r.get("title") or "").strip())
        body = _clean(str(raw_r.get("body") or "").strip())
        if not title:
            continue
        valid_ref = filter_valid_standard_refs(
            str(raw_r.get("standard_ref") or ""),
            allowed_refs=allowed_refs,
        )
        reqs.append(GeneratedRequirement(title=title, body=body, standard_ref=valid_ref))

    tcs: list[GeneratedTestCase] = []
    for raw_tc in outcome.data.get("tests") or []:
        if not isinstance(raw_tc, dict):
            continue
        kind = str(raw_tc.get("kind") or "config").strip()
        title = _clean(str(raw_tc.get("title") or "").strip())
        if not title:
            continue
        steps = [_clean(str(s)) for s in (raw_tc.get("steps") or []) if str(s).strip()]
        expected = _clean(str(raw_tc.get("expected") or ""))
        spec = _clean_obj(dict(raw_tc.get("spec") or {}))
        spec.setdefault("steps", steps)
        spec.setdefault("expected", expected)
        tcs.append(
            GeneratedTestCase(kind=kind, title=title, steps=steps, expected=expected, spec=spec)
        )

    return ReqTestsGenerationOutcome(
        requirements=reqs or det_reqs,
        test_cases=tcs or det_tcs,
        tokens_in=outcome.tokens_in,
        tokens_out=outcome.tokens_out,
        cost_usd=outcome.cost_usd,
        llm_used=bool(reqs or tcs),
    )


def generate_requirements_and_tests_for_version(
    *,
    session: Session,
    tenant_id: uuid.UUID,
    version_id: uuid.UUID,
    project_id: uuid.UUID,
    run_id: uuid.UUID | None = None,
    gateway: LLMGateway | None = None,
) -> VersionReqTestsResult:
    """Persist deduplicated RequirementORM and TestCaseORM rows for version threats (FR-T-8)."""
    threats = list(
        session.scalars(
            select(ThreatORM)
            .where(ThreatORM.version_id == version_id)
            .order_by(ThreatORM.threat_key.asc())
        ).all()
    )
    if not threats:
        return VersionReqTestsResult(
            threats_processed=0, requirements_created=0, test_cases_created=0
        )

    tids = [t.id for t in threats]
    node_keys_by_id = {
        n.id: n.stable_key
        for n in session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all()
    }
    targets_by_t: dict[uuid.UUID, list[str]] = {}
    for tgt in session.scalars(
        select(ThreatTargetORM).where(ThreatTargetORM.threat_id.in_(tids))
    ).all():
        ref = (
            node_keys_by_id.get(tgt.target_id, str(tgt.target_id))
            if tgt.target_kind == "node"
            else str(tgt.target_id)
        )
        targets_by_t.setdefault(tgt.threat_id, []).append(ref)

    ctrls_by_t: dict[uuid.UUID, list[str]] = {}
    for cr in session.scalars(
        select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(tids))
    ).all():
        ctrls_by_t.setdefault(cr.threat_id, []).append(cr.control_id)

    evs_by_t: dict[uuid.UUID, list[str]] = {}
    for ev in session.scalars(
        select(EvidenceORM).where(
            EvidenceORM.owner_kind == "threat", EvidenceORM.owner_id.in_(tids)
        )
    ).all():
        evs_by_t.setdefault(ev.owner_id, []).append(f"{ev.kind}:{ev.ref}")

    kb_mitigations = list(session.scalars(select(KBItemORM)).all())
    mitigation_items: list[dict[str, Any]] = []
    for item in kb_mitigations:
        body = item.body if isinstance(item.body, dict) else {}
        refs: list[str] = []
        raw_single = body.get("standard_ref")
        if isinstance(raw_single, str) and raw_single.strip():
            refs.append(raw_single.strip())
        raw_many = body.get("standard_refs") or body.get("standards")
        if isinstance(raw_many, list):
            refs.extend(str(r).strip() for r in raw_many if str(r).strip())
        if item.source_id.upper() in {"MITIGATION", "ASVS", "NIST", "CIS"} or refs:
            mitigation_items.append(
                {
                    "id": item.code,
                    "code": item.code,
                    "title": item.title or item.code,
                    "standard_ref": refs[0] if refs else item.code,
                    "standard_refs": refs,
                }
            )

    existing_reqs = {
        (r.threat_id, r.title)
        for r in session.scalars(
            select(RequirementORM).where(RequirementORM.project_id == project_id)
        ).all()
    }
    existing_tcs = {
        (tc.threat_id, tc.kind or "", tc.title or "")
        for tc in session.scalars(select(TestCaseORM).where(TestCaseORM.threat_id.in_(tids))).all()
    }

    reqs_created = 0
    tcs_created = 0
    t_in = 0
    t_out = 0
    cost = 0.0

    for th in threats:
        th_in = ReqTestThreatInput(
            threat_id=th.id,
            threat_key=th.threat_key,
            title=th.title,
            scenario=th.scenario,
            weakness_class=th.weakness_class,
            layer=th.layer,
            target_refs=targets_by_t.get(th.id, []),
            controls=ctrls_by_t.get(th.id, []),
            evidence_refs=evs_by_t.get(th.id, []),
        )
        gen = generate_req_tests_with_gateway(
            threat=th_in,
            mitigation_items=mitigation_items,
            gateway=gateway,
            run_id=run_id,
            session=session,
        )
        t_in += gen.tokens_in
        t_out += gen.tokens_out
        cost += gen.cost_usd

        for req in gen.requirements:
            key = (th.id, req.title)
            if key in existing_reqs:
                continue
            session.add(
                RequirementORM(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    project_id=project_id,
                    threat_id=th.id,
                    title=req.title,
                    body=req.body,
                    standard_ref=req.standard_ref,
                    status="open",
                )
            )
            existing_reqs.add(key)
            reqs_created += 1

        for tc in gen.test_cases:
            key_tc = (th.id, tc.kind, tc.title)
            if key_tc in existing_tcs:
                continue
            spec_out = dict(tc.spec)
            spec_out.setdefault("steps", tc.steps)
            spec_out.setdefault("expected", tc.expected)
            session.add(
                TestCaseORM(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    threat_id=th.id,
                    kind=tc.kind,
                    title=tc.title,
                    spec=spec_out,
                    status="draft",
                )
            )
            existing_tcs.add(key_tc)
            tcs_created += 1

    session.flush()
    return VersionReqTestsResult(
        threats_processed=len(threats),
        requirements_created=reqs_created,
        test_cases_created=tcs_created,
        tokens_in=t_in,
        tokens_out=t_out,
        cost_usd=cost,
    )


def render_test_case_files_grouped_by_type(
    *,
    meta: ExportBundleMetadata,
    threat_key_by_id: dict[uuid.UUID, str],
    test_cases: Sequence[tuple[uuid.UUID, str | None, str | None, dict[str, Any]]],
) -> dict[str, bytes]:
    """Build relative-path -> content map grouped strictly by test kind directory (FR-O-6)."""
    files: dict[str, bytes] = {}
    used_names: set[str] = set()
    by_kind_count: dict[str, int] = {}

    for tid, raw_kind, raw_title, raw_spec in test_cases:
        kind = _SAFE_SLUG_RE.sub("_", (raw_kind or "general").strip().lower()) or "general"
        tkey = _SAFE_SLUG_RE.sub("_", threat_key_by_id.get(tid, str(tid))) or "threat"
        title = _clean(raw_title or f"{kind} check")
        spec = _clean_obj(raw_spec or {})

        ext = "yaml" if kind in {"zap_context", "semgrep_rule"} else "md"
        base_rel = f"{kind}/{tkey}-{kind}.{ext}"
        rel = base_rel
        idx = 2
        while rel in used_names:
            rel = f"{kind}/{tkey}-{kind}-{idx}.{ext}"
            idx += 1
        used_names.add(rel)
        by_kind_count[kind] = by_kind_count.get(kind, 0) + 1

        if ext == "yaml":
            doc = {"threat_key": tkey, "kind": kind, "title": title, "spec": spec}
            files[rel] = yaml.safe_dump(doc, sort_keys=False).encode("utf-8")
        else:
            steps = spec.get("steps") or []
            expected = str(spec.get("expected") or "")
            md_lines = [
                f"# {title}",
                "",
                f"- **Threat Key:** `{tkey}`",
                f"- **Type:** `{kind}`",
                "",
                "## Steps",
                "",
                *[f"1. {s}" for s in steps],
                "",
                "## Expected Result",
                "",
                expected or "See specification below.",
                "",
                "```json",
                json.dumps(spec, indent=2),
                "```",
            ]
            files[rel] = "\n".join(md_lines).encode("utf-8")

    manifest = {
        "project_id": str(meta.project_id),
        "project_name": _clean(meta.project_name),
        "model_version_id": str(meta.version_id),
        "run_id": str(meta.run_id) if meta.run_id else None,
        "is_confirmed": meta.is_confirmed,
        "unconfirmed_model": meta.unconfirmed_model or not meta.is_confirmed,
        "completeness_score": round(meta.completeness_score, 4),
        "confidence_summary": {
            "min": meta.min_confidence,
            "avg": meta.avg_confidence,
            "max": meta.max_confidence,
        },
        "counts_by_type": by_kind_count,
        "files": sorted(files.keys()),
    }
    files["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")
    return files


def render_test_case_zip_export(
    *,
    meta: ExportBundleMetadata,
    threat_key_by_id: dict[uuid.UUID, str],
    test_cases: Sequence[tuple[uuid.UUID, str | None, str | None, dict[str, Any]]],
) -> tuple[bytes, str, str]:
    """Bundle grouped test-case files and manifest metadata into a ZIP archive (FR-O-6, FR-O-9)."""
    grouped = render_test_case_files_grouped_by_type(
        meta=meta,
        threat_key_by_id=threat_key_by_id,
        test_cases=test_cases,
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path, content in sorted(grouped.items()):
            zf.writestr(path, content)
    return buf.getvalue(), "application/zip", "zip"

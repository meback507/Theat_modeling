"""Cloud, AI/LLM, and Visio/Lucidchart static evaluator helper (Step 37 / FR-H-1, FR-D-4, FR-T-9).

Executes real Phase 3 detectors (`tmp.ingestion.code.ai_detect`, `deploy_artifacts`),
diagram parsers (`tmp.ingestion.artifacts.{visio,lucidchart}`), and YAML rule evaluator
(`tmp.engine.evaluator`) offline against synthetic benchmarks without executing benchmark code.
"""

from __future__ import annotations

import hashlib
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_SRC = _REPO_ROOT / "backend" / "src"
if str(_BACKEND_SRC) not in sys.path:
    sys.path.insert(0, str(_BACKEND_SRC))

from eval.schemas import EvidenceRef, PredictedFact, PredictedThreat  # noqa: E402
from tmp.core.kb.rules_loader import load_all_starter_rules  # noqa: E402
from tmp.core.model.entities import (  # noqa: E402
    Edge,
    Fact,
    Node,
    ProvenanceEnvelope,
    ProvenanceSource,
)
from tmp.core.model.enums import FactStatus, Layer, SourceType  # noqa: E402
from tmp.core.model.provenance import EvidenceInput  # noqa: E402
from tmp.engine.evaluator import evaluate_rules_on_graph  # noqa: E402
from tmp.ingestion.artifacts import parse_lucidchart_bytes, parse_visio_bytes  # noqa: E402
from tmp.ingestion.code.ai_detect import detect_ai_components  # noqa: E402
from tmp.ingestion.code.deploy_artifacts import extract_deployment_artifacts  # noqa: E402
from tmp.ingestion.code.file_tree import FileTree  # noqa: E402

_RULES_DIR = _REPO_ROOT / "backend" / "rules"
_EVAL_NS = uuid.UUID("77777777-7777-4777-8777-777777777777")


def _det_uuid(label: str) -> uuid.UUID:
    return uuid.uuid5(_EVAL_NS, label)


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _has_phase3_markers(app_dir: Path) -> bool:
    if any(app_dir.rglob("*.tf")):
        return True
    for suffix in ("*.vsdx", "*.vdx", "*.lucid", "*.lucid.json"):
        if any(app_dir.rglob(suffix)):
            return True
    req = app_dir / "requirements.txt"
    if req.is_file():
        lowered = req.read_text(encoding="utf-8", errors="replace").lower()
        if any(pkg in lowered for pkg in ("openai", "langchain", "anthropic", "qdrant", "litellm")):
            return True
    return False


def _to_eval_evidence_ref(
    ev: EvidenceInput,
    *,
    ev_seq: int,
    supplied_ids: set[str],
) -> tuple[int, EvidenceRef]:
    next_seq = ev_seq + 1
    ev_id = f"ev-{next_seq}"
    supplied_ids.add(ev_id)
    rng = ev.range or {}
    raw_kind = str(ev.kind)
    kind_val: Any = raw_kind if raw_kind in {"file", "diagram", "document", "scanner"} else "file"
    start_line = int(rng["start_line"]) if isinstance(rng.get("start_line"), int) else None
    end_line = int(rng["end_line"]) if isinstance(rng.get("end_line"), int) else None
    return next_seq, EvidenceRef(
        kind=kind_val,
        ref=ev.ref,
        start_line=start_line,
        end_line=end_line,
        evidence_id=ev_id,
    )


def run_phase3_cloud_ai_static(
    *,
    app_dir: Path,
    existing_threats: Sequence[PredictedThreat],
    start_ev_seq: int,
) -> tuple[int, list[PredictedFact], list[PredictedThreat], set[str]]:
    """Run Phase 3 Cloud IaC, AI/LLM, and Visio/Lucidchart analysis when applicable."""
    if not _has_phase3_markers(app_dir):
        return start_ev_seq, [], [], set()

    version_id = _det_uuid(f"version:{app_dir.name}")
    project_id = _det_uuid(f"project:{app_dir.name}")
    tree = FileTree.from_directory(app_dir)

    ai_res = detect_ai_components(tree, subject_stable_key="component:application")
    dep_res = extract_deployment_artifacts(tree)

    diag_nodes = []
    diag_edges = []
    diag_facts = []
    for path in sorted(app_dir.rglob("*")):
        if not path.is_file():
            continue
        lower = path.name.lower()
        rel = path.relative_to(app_dir).as_posix()
        if lower.endswith((".vsdx", ".vdx")):
            parsed = parse_visio_bytes(filename=rel, content=path.read_bytes())
        elif lower.endswith((".lucid", ".lucid.json")):
            parsed = parse_lucidchart_bytes(filename=rel, content=path.read_bytes())
        else:
            continue
        diag_nodes.extend(parsed.nodes)
        diag_edges.extend(parsed.edges)
        diag_facts.extend(parsed.facts)

    nodes_by_key: dict[str, Node] = {
        "component:application": Node(
            id=_det_uuid("node:component:application"),
            version_id=version_id,
            stable_key="component:application",
            type="component",
            name=app_dir.name,
            content_hash=_sha256_str(f"component:application:{app_dir.name}"),
            layer=Layer.DESIGN_CODE,
        )
    }

    for nspec in dep_res.nodes:
        skey = f"{nspec.node_type}:{nspec.identity}"
        if skey in nodes_by_key:
            continue
        nodes_by_key[skey] = Node(
            id=_det_uuid(f"node:{skey}"),
            version_id=version_id,
            stable_key=skey,
            type=nspec.node_type,
            name=nspec.name,
            attrs=dict(nspec.attrs),
            content_hash=_sha256_str(skey),
            layer=nspec.layer,
        )

    for dnode in diag_nodes:
        skey = f"{dnode.node_type}:{dnode.stable_identity}"
        if skey in nodes_by_key:
            continue
        nodes_by_key[skey] = Node(
            id=_det_uuid(f"node:{skey}"),
            version_id=version_id,
            stable_key=skey,
            type=dnode.node_type,
            name=dnode.name,
            attrs=dict(dnode.attrs),
            content_hash=_sha256_str(skey),
            layer=dnode.layer,
            evidence=[dnode.evidence.to_evidence_input()],
        )

    domain_edges: list[Edge] = []
    for dedge in diag_edges:
        src_key = f"{dedge.src_node_type}:{dedge.src_identity}"
        dst_key = f"{dedge.dst_node_type}:{dedge.dst_identity}"
        src_node = nodes_by_key.get(src_key)
        dst_node = nodes_by_key.get(dst_key)
        if src_node is None or dst_node is None:
            continue
        ekey = f"{dedge.edge_type}:{src_key}->{dst_key}"
        domain_edges.append(
            Edge(
                id=_det_uuid(f"edge:{ekey}"),
                version_id=version_id,
                stable_key=ekey,
                type=dedge.edge_type,
                src_node_id=src_node.id,
                dst_node_id=dst_node.id,
                attrs=dict(dedge.attrs),
                content_hash=_sha256_str(ekey),
                evidence=[dedge.evidence.to_evidence_input()],
            )
        )

    domain_facts: list[Fact] = []
    fact_seen: set[tuple[str, str]] = set()
    ev_seq = start_ev_seq
    supplied_ids: set[str] = set()
    pred_facts: list[PredictedFact] = []

    def _add_fact(
        *,
        subject_key: str,
        key: str,
        value: Any,
        status: FactStatus,
        confidence: float,
        layer: Layer,
        extractor: str,
        ev_inputs: list[EvidenceInput],
        searched: list[str] | None,
    ) -> None:
        nonlocal ev_seq
        target_node = nodes_by_key.get(subject_key)
        if target_node is None or (subject_key, key) in fact_seen:
            return
        fact_seen.add((subject_key, key))
        eff_searched = (
            searched if searched is not None else ([extractor] if value is False else None)
        )
        domain_facts.append(
            Fact(
                id=_det_uuid(f"fact:{subject_key}:{key}"),
                version_id=version_id,
                subject_kind="node",
                subject_id=target_node.id,
                key=key,
                value=value,
                layer=layer,
                provenance=ProvenanceEnvelope(
                    source=ProvenanceSource(
                        type=SourceType.DETERMINISTIC,
                        extractor=extractor,
                        extractor_version="1.0",
                    ),
                    evidence=ev_inputs,
                    confidence=confidence,
                    status=status,
                    searched=eff_searched,
                ),
            )
        )
        pred_evs: list[EvidenceRef] = []
        for ev_in in ev_inputs:
            ev_seq, pref = _to_eval_evidence_ref(ev_in, ev_seq=ev_seq, supplied_ids=supplied_ids)
            pred_evs.append(pref)
        pred_facts.append(
            PredictedFact(
                subject_key=subject_key,
                key=key,
                value=value,
                status="unknown" if status == FactStatus.UNKNOWN else "confirmed",
                searched=eff_searched,
                evidence=pred_evs,
            )
        )

    for fspec in (*ai_res.facts, *dep_res.facts):
        ev_inputs = [
            EvidenceInput(
                kind="file",
                ref=ev.ref,
                range={"start_line": ev.start_line, "end_line": ev.end_line},
                excerpt_redacted=ev.excerpt,
            )
            for ev in fspec.evidence
        ]
        _add_fact(
            subject_key=fspec.subject_stable_key,
            key=fspec.key,
            value=fspec.value,
            status=fspec.status,
            confidence=fspec.confidence,
            layer=fspec.layer,
            extractor=fspec.extractor,
            ev_inputs=ev_inputs,
            searched=list(fspec.searched) if fspec.searched is not None else None,
        )

    # Mirror host platform (e.g. deploy.hosting=k8s) onto component:application when absent
    runtime_hosting = next(
        (
            f
            for f in domain_facts
            if f.subject_id == _det_uuid("node:env_item:runtime") and f.key == "deploy.hosting"
        ),
        None,
    )
    if runtime_hosting is not None and ("component:application", "deploy.hosting") not in fact_seen:
        _add_fact(
            subject_key="component:application",
            key="deploy.hosting",
            value=runtime_hosting.value,
            status=runtime_hosting.provenance.status,
            confidence=runtime_hosting.provenance.confidence,
            layer=Layer.DEPLOYMENT_ENV,
            extractor=runtime_hosting.provenance.source.extractor or "deploy:runtime",
            ev_inputs=list(runtime_hosting.provenance.evidence),
            searched=runtime_hosting.provenance.searched,
        )

    for dfact in diag_facts:
        if (
            dfact.subject_kind != "node"
            or not dfact.subject_node_type
            or not dfact.subject_identity
        ):
            continue
        skey = f"{dfact.subject_node_type}:{dfact.subject_identity}"
        if skey not in nodes_by_key:
            continue
        _add_fact(
            subject_key=skey,
            key=dfact.key,
            value=dfact.value,
            status=dfact.status,
            confidence=dfact.confidence,
            layer=dfact.layer,
            extractor=dfact.extractor,
            ev_inputs=[ev.to_evidence_input() for ev in dfact.evidence],
            searched=list(dfact.searched) if dfact.searched is not None else None,
        )

    phase3_rules = [r for r in load_all_starter_rules(_RULES_DIR) if r.pack in {"cloud", "llm"}]
    candidates = evaluate_rules_on_graph(
        rules=phase3_rules,
        nodes=list(nodes_by_key.values()),
        edges=domain_edges,
        facts=domain_facts,
        project_id=project_id,
    )

    seen_pairs = {(t.target.strip(), t.weakness_class.strip().upper()) for t in existing_threats}
    pred_threats: list[PredictedThreat] = []
    for cand in candidates:
        pair = (cand.target_stable_key.strip(), cand.weakness_class.strip().upper())
        if pair in seen_pairs or not cand.evidence:
            continue
        seen_pairs.add(pair)
        cand_evs: list[EvidenceRef] = []
        for ev_in in cand.evidence:
            ev_seq, pref = _to_eval_evidence_ref(ev_in, ev_seq=ev_seq, supplied_ids=supplied_ids)
            cand_evs.append(pref)
        pred_threats.append(
            PredictedThreat(
                threat_key=cand.canonical_threat_key,
                target=cand.target_stable_key,
                weakness_class=cand.weakness_class,
                evidence=cand_evs,
            )
        )

    return ev_seq, pred_facts, pred_threats, supplied_ids

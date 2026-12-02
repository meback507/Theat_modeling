"""Evaluation metric calculators implementing docs/spec/12-TEST-EVAL.md section 2.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from eval.schemas import (
    EvaluationMetrics,
    EvidenceRef,
    GoldFindingsLabelsFile,
    GoldModel,
    GoldThreatsFile,
    PredictedFact,
    PredictedOutput,
    PredictedThreat,
    PredictedVCTriage,
)


class EvidenceResolver:
    """Stateless verifier that checks whether cited evidence resolves inside app_root."""

    def __init__(self, *, app_root: Path | None, known_refs: set[str] | None = None) -> None:
        self._app_root = app_root.resolve() if app_root is not None else None
        self._known_refs = known_refs or set()
        self._line_counts: dict[Path, int] = {}

    def _file_lines(self, path: Path) -> int:
        cached = self._line_counts.get(path)
        if cached is not None:
            return cached
        count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
        self._line_counts[path] = count
        return count

    def resolves(self, item: EvidenceRef) -> bool:
        """Return True if an EvidenceRef points to an existing location within line bounds."""
        if item.kind == "file":
            if self._app_root is None:
                return item.ref in self._known_refs
            candidate = (self._app_root / item.ref).resolve()
            try:
                candidate.relative_to(self._app_root)
            except ValueError:
                return False
            if not candidate.is_file():
                return False
            total_lines = self._file_lines(candidate)
            if item.start_line is not None and (
                item.start_line < 1 or item.start_line > total_lines
            ):
                return False
            if item.end_line is not None:
                lower = item.start_line if item.start_line is not None else 1
                if item.end_line < lower or item.end_line > total_lines:
                    return False
            return True

        if item.ref in self._known_refs:
            return True
        return item.kind in {"answer", "diagram", "document", "scanner"} and bool(item.ref.strip())


def compute_entry_point_recall(gold_keys: set[str], pred_keys: set[str]) -> float:
    """Share of gold entry points discovered (12-TEST-EVAL.md)."""
    if not gold_keys:
        return 1.0 if not pred_keys else 0.0
    return len(gold_keys & pred_keys) / len(gold_keys)


def compute_entry_point_precision(gold_keys: set[str], pred_keys: set[str]) -> float:
    """Share of predicted entry points matching gold expectations (12-TEST-EVAL.md)."""
    if not pred_keys:
        return 1.0 if not gold_keys else 0.0
    return len(gold_keys & pred_keys) / len(pred_keys)


def compute_auth_fact_accuracy(
    gold_model: GoldModel,
    predicted_entry_points: set[str],
    predicted_facts: Sequence[PredictedFact],
) -> float:
    """Accuracy of authn/authz facts among recognized entry points (12-TEST-EVAL.md)."""
    fact_lookup: dict[tuple[str, str], object] = {
        (f.subject_key, f.key): f.value for f in predicted_facts
    }
    total = 0
    correct = 0
    for ep in gold_model.entry_points:
        if ep.stable_key not in predicted_entry_points:
            continue
        total += 1
        actual_authn = fact_lookup.get((ep.stable_key, "authn.required"), "__missing__")
        if _fact_values_match(ep.authn_required, actual_authn):
            correct += 1
        if ep.authz_check is not None:
            total += 1
            actual_authz = fact_lookup.get(
                (ep.stable_key, "authz.object_level_check"), "__missing__"
            )
            if _fact_values_match(ep.authz_check, actual_authz):
                correct += 1
    if total == 0:
        return 1.0 if not gold_model.entry_points else 0.0
    return correct / total


def _fact_values_match(expected: object, actual: object) -> bool:
    if expected == "unknown":
        return actual == "unknown" or (isinstance(actual, dict) and actual.get("unknown") is True)
    return bool(expected == actual)


def compute_unsupported_absence_rate(predicted_facts: Sequence[PredictedFact]) -> float:
    """Share of absent (false) facts lacking a non-empty searched[] list."""
    absent_facts = [f for f in predicted_facts if f.value is False]
    if not absent_facts:
        return 0.0
    unsupported = sum(1 for f in absent_facts if not f.searched)
    return unsupported / len(absent_facts)


def compute_evidence_validity_rate(
    facts: Sequence[PredictedFact],
    threats: Sequence[PredictedThreat],
    resolver: EvidenceResolver,
) -> float:
    """Fraction of non-unknown facts and threats whose cited evidence exists and resolves."""
    items_with_refs: list[list[EvidenceRef]] = [
        f.evidence for f in facts if f.status != "unknown"
    ] + [t.evidence for t in threats]
    if not items_with_refs:
        return 1.0
    valid_count = sum(
        1 for evs in items_with_refs if len(evs) > 0 and all(resolver.resolves(e) for e in evs)
    )
    return valid_count / len(items_with_refs)


def compute_hallucinated_reference_rate(
    facts: Sequence[PredictedFact],
    threats: Sequence[PredictedThreat],
    supplied_evidence_ids: set[str],
    resolver: EvidenceResolver,
) -> float:
    """Fraction of citations referencing unsupplied evidence_ids or nonexistent lines."""
    all_refs: list[EvidenceRef] = []
    for fact in facts:
        all_refs.extend(fact.evidence)
    for threat in threats:
        all_refs.extend(threat.evidence)
    if not all_refs:
        return 0.0

    hallucinated = 0
    for ref in all_refs:
        missing_id = (
            bool(supplied_evidence_ids)
            and ref.evidence_id is not None
            and ref.evidence_id not in supplied_evidence_ids
        )
        if missing_id or not resolver.resolves(ref):
            hallucinated += 1
    return hallucinated / len(all_refs)


def _threat_pair(target: str, weakness_class: str) -> tuple[str, str]:
    return (target.strip(), weakness_class.strip().upper())


def compute_threat_recall(
    gold_threats: GoldThreatsFile,
    predicted_threats: Sequence[PredictedThreat],
) -> float:
    """Share of gold threats matched by (target, weakness_class)."""
    gold_pairs = {_threat_pair(t.target, t.weakness_class) for t in gold_threats.threats}
    pred_pairs = {_threat_pair(t.target, t.weakness_class) for t in predicted_threats}
    if not gold_pairs:
        return 1.0 if not pred_pairs else 0.0
    return len(gold_pairs & pred_pairs) / len(gold_pairs)


def compute_threat_precision(
    gold_threats: GoldThreatsFile,
    predicted_threats: Sequence[PredictedThreat],
) -> float:
    """Share of predicted threats matching gold threats or reviewer accepted/edited."""
    gold_pairs = {_threat_pair(t.target, t.weakness_class) for t in gold_threats.threats}
    if not predicted_threats:
        return 1.0 if not gold_pairs else 0.0
    valid = sum(
        1
        for t in predicted_threats
        if _threat_pair(t.target, t.weakness_class) in gold_pairs
        or t.reviewed_status in {"accepted", "edited"}
    )
    return valid / len(predicted_threats)


def compute_stability(run_threat_key_lists: Sequence[Sequence[str]]) -> float:
    """Average pairwise Jaccard similarity across multiple benchmark runs."""
    if len(run_threat_key_lists) <= 1:
        return 1.0
    sets = [set(keys) for keys in run_threat_key_lists]
    pair_scores: list[float] = []
    for i in range(len(sets)):
        for j in range(i + 1, len(sets)):
            union = sets[i] | sets[j]
            if not union:
                pair_scores.append(1.0)
            else:
                pair_scores.append(len(sets[i] & sets[j]) / len(union))
    return sum(pair_scores) / len(pair_scores)


def compute_vc_dedupe_accuracy(
    gold_findings: Sequence[GoldFindingsLabelsFile | object],
    pred_map: dict[str, PredictedVCTriage],
    gold_file: GoldFindingsLabelsFile,
) -> float | None:
    """Pairwise clustering Rand score comparing predicted group_ids to gold expected_group_id."""
    _ = gold_findings
    labeled = gold_file.findings
    n = len(labeled)
    if n == 0:
        return None
    if n == 1:
        item = pred_map.get(labeled[0].finding_id)
        return 1.0 if item is not None and item.group_id is not None else 0.0

    agree = 0
    total = 0
    for i in range(n):
        for j in range(i + 1, n):
            total += 1
            pi = pred_map.get(labeled[i].finding_id)
            pj = pred_map.get(labeled[j].finding_id)
            same_gold = labeled[i].expected_group_id == labeled[j].expected_group_id
            same_pred = (
                pi is not None
                and pj is not None
                and pi.group_id is not None
                and pi.group_id == pj.group_id
            )
            if same_gold == same_pred:
                agree += 1
    return agree / total


def compute_all_metrics(
    *,
    gold_model: GoldModel,
    gold_threats: GoldThreatsFile,
    predicted: PredictedOutput,
    app_root: Path | None = None,
    gold_findings: GoldFindingsLabelsFile | None = None,
) -> EvaluationMetrics:
    """Compute all 12-TEST-EVAL.md metrics for one benchmark evaluation run (FR-H-2)."""
    resolver = EvidenceResolver(
        app_root=app_root,
        known_refs=set(gold_model.known_evidence_refs),
    )
    gold_ep_keys = {ep.stable_key for ep in gold_model.entry_points}
    pred_ep_keys = set(predicted.entry_points)

    ep_recall = compute_entry_point_recall(gold_ep_keys, pred_ep_keys)
    ep_precision = compute_entry_point_precision(gold_ep_keys, pred_ep_keys)
    auth_acc = compute_auth_fact_accuracy(gold_model, pred_ep_keys, predicted.facts)
    unsupported_absence = compute_unsupported_absence_rate(predicted.facts)
    ev_validity = compute_evidence_validity_rate(predicted.facts, predicted.threats, resolver)
    hallucinated_rate = compute_hallucinated_reference_rate(
        predicted.facts,
        predicted.threats,
        predicted.supplied_evidence_ids,
        resolver,
    )
    threat_rec = compute_threat_recall(gold_threats, predicted.threats)
    threat_prec = compute_threat_precision(gold_threats, predicted.threats)

    repeat_sets = predicted.repeat_run_threat_keys or [[t.threat_key for t in predicted.threats]]
    stability = compute_stability(repeat_sets)

    reviewed = [
        t for t in predicted.threats if t.reviewed_status in {"accepted", "edited", "rejected"}
    ]
    reviewer_acc: float | None = None
    if reviewed:
        accepted = sum(1 for t in reviewed if t.reviewed_status in {"accepted", "edited"})
        reviewer_acc = accepted / len(reviewed)

    telemetry = predicted.telemetry
    cost_per_10kloc = telemetry.cost_usd * (10000.0 / max(1, telemetry.loc_count))
    cache_hit_rate = (
        telemetry.cache_hits / telemetry.llm_calls_total if telemetry.llm_calls_total > 0 else 0.0
    )
    incremental_eff: float | None = None
    if (
        telemetry.incremental_tokens is not None
        and telemetry.full_tokens is not None
        and telemetry.full_tokens > 0
    ):
        incremental_eff = telemetry.incremental_tokens / telemetry.full_tokens

    graph_delta: float | None = None
    if telemetry.graph_only_threat_recall is not None:
        graph_delta = round(threat_rec - telemetry.graph_only_threat_recall, 6)

    wrongly_downgraded: float | None = None
    vc_mapping_acc: float | None = None
    vc_dedupe_acc: float | None = None
    if gold_findings is not None and gold_findings.findings and predicted.vc_triage:
        pred_map = {v.finding_id: v for v in predicted.vc_triage}
        downgraded_count = sum(
            1
            for f in gold_findings.findings
            if f.label == "exploitable"
            and (triage := pred_map.get(f.finding_id)) is not None
            and triage.tier == "deprioritized"
        )
        wrongly_downgraded = float(downgraded_count)

        mapped_correct = sum(
            1
            for f in gold_findings.findings
            if (triage := pred_map.get(f.finding_id)) is not None
            and triage.mapped_element_key == f.expected_element_key
        )
        vc_mapping_acc = mapped_correct / len(gold_findings.findings)
        vc_dedupe_acc = compute_vc_dedupe_accuracy(gold_findings.findings, pred_map, gold_findings)

    values: dict[str, float | None] = {
        "entry_point_recall": round(ep_recall, 6),
        "entry_point_precision": round(ep_precision, 6),
        "auth_fact_accuracy": round(auth_acc, 6),
        "unsupported_absence_rate": round(unsupported_absence, 6),
        "evidence_validity_rate": round(ev_validity, 6),
        "threat_recall": round(threat_rec, 6),
        "threat_precision": round(threat_prec, 6),
        "hallucinated_reference_rate": round(hallucinated_rate, 6),
        "stability": round(stability, 6),
        "reviewer_acceptance_rate": round(reviewer_acc, 6) if reviewer_acc is not None else None,
        "cost_per_run_usd_per_10kloc": round(cost_per_10kloc, 6),
        "cache_hit_rate": round(cache_hit_rate, 6),
        "incremental_efficiency": (
            round(incremental_eff, 6) if incremental_eff is not None else None
        ),
        "time_to_baseline_seconds": round(telemetry.wall_seconds, 6),
        "wrongly_downgraded_exploitable_findings": wrongly_downgraded,
        "vc_mapping_accuracy": (round(vc_mapping_acc, 6) if vc_mapping_acc is not None else None),
        "vc_dedupe_accuracy": (round(vc_dedupe_acc, 6) if vc_dedupe_acc is not None else None),
        "graph_vs_slices_recall_delta": graph_delta,
    }
    return EvaluationMetrics(
        values=values,
        details={
            "gold_entry_points": len(gold_ep_keys),
            "predicted_entry_points": len(pred_ep_keys),
            "gold_threats": len(gold_threats.threats),
            "predicted_threats": len(predicted.threats),
            "tokens_total": telemetry.tokens_total,
            "loc_count": telemetry.loc_count,
        },
    )

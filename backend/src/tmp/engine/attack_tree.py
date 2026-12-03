"""Evidence-grounded AND/OR Attack Tree derivation for a selected threat (FR-T-11)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from tmp.core.model.enums import ThreatState, VerificationState

AttackNodeKind = Literal["goal", "and_gate", "or_gate", "leaf_condition", "mitigation"]
AttackNodeStatus = Literal["satisfied", "open", "mitigated", "unknown"]


class AttackTreeNode(BaseModel):
    """Single node in an evidence-grounded threat attack tree."""

    node_id: str
    kind: AttackNodeKind
    label: str
    weakness_class: str | None = None
    status: AttackNodeStatus = "open"
    evidence_refs: list[str] = Field(default_factory=list)
    fact_keys: list[str] = Field(default_factory=list)
    control_id: str | None = None
    children: list[AttackTreeNode] = Field(default_factory=list)


class AttackTreeDTO(BaseModel):
    """Complete AND/OR attack tree representation for a threat (FR-T-11)."""

    threat_id: uuid.UUID
    threat_key: str
    root: AttackTreeNode
    summary: dict[str, Any] = Field(default_factory=dict)
    mermaid_diagram: str

    def flatten_nodes(self) -> list[AttackTreeNode]:
        """Return pre-order traversal of all nodes in the attack tree."""
        out: list[AttackTreeNode] = []
        stack: list[AttackTreeNode] = [self.root]
        while stack:
            curr = stack.pop(0)
            out.append(curr)
            stack = [*curr.children, *stack]
        return out


def _escape_mermaid_label(text: str) -> str:
    return (
        text.replace('"', "'")
        .replace("[", "(")
        .replace("]", ")")
        .replace("{", "(")
        .replace("}", ")")
        .replace("\n", " ")
        .strip()
    )[:120]


def render_attack_tree_mermaid(root: AttackTreeNode) -> str:
    """Render grounded AttackTreeNode hierarchy as deterministic Mermaid graph TD."""
    lines: list[str] = ["graph TD"]

    def _visit(node: AttackTreeNode) -> None:
        safe_label = _escape_mermaid_label(f"{node.label} [{node.status}]")
        if node.kind in {"and_gate", "or_gate"}:
            lines.append(f'    {node.node_id}{{"{safe_label}"}}')
        elif node.kind == "mitigation":
            lines.append(f'    {node.node_id}["Defense: {safe_label}"]')
        else:
            lines.append(f'    {node.node_id}["{safe_label}"]')
        for child in node.children:
            lines.append(f"    {node.node_id} --> {child.node_id}")
            _visit(child)

    _visit(root)
    return "\n".join(lines)


def build_attack_tree_for_threat(
    *,
    threat_id: uuid.UUID,
    threat_key: str,
    title: str,
    weakness_class: str,
    attack_vector: str,
    state: ThreatState,
    verification: VerificationState,
    target_names: Sequence[str],
    facts: Sequence[Mapping[str, Any]],
    controls: Sequence[Mapping[str, Any]],
    tags: Sequence[tuple[str, str]],
    requirements: Sequence[Mapping[str, Any]],
) -> AttackTreeDTO:
    """Derive a deterministic AND/OR attack tree strictly from threat facts and controls."""
    all_ev_refs: list[str] = []
    for f in facts:
        for ref in f.get("evidence_refs") or ():
            if str(ref) not in all_ev_refs:
                all_ev_refs.append(str(ref))

    target_desc = ", ".join(target_names) if target_names else "Unspecified Target"
    verified_ctrls = [c for c in controls if str(c.get("status") or "").lower() == "verified"]
    has_mitigating_state = state == ThreatState.MITIGATED or bool(verified_ctrls)
    is_unknown_state = verification == VerificationState.NEEDS_INFO and not verified_ctrls

    # Branch 1: Target reachability / exposure preconditions
    exposure_facts = [
        f
        for f in facts
        if str(f.get("key") or "") in {"deploy.exposure", "authn.required", "ai.component.type"}
    ]
    exp_ev = [
        str(r) for f in exposure_facts for r in (f.get("evidence_refs") or ())
    ] or all_ev_refs[:2]
    exp_keys = [str(f.get("key")) for f in exposure_facts if f.get("key")]
    exp_unknown = (not exposure_facts and verification == VerificationState.NEEDS_INFO) or any(
        str(f.get("status") or "") == "unknown" for f in exposure_facts
    )
    exposure_node = AttackTreeNode(
        node_id="n_surface",
        kind="leaf_condition",
        label=f"Target attack surface reachable: {target_desc}",
        weakness_class=weakness_class,
        status="unknown" if exp_unknown else "satisfied",
        evidence_refs=sorted(set(exp_ev)),
        fact_keys=sorted(set(exp_keys)),
    )

    # Branch 2: OR gate of exploit techniques / vectors & mapped ATT&CK/ATLAS/CAPEC codes
    technique_children: list[AttackTreeNode] = [
        AttackTreeNode(
            node_id="n_vec_0",
            kind="leaf_condition",
            label=f"Exploit vector: {attack_vector or weakness_class}",
            weakness_class=weakness_class,
            status="unknown" if is_unknown_state else "satisfied",
            evidence_refs=all_ev_refs[:3],
            fact_keys=sorted({str(f.get("key")) for f in facts if f.get("key")}),
        )
    ]
    for idx, (scheme, code) in enumerate(
        sorted(
            {
                (s, c)
                for s, c in tags
                if s.upper()
                in {"ATT&CK", "ATT&CK-CLOUD", "ATLAS", "CAPEC", "OWASP-LLM", "OWASP-API"}
            }
        ),
        start=1,
    ):
        technique_children.append(
            AttackTreeNode(
                node_id=f"n_tag_{idx}",
                kind="leaf_condition",
                label=f"{scheme}: {code}",
                weakness_class=weakness_class,
                status="open" if not has_mitigating_state else "mitigated",
                evidence_refs=all_ev_refs[:2],
            )
        )

    techniques_or = AttackTreeNode(
        node_id="n_techniques",
        kind="or_gate",
        label="OR: Viable Attack Techniques",
        weakness_class=weakness_class,
        status="mitigated" if has_mitigating_state else ("unknown" if is_unknown_state else "open"),
        children=technique_children,
    )

    # Branch 3: Controls & missing safeguards (never fabricate absence without searched[])
    mitigation_children: list[AttackTreeNode] = []
    for c_idx, ctrl in enumerate(controls, start=1):
        cid = str(ctrl.get("control_id") or f"control-{c_idx}")
        c_status = str(ctrl.get("status") or "planned").lower()
        std_refs = [str(r) for r in (ctrl.get("standard_refs") or ())]
        mitigation_children.append(
            AttackTreeNode(
                node_id=f"n_ctrl_{c_idx}",
                kind="mitigation",
                label=f"{cid} ({c_status})" + (f" [{', '.join(std_refs[:2])}]" if std_refs else ""),
                control_id=cid,
                status="mitigated" if c_status == "verified" else "open",
            )
        )
    for r_idx, req in enumerate(requirements, start=1):
        r_title = str(req.get("title") or "Security requirement")
        r_status = str(req.get("status") or "open").lower()
        mitigation_children.append(
            AttackTreeNode(
                node_id=f"n_req_{r_idx}",
                kind="mitigation",
                label=f"Requirement: {r_title} ({r_status})",
                status="mitigated" if r_status == "done" else "open",
            )
        )

    ctrl_fact_unknown = any(
        str(f.get("status") or "") == "unknown"
        or (f.get("value") is False and not (f.get("searched") or []))
        for f in facts
    )
    if has_mitigating_state:
        ctrl_status: AttackNodeStatus = "mitigated"
        ctrl_label = "Verified control blocks exploit precondition"
    elif ctrl_fact_unknown:
        ctrl_status = "unknown"
        ctrl_label = "Control presence unknown (requires verification)"
    else:
        ctrl_status = "open"
        ctrl_label = "Absence of blocking control on target path"

    ctrl_branch = AttackTreeNode(
        node_id="n_controls",
        kind="leaf_condition",
        label=ctrl_label,
        weakness_class=weakness_class,
        status=ctrl_status,
        evidence_refs=all_ev_refs[:2],
        fact_keys=sorted({str(f.get("key")) for f in facts if f.get("key")}),
        children=mitigation_children,
    )

    and_gate = AttackTreeNode(
        node_id="n_preconditions",
        kind="and_gate",
        label="AND: Required Exploit Preconditions",
        weakness_class=weakness_class,
        status=(
            "mitigated"
            if has_mitigating_state
            else ("unknown" if is_unknown_state or ctrl_status == "unknown" else "open")
        ),
        children=[exposure_node, techniques_or, ctrl_branch],
    )

    root = AttackTreeNode(
        node_id="n_goal",
        kind="goal",
        label=title,
        weakness_class=weakness_class,
        status=and_gate.status,
        evidence_refs=all_ev_refs,
        children=[and_gate],
    )

    tree = AttackTreeDTO(
        threat_id=threat_id,
        threat_key=threat_key,
        root=root,
        summary={
            "weakness_class": weakness_class,
            "attack_vector": attack_vector,
            "state": state.value,
            "verification": verification.value,
            "verified_controls": len(verified_ctrls),
            "total_controls": len(controls),
        },
        mermaid_diagram=render_attack_tree_mermaid(root),
    )
    tree.summary["node_count"] = len(tree.flatten_nodes())
    return tree

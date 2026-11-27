"""Schema and consistency validator for canonical model graphs.

Requirements: FR-M-5.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.entities import Edge, Fact, Node
from tmp.core.model.enums import EdgeType, NodeType
from tmp.core.model.keys import is_entry_point_type, normalize_edge_type, normalize_node_type


class ConsistencyViolation(BaseModel):
    """A single structural or semantic consistency violation in a model version."""

    model_config = ConfigDict(frozen=True)

    code: str
    subject_kind: str
    subject_id: uuid.UUID
    message: str


class ConsistencyReport(BaseModel):
    """Result of validating a model graph's structural and semantic consistency."""

    valid: bool
    violations: list[ConsistencyViolation]


def _is_trust_boundary(node: Node) -> bool:
    return normalize_node_type(node.type) == NodeType.TRUST_BOUNDARY.value


def _has_trust_zone(
    node_id: uuid.UUID,
    node_map: dict[uuid.UUID, Node],
    contains_parents: dict[uuid.UUID, list[uuid.UUID]],
) -> bool:
    """Walk parent_node_id and CONTAINS parents with cycle protection to find a trust boundary."""
    visited: set[uuid.UUID] = set()
    stack: list[uuid.UUID] = [node_id]
    while stack:
        current_id = stack.pop()
        if current_id in visited:
            continue
        visited.add(current_id)
        current = node_map.get(current_id)
        if current is None:
            continue
        if current_id != node_id and _is_trust_boundary(current):
            return True
        if current.parent_node_id is not None and current.parent_node_id not in visited:
            stack.append(current.parent_node_id)
        for container_id in contains_parents.get(current_id, ()):
            if container_id not in visited:
                stack.append(container_id)
    return False


def _has_authn_fact(node_id: uuid.UUID, facts: Sequence[Fact]) -> bool:
    for fact in facts:
        if fact.subject_kind == "node" and fact.subject_id == node_id:
            if fact.key == "authn.required" or fact.key.startswith("authn."):
                return True
    return False


def validate_model_consistency(
    *,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    facts: Sequence[Fact],
) -> ConsistencyReport:
    """Validate structural and security invariants on a model version graph (FR-M-5).

    Enforces:
    - Flows (edges) must reference existing src and dst nodes (orphan_edge).
    - Entry points must have an authentication fact, which may be unknown
      (entry_point_missing_authn).
    - Datastores must belong to a trust boundary / zone (datastore_missing_trust_zone).
    - No orphan nodes outside any flow or containment relation (orphan_node).
    """
    violations: list[ConsistencyViolation] = []
    node_map: dict[uuid.UUID, Node] = {node.id: node for node in nodes}
    incident_nodes: set[uuid.UUID] = set()
    children_map: dict[uuid.UUID, list[uuid.UUID]] = {}
    contains_parents: dict[uuid.UUID, list[uuid.UUID]] = {}

    for node in nodes:
        if node.parent_node_id is not None and node.parent_node_id in node_map:
            children_map.setdefault(node.parent_node_id, []).append(node.id)

    for edge in edges:
        src_exists = edge.src_node_id in node_map
        dst_exists = edge.dst_node_id in node_map
        if not src_exists or not dst_exists:
            violations.append(
                ConsistencyViolation(
                    code="orphan_edge",
                    subject_kind="edge",
                    subject_id=edge.id,
                    message=f"Edge '{edge.stable_key}' references missing endpoint node(s)",
                )
            )
            continue
        incident_nodes.add(edge.src_node_id)
        incident_nodes.add(edge.dst_node_id)
        if normalize_edge_type(edge.type) == EdgeType.CONTAINS.value:
            contains_parents.setdefault(edge.dst_node_id, []).append(edge.src_node_id)
            children_map.setdefault(edge.src_node_id, []).append(edge.dst_node_id)

    for node in nodes:
        norm_type = normalize_node_type(node.type)
        if is_entry_point_type(norm_type) and not _has_authn_fact(node.id, facts):
            violations.append(
                ConsistencyViolation(
                    code="entry_point_missing_authn",
                    subject_kind="node",
                    subject_id=node.id,
                    message=(
                        f"Entry point '{node.stable_key}' must carry an authentication fact "
                        "(may be unknown)"
                    ),
                )
            )

        if norm_type == NodeType.DATASTORE.value and not _has_trust_zone(
            node.id, node_map, contains_parents
        ):
            violations.append(
                ConsistencyViolation(
                    code="datastore_missing_trust_zone",
                    subject_kind="node",
                    subject_id=node.id,
                    message=f"Datastore '{node.stable_key}' must be placed inside a trust boundary",
                )
            )

        has_edges = node.id in incident_nodes
        has_children = len(children_map.get(node.id, ())) > 0
        if not has_edges and not has_children:
            violations.append(
                ConsistencyViolation(
                    code="orphan_node",
                    subject_kind="node",
                    subject_id=node.id,
                    message=f"Node '{node.stable_key}' has no flows or contained elements",
                )
            )

    return ConsistencyReport(valid=len(violations) == 0, violations=violations)


def assert_model_consistent(
    *,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    facts: Sequence[Fact],
) -> None:
    """Validate model consistency and raise ValidationError on any violation (FR-M-5)."""
    report = validate_model_consistency(nodes=nodes, edges=edges, facts=facts)
    if not report.valid:
        details = [
            {
                "code": v.code,
                "subject_kind": v.subject_kind,
                "subject_id": str(v.subject_id),
                "message": v.message,
            }
            for v in report.violations
        ]
        raise ValidationError(
            f"Model consistency check failed with {len(report.violations)} violation(s)",
            details=details,
        )

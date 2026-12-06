"""PostgreSQL recursive CTE graph query service for reachability, paths, and crossings.

Note (AGENTS.md): Graph queries are explicitly permitted to use raw recursive CTE SQL
alongside migrations while still preserving strict tenant_id filtering and RLS.

Requirements: FR-M-5.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from tmp.core.common.config import load_settings
from tmp.core.common.db import require_tenant_id

_REACHABLE_NODES_SQL = text(
    """
    WITH RECURSIVE walk AS (
        SELECT
            e.dst_node_id AS node_id,
            1 AS depth,
            ARRAY[e.src_node_id, e.dst_node_id] AS path
        FROM edges e
        WHERE e.tenant_id = :tenant_id
          AND e.version_id = :version_id
          AND e.src_node_id = :start_node_id
          AND e.type <> 'contains'
        UNION ALL
        SELECT
            e.dst_node_id AS node_id,
            w.depth + 1 AS depth,
            w.path || e.dst_node_id AS path
        FROM walk w
        JOIN edges e
          ON e.src_node_id = w.node_id
         AND e.tenant_id = :tenant_id
         AND e.version_id = :version_id
         AND e.type <> 'contains'
        WHERE w.depth < :max_depth
          AND NOT (e.dst_node_id = ANY(w.path))
    ),
    min_reach AS (
        SELECT node_id, MIN(depth) AS depth
        FROM walk
        WHERE node_id <> :start_node_id
        GROUP BY node_id
    )
    SELECT n.id AS node_id, n.stable_key, n.type AS node_type, m.depth
    FROM min_reach m
    JOIN nodes n
      ON n.id = m.node_id
     AND n.tenant_id = :tenant_id
     AND n.version_id = :version_id
    ORDER BY m.depth ASC, n.stable_key ASC
    """
)

_NODE_EXISTS_SQL = text(
    """
    SELECT 1
    FROM nodes
    WHERE tenant_id = :tenant_id
      AND version_id = :version_id
      AND id = :node_id
    """
)

_FIND_PATHS_SQL = text(
    """
    WITH RECURSIVE paths AS (
        SELECT
            e.dst_node_id AS current_id,
            1 AS depth,
            ARRAY[e.src_node_id, e.dst_node_id] AS path
        FROM edges e
        JOIN nodes n_src
          ON n_src.id = e.src_node_id
         AND n_src.tenant_id = :tenant_id
         AND n_src.version_id = :version_id
        WHERE e.tenant_id = :tenant_id
          AND e.version_id = :version_id
          AND e.src_node_id = :src_node_id
          AND e.type <> 'contains'
        UNION ALL
        SELECT
            e.dst_node_id AS current_id,
            p.depth + 1 AS depth,
            p.path || e.dst_node_id AS path
        FROM paths p
        JOIN edges e
          ON e.src_node_id = p.current_id
         AND e.tenant_id = :tenant_id
         AND e.version_id = :version_id
         AND e.type <> 'contains'
        WHERE p.depth < :max_depth
          AND p.current_id <> :dst_node_id
          AND NOT (e.dst_node_id = ANY(p.path))
    )
    SELECT p.path
    FROM paths p
    JOIN nodes n_dst
      ON n_dst.id = p.current_id
     AND n_dst.tenant_id = :tenant_id
     AND n_dst.version_id = :version_id
    WHERE p.current_id = :dst_node_id
    ORDER BY p.depth ASC
    LIMIT :limit
    """
)

_BOUNDARY_CROSSINGS_SQL = text(
    """
    WITH RECURSIVE zone_map AS (
        SELECT
            n.id AS node_id,
            n.parent_node_id,
            ARRAY[n.id] AS visited,
            CASE WHEN n.type = 'trust_boundary' THEN n.id ELSE NULL::uuid END AS boundary_id
        FROM nodes n
        WHERE n.tenant_id = :tenant_id
          AND n.version_id = :version_id
        UNION ALL
        SELECT
            z.node_id,
            p.parent_node_id,
            z.visited || p.id,
            CASE WHEN p.type = 'trust_boundary' THEN p.id ELSE NULL::uuid END AS boundary_id
        FROM zone_map z
        JOIN nodes p
          ON p.id = z.parent_node_id
         AND p.tenant_id = :tenant_id
         AND p.version_id = :version_id
        WHERE z.boundary_id IS NULL
          AND NOT (p.id = ANY(z.visited))
    ),
    resolved_zone AS (
        SELECT DISTINCT ON (node_id) node_id, boundary_id
        FROM zone_map
        WHERE boundary_id IS NOT NULL
        ORDER BY node_id, array_length(visited, 1) ASC
    )
    SELECT
        e.id AS edge_id,
        e.type AS edge_type,
        e.src_node_id,
        e.dst_node_id,
        src_z.boundary_id AS src_boundary_id,
        dst_z.boundary_id AS dst_boundary_id
    FROM edges e
    LEFT JOIN resolved_zone src_z ON src_z.node_id = e.src_node_id
    LEFT JOIN resolved_zone dst_z ON dst_z.node_id = e.dst_node_id
    WHERE e.tenant_id = :tenant_id
      AND e.version_id = :version_id
      AND e.type <> 'contains'
      AND src_z.boundary_id IS DISTINCT FROM dst_z.boundary_id
    ORDER BY e.stable_key ASC
    """
)

_FIND_ESTATE_ATTACK_PATHS_SQL = text(
    """
    WITH RECURSIVE walk AS (
        SELECT
            e.dst_node_id AS current_id,
            1 AS depth,
            ARRAY[e.src_node_id, e.dst_node_id] AS node_path,
            ARRAY[e.id] AS edge_path
        FROM edges e
        WHERE e.tenant_id = :tenant_id
          AND e.version_id = :version_id
          AND e.src_node_id = ANY(:source_ids)
          AND e.type = ANY(:edge_types)
        UNION ALL
        SELECT
            e.dst_node_id AS current_id,
            w.depth + 1 AS depth,
            w.node_path || e.dst_node_id AS node_path,
            w.edge_path || e.id AS edge_path
        FROM walk w
        JOIN edges e
          ON e.src_node_id = w.current_id
         AND e.tenant_id = :tenant_id
         AND e.version_id = :version_id
         AND e.type = ANY(:edge_types)
        WHERE w.depth < :max_depth
          AND NOT (w.current_id = ANY(:target_ids))
          AND NOT (e.dst_node_id = ANY(w.node_path))
    )
    SELECT w.node_path, w.edge_path
    FROM walk w
    WHERE w.current_id = ANY(:target_ids)
    ORDER BY w.depth ASC, w.node_path ASC
    LIMIT :limit
    """
)


@dataclass(frozen=True)
class ReachableNode:
    """Node reachable from a starting node within max_depth hops."""

    node_id: uuid.UUID
    stable_key: str
    node_type: str
    depth: int


@dataclass(frozen=True)
class GraphPath:
    """Cycle-free directed path of node UUIDs between two nodes."""

    node_ids: list[uuid.UUID]


@dataclass(frozen=True)
class EstateRawPath:
    """Cycle-free estate traversal path preserving ordered node and edge UUID chains."""

    node_ids: list[uuid.UUID]
    edge_ids: list[uuid.UUID]


@dataclass(frozen=True)
class BoundaryCrossing:
    """Directed flow or call edge crossing distinct trust boundaries."""

    edge_id: uuid.UUID
    edge_type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    src_boundary_id: uuid.UUID | None
    dst_boundary_id: uuid.UUID | None


def _as_uuid(raw: Any) -> uuid.UUID:
    return raw if isinstance(raw, uuid.UUID) else uuid.UUID(str(raw))


def _as_opt_uuid(raw: Any) -> uuid.UUID | None:
    return None if raw is None else _as_uuid(raw)


def _default_max_depth(max_depth: int | None) -> int:
    if max_depth is not None:
        return max(1, max_depth)
    return max(1, load_settings().model.graph_max_depth)


class GraphQueryService:
    """Cycle-safe recursive CTE graph traversal over canonical model versions (FR-M-5)."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def reachable_nodes(
        self,
        *,
        version_id: uuid.UUID,
        start_node_id: uuid.UUID,
        max_depth: int | None = None,
    ) -> list[ReachableNode]:
        """Return nodes reachable from start_node_id sorted by minimum hop depth."""
        tid = require_tenant_id(self._session)
        rows = self._session.execute(
            _REACHABLE_NODES_SQL,
            {
                "tenant_id": tid,
                "version_id": version_id,
                "start_node_id": start_node_id,
                "max_depth": _default_max_depth(max_depth),
            },
        ).mappings()
        return [
            ReachableNode(
                node_id=_as_uuid(row["node_id"]),
                stable_key=str(row["stable_key"]),
                node_type=str(row["node_type"]),
                depth=int(row["depth"]),
            )
            for row in rows
        ]

    def find_paths(
        self,
        *,
        version_id: uuid.UUID,
        src_node_id: uuid.UUID,
        dst_node_id: uuid.UUID,
        max_depth: int | None = None,
        limit: int = 50,
    ) -> list[GraphPath]:
        """Find simple directed paths from src_node_id to dst_node_id using a recursive CTE."""
        tid = require_tenant_id(self._session)
        if src_node_id == dst_node_id:
            exists = self._session.execute(
                _NODE_EXISTS_SQL,
                {"tenant_id": tid, "version_id": version_id, "node_id": src_node_id},
            ).first()
            return [GraphPath(node_ids=[src_node_id])] if exists is not None else []

        rows = self._session.execute(
            _FIND_PATHS_SQL,
            {
                "tenant_id": tid,
                "version_id": version_id,
                "src_node_id": src_node_id,
                "dst_node_id": dst_node_id,
                "max_depth": _default_max_depth(max_depth),
                "limit": max(1, limit),
            },
        ).mappings()
        return [GraphPath(node_ids=[_as_uuid(uid) for uid in row["path"]]) for row in rows]

    def path_exists(
        self,
        *,
        version_id: uuid.UUID,
        src_node_id: uuid.UUID,
        dst_node_id: uuid.UUID,
        max_depth: int | None = None,
    ) -> bool:
        """Return True if any simple path connects src_node_id to dst_node_id within max_depth."""
        return (
            len(
                self.find_paths(
                    version_id=version_id,
                    src_node_id=src_node_id,
                    dst_node_id=dst_node_id,
                    max_depth=max_depth,
                    limit=1,
                )
            )
            > 0
        )

    def boundary_crossings(self, *, version_id: uuid.UUID) -> list[BoundaryCrossing]:
        """Return edges whose endpoints reside in different trust boundaries (FR-M-5)."""
        tid = require_tenant_id(self._session)
        rows = self._session.execute(
            _BOUNDARY_CROSSINGS_SQL,
            {"tenant_id": tid, "version_id": version_id},
        ).mappings()
        return [
            BoundaryCrossing(
                edge_id=_as_uuid(row["edge_id"]),
                edge_type=str(row["edge_type"]),
                src_node_id=_as_uuid(row["src_node_id"]),
                dst_node_id=_as_uuid(row["dst_node_id"]),
                src_boundary_id=_as_opt_uuid(row["src_boundary_id"]),
                dst_boundary_id=_as_opt_uuid(row["dst_boundary_id"]),
            )
            for row in rows
        ]

    def find_estate_attack_paths(
        self,
        *,
        version_id: uuid.UUID,
        source_node_ids: list[uuid.UUID],
        target_node_ids: list[uuid.UUID],
        edge_types: list[str],
        max_depth: int = 8,
        limit: int = 100,
    ) -> list[EstateRawPath]:
        """Traverse IT Estate reachability/permission edges via PostgreSQL recursive CTE."""
        if not source_node_ids or not target_node_ids or not edge_types:
            return []
        tid = require_tenant_id(self._session)
        rows = self._session.execute(
            _FIND_ESTATE_ATTACK_PATHS_SQL,
            {
                "tenant_id": tid,
                "version_id": version_id,
                "source_ids": source_node_ids,
                "target_ids": target_node_ids,
                "edge_types": edge_types,
                "max_depth": max(1, max_depth),
                "limit": max(1, limit),
            },
        ).mappings()
        return [
            EstateRawPath(
                node_ids=[_as_uuid(uid) for uid in row["node_path"]],
                edge_ids=[_as_uuid(eid) for eid in row["edge_path"]],
            )
            for row in rows
        ]

"""Canonical stable-key normalization helpers for model nodes and edges.

Requirements: FR-M-1, FR-M-5.
"""

from __future__ import annotations

import re

from tmp.core.common.exceptions import ValidationError

_WHITESPACE_RE = re.compile(r"\s+")


def _collapse_whitespace(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", value.strip())


def normalize_node_type(node_type: str) -> str:
    """Normalize a canonical or extension node type string."""
    normalized = _collapse_whitespace(node_type.lower())
    if not normalized:
        raise ValidationError("Node type must not be empty")
    if ":" in normalized:
        raise ValidationError("Node type must not contain ':'")
    return normalized


def normalize_edge_type(edge_type: str) -> str:
    """Normalize a canonical or extension edge type string."""
    normalized = _collapse_whitespace(edge_type.lower())
    if not normalized:
        raise ValidationError("Edge type must not be empty")
    if ":" in normalized:
        raise ValidationError("Edge type must not contain ':'")
    return normalized


def make_node_stable_key(node_type: str, identity: str) -> str:
    """Build a deterministic, idempotent node stable key (`<type>:<normalized-identity>`)."""
    normalized_type = normalize_node_type(node_type)
    normalized_identity = _collapse_whitespace(identity)
    if not normalized_identity:
        raise ValidationError("Node stable key identity must not be empty")
    return f"{normalized_type}:{normalized_identity}"


def make_edge_stable_key(edge_type: str, src_stable_key: str, dst_stable_key: str) -> str:
    """Build a deterministic edge stable key (`<type>:<src>-><dst>`)."""
    normalized_type = normalize_edge_type(edge_type)
    src = src_stable_key.strip()
    dst = dst_stable_key.strip()
    if not src or not dst:
        raise ValidationError("Edge stable key endpoints must not be empty")
    return f"{normalized_type}:{src}->{dst}"


def is_entry_point_type(node_type: str) -> bool:
    """Return True if node_type denotes an entry point requiring an authn fact."""
    normalized = normalize_node_type(node_type)
    return (
        normalized == "entry_point"
        or normalized.startswith("entry_point.")
        or normalized.endswith("_endpoint")
        or normalized.endswith(".endpoint")
    )

"""Deterministic canonical JSON hashing and explicit unknown sentinel helpers.

Requirements: FR-M-1, FR-M-3.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel

from tmp.core.model.enums import Layer


def _json_default(obj: Any) -> Any:
    if isinstance(obj, uuid.UUID):
        return str(obj)
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, BaseModel):
        return obj.model_dump(mode="json")
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonical_json(data: Any) -> str:
    """Serialize arbitrary JSON-compatible data with stable recursive key ordering."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_json_default,
    )


def compute_node_content_hash(
    *,
    stable_key: str,
    node_type: str,
    name: str,
    parent_stable_key: str | None,
    layer: Layer | None,
    attrs: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 content hash for a canonical node (FR-M-3)."""
    payload: dict[str, Any] = {
        "kind": "node",
        "stable_key": stable_key,
        "type": node_type,
        "name": name,
        "parent_stable_key": parent_stable_key,
        "layer": layer.value if isinstance(layer, Layer) else layer,
        "attrs": attrs,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_edge_content_hash(
    *,
    stable_key: str,
    edge_type: str,
    src_stable_key: str,
    dst_stable_key: str,
    attrs: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 content hash for a canonical edge (FR-M-3)."""
    payload: dict[str, Any] = {
        "kind": "edge",
        "stable_key": stable_key,
        "type": edge_type,
        "src_stable_key": src_stable_key,
        "dst_stable_key": dst_stable_key,
        "attrs": attrs,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def is_unknown_value(value: Any) -> bool:
    """Return True if value encodes an explicit unknown fact value (FR-M-1, Rule #2)."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip().lower() == "unknown"
    if isinstance(value, dict):
        return value.get("unknown") is True
    return False

"""Adapter registry executing matched framework adapters purely over a FileTree.

Requirements: FR-C-5.
"""

from __future__ import annotations

from collections.abc import Sequence

from tmp.ingestion.code.adapters.base import AdapterDetection, FrameworkAdapter
from tmp.ingestion.code.adapters.django import DjangoAdapter
from tmp.ingestion.code.adapters.fastapi import FastAPIAdapter
from tmp.ingestion.code.adapters.flask import FlaskAdapter
from tmp.ingestion.code.adapters.spring_boot import SpringBootAdapter
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.models import AdapterExtractionResult, RepoInventory

PYTHON_ADAPTERS: tuple[FrameworkAdapter, ...] = (
    FastAPIAdapter(),
    FlaskAdapter(),
    DjangoAdapter(),
)

ALL_ADAPTERS: tuple[FrameworkAdapter, ...] = (
    *PYTHON_ADAPTERS,
    SpringBootAdapter(),
)


def run_matching_adapters(
    tree: FileTree,
    *,
    inventory: RepoInventory | None = None,
    adapters: Sequence[FrameworkAdapter] = ALL_ADAPTERS,
) -> list[AdapterExtractionResult]:
    """Run every matching adapter deterministically as a pure function of FileTree."""
    results: list[AdapterExtractionResult] = []
    for adapter in adapters:
        det = adapter.detect(tree, inventory=inventory)
        if not det.matched:
            continue
        eps = adapter.entry_points(tree)
        a_facts = adapter.auth_facts(tree, eps)
        d_nodes, d_edges, d_facts = adapter.data_layer(tree)
        o_nodes, o_edges, o_facts = adapter.outbound_calls(tree)
        results.append(
            AdapterExtractionResult(
                adapter=adapter.name,
                confidence=det.confidence,
                entry_points=tuple(eps),
                nodes=(*d_nodes, *o_nodes),
                edges=(*d_edges, *o_edges),
                facts=(*a_facts, *d_facts, *o_facts),
            )
        )
    return results


__all__ = [
    "ALL_ADAPTERS",
    "PYTHON_ADAPTERS",
    "AdapterDetection",
    "DjangoAdapter",
    "FastAPIAdapter",
    "FlaskAdapter",
    "FrameworkAdapter",
    "SpringBootAdapter",
    "run_matching_adapters",
]

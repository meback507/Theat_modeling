"""Framework adapter interface and detection models.

Requirements: FR-C-5.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.models import (
    CodeEvidence,
    ExtractedEdgeSpec,
    ExtractedEntryPoint,
    ExtractedFactSpec,
    ExtractedNodeSpec,
    RepoInventory,
)


class AdapterDetection(BaseModel):
    """Result returned by FrameworkAdapter.detect()."""

    model_config = ConfigDict(frozen=True)

    matched: bool
    confidence: float = 0.0
    evidence: tuple[CodeEvidence, ...] = ()


class FrameworkAdapter(Protocol):
    """Pure framework adapter interface per FR-C-5 and 11-BUILD-PLAN Step 9."""

    name: str
    version: str

    def detect(
        self,
        tree: FileTree,
        inventory: RepoInventory | None = None,
    ) -> AdapterDetection:
        """Detect whether this framework applies to the repository."""

    def entry_points(self, tree: FileTree) -> tuple[ExtractedEntryPoint, ...]:
        """Extract normalized HTTP/API entry points as a pure function of FileTree."""

    def auth_facts(
        self,
        tree: FileTree,
        entry_points: Sequence[ExtractedEntryPoint],
    ) -> tuple[ExtractedFactSpec, ...]:
        """Extract authentication and authorization facts with evidence or searched lists."""

    def data_layer(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        """Extract datastore/queue nodes, data flows, and encryption facts."""

    def outbound_calls(
        self,
        tree: FileTree,
    ) -> tuple[
        tuple[ExtractedNodeSpec, ...],
        tuple[ExtractedEdgeSpec, ...],
        tuple[ExtractedFactSpec, ...],
    ]:
        """Extract outbound HTTP/RPC calls to external systems."""

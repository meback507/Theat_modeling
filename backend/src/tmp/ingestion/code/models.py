"""Pure domain DTOs for repository inventory, dependencies, and framework adapter outputs.

Requirements: FR-C-3, FR-C-5, FR-C-8, FR-M-1, FR-M-2.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.model.enums import FactStatus, Layer


class CodeEvidence(BaseModel):
    """Source file and line-range evidence emitted by deterministic extractors."""

    model_config = ConfigDict(frozen=True)

    ref: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    excerpt: str = Field(default="", max_length=600)


class ExtractedDependency(BaseModel):
    """Dependency parsed from a manifest or lockfile (FR-C-8)."""

    model_config = ConfigDict(frozen=True)

    ecosystem: str
    name: str
    version_spec: str
    pinned: bool
    source_file: str
    line_number: int = Field(ge=1)
    evidence: CodeEvidence


class FrameworkMatch(BaseModel):
    """Detected runtime or web framework with source evidence."""

    model_config = ConfigDict(frozen=True)

    name: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: tuple[CodeEvidence, ...] = ()


class RepoInventory(BaseModel):
    """Aggregated language, framework, manifest, and dependency inventory (FR-C-3, FR-C-8)."""

    model_config = ConfigDict(frozen=True)

    languages: dict[str, int] = Field(default_factory=dict)
    loc_by_language: dict[str, int] = Field(default_factory=dict)
    frameworks: tuple[FrameworkMatch, ...] = ()
    manifests: tuple[str, ...] = ()
    dependencies: tuple[ExtractedDependency, ...] = ()
    tree_sitter_parsed_files: int = 0
    syntax_error_files: tuple[str, ...] = ()


class ExtractedNodeSpec(BaseModel):
    """Pure adapter-emitted node prior to canonical UUID/DB persistence."""

    model_config = ConfigDict(frozen=True)

    node_type: str
    identity: str
    name: str
    layer: Layer | None = None
    parent_stable_key: str | None = None
    trust_zone_key: str | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: tuple[CodeEvidence, ...] = ()


class ExtractedEdgeSpec(BaseModel):
    """Pure adapter-emitted edge between canonical stable keys."""

    model_config = ConfigDict(frozen=True)

    edge_type: str
    src_stable_key: str
    dst_stable_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: tuple[CodeEvidence, ...] = ()


class ExtractedFactSpec(BaseModel):
    """Pure adapter-emitted fact with mandatory evidence or searched patterns."""

    model_config = ConfigDict(frozen=True)

    subject_stable_key: str
    subject_kind: Literal["node", "edge", "project"] = "node"
    key: str
    value: Any
    status: FactStatus
    confidence: float = Field(ge=0.0, le=1.0)
    layer: Layer
    extractor: str
    extractor_version: str = "1.0"
    evidence: tuple[CodeEvidence, ...] = ()
    searched: tuple[str, ...] | None = None


class ExtractedEntryPoint(BaseModel):
    """Normalized HTTP/API entry point discovered by a framework adapter."""

    model_config = ConfigDict(frozen=True)

    method: str
    path: str
    handler_name: str
    stable_key: str
    framework: str
    evidence: CodeEvidence
    node_type: str = "app.http_endpoint"
    has_object_id_param: bool = False
    meta: dict[str, Any] = Field(default_factory=dict)


class AdapterExtractionResult(BaseModel):
    """Combined pure output returned by a framework adapter on a FileTree."""

    model_config = ConfigDict(frozen=True)

    adapter: str
    confidence: float = Field(ge=0.0, le=1.0)
    entry_points: tuple[ExtractedEntryPoint, ...] = ()
    nodes: tuple[ExtractedNodeSpec, ...] = ()
    edges: tuple[ExtractedEdgeSpec, ...] = ()
    facts: tuple[ExtractedFactSpec, ...] = ()

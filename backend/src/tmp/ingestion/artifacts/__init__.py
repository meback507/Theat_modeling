"""Structured artifact parsers and canonical model ingestion for Approach 2 (FR-D-1, FR-D-2)."""

from __future__ import annotations

from tmp.ingestion.artifacts.drawio import parse_drawio_xml
from tmp.ingestion.artifacts.mermaid import parse_mermaid_diagram
from tmp.ingestion.artifacts.models import (
    ArtifactEvidenceSpec,
    ArtifactFormat,
    ArtifactParseResult,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    UnresolvedArtifactShape,
    detect_artifact_format,
)
from tmp.ingestion.artifacts.openapi_graphql import parse_graphql_sdl, parse_openapi_spec
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.ingestion.artifacts.plantuml import parse_plantuml_diagram
from tmp.ingestion.artifacts.stage import (
    execute_parse_artifacts_stage,
    parse_artifact_bytes,
    persist_artifact_parse_results,
)
from tmp.ingestion.artifacts.structurizr import parse_structurizr_dsl

__all__ = [
    "ArtifactEvidenceSpec",
    "ArtifactFormat",
    "ArtifactParseResult",
    "ParsedArtifactEdge",
    "ParsedArtifactFact",
    "ParsedArtifactNode",
    "UnresolvedArtifactShape",
    "detect_artifact_format",
    "execute_parse_artifacts_stage",
    "parse_artifact_bytes",
    "parse_drawio_xml",
    "parse_graphql_sdl",
    "parse_mermaid_diagram",
    "parse_openapi_spec",
    "parse_otm_document",
    "parse_plantuml_diagram",
    "parse_structurizr_dsl",
    "persist_artifact_parse_results",
]

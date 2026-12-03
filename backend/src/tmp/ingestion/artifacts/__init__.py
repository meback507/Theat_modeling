"""Structured artifact parsers and canonical model ingestion for Approach 2 (FR-D-1, FR-D-2)."""

from __future__ import annotations

from tmp.ingestion.artifacts.documents import (
    DocumentExtractionResult,
    DocumentPassage,
    extract_document_passages,
    run_document_extraction,
)
from tmp.ingestion.artifacts.drawio import parse_drawio_xml
from tmp.ingestion.artifacts.lucidchart import parse_lucidchart_bytes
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
from tmp.ingestion.artifacts.normalizer import (
    MvmCheckResult,
    NormalizerPlan,
    ProposedAssumptionSpec,
    ProposedBoundarySpec,
    ProposedContainmentSpec,
    evaluate_mvm,
    persist_normalizer_and_mvm,
    plan_normalizer_proposals,
)
from tmp.ingestion.artifacts.openapi_graphql import parse_graphql_sdl, parse_openapi_spec
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.ingestion.artifacts.plantuml import parse_plantuml_diagram
from tmp.ingestion.artifacts.stage import (
    execute_extract_documents_stage,
    execute_normalize_model_stage,
    execute_parse_artifacts_stage,
    parse_artifact_bytes,
    persist_artifact_parse_results,
)
from tmp.ingestion.artifacts.structurizr import parse_structurizr_dsl
from tmp.ingestion.artifacts.visio import parse_visio_bytes
from tmp.ingestion.artifacts.vision import (
    extract_vision_diagram_blocks,
    is_vision_image_filename,
    run_vision_diagram_extraction,
)

__all__ = [
    "ArtifactEvidenceSpec",
    "ArtifactFormat",
    "ArtifactParseResult",
    "DocumentExtractionResult",
    "DocumentPassage",
    "MvmCheckResult",
    "NormalizerPlan",
    "ParsedArtifactEdge",
    "ParsedArtifactFact",
    "ParsedArtifactNode",
    "ProposedAssumptionSpec",
    "ProposedBoundarySpec",
    "ProposedContainmentSpec",
    "UnresolvedArtifactShape",
    "detect_artifact_format",
    "evaluate_mvm",
    "execute_extract_documents_stage",
    "execute_normalize_model_stage",
    "execute_parse_artifacts_stage",
    "extract_document_passages",
    "extract_vision_diagram_blocks",
    "is_vision_image_filename",
    "parse_artifact_bytes",
    "parse_drawio_xml",
    "parse_graphql_sdl",
    "parse_lucidchart_bytes",
    "parse_mermaid_diagram",
    "parse_openapi_spec",
    "parse_otm_document",
    "parse_plantuml_diagram",
    "parse_structurizr_dsl",
    "parse_visio_bytes",
    "persist_artifact_parse_results",
    "persist_normalizer_and_mvm",
    "plan_normalizer_proposals",
    "run_document_extraction",
    "run_vision_diagram_extraction",
]

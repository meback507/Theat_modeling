"""IT Estate threat modeling domain pack (Phase 4, FR-IT-1..FR-IT-8)."""

from tmp.estate.catalog import (
    ESTATE_EDGE_TYPES,
    ESTATE_NODE_TYPES,
    OPAQUE_APP_DISCLAIMER,
    PROVENANCE_ORIGINS,
    CrownJewelSpec,
    EstateOriginConflict,
    EstateProvenanceFact,
    EstateScope,
    annotate_estate_fact,
    build_opaque_application_asset,
    detect_design_vs_observed_conflicts,
    normalize_estate_edge_type,
    normalize_estate_node_type,
    validate_estate_fact_subject_depth,
)
from tmp.estate.service import (
    EstateCatalogDTO,
    EstateProjectDTO,
    EstateProjectListDTO,
    EstateService,
)

__all__ = [
    "ESTATE_EDGE_TYPES",
    "ESTATE_NODE_TYPES",
    "OPAQUE_APP_DISCLAIMER",
    "PROVENANCE_ORIGINS",
    "CrownJewelSpec",
    "EstateCatalogDTO",
    "EstateOriginConflict",
    "EstateProjectDTO",
    "EstateProjectListDTO",
    "EstateProvenanceFact",
    "EstateScope",
    "EstateService",
    "annotate_estate_fact",
    "build_opaque_application_asset",
    "detect_design_vs_observed_conflicts",
    "normalize_estate_edge_type",
    "normalize_estate_node_type",
    "validate_estate_fact_subject_depth",
]

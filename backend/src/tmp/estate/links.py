"""Read-only linkage between application profiles and IT Estate nodes (FR-E-4)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from pydantic import BaseModel, ConfigDict, Field

from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.estate.paths import EstateGraphNode, RankedAttackPath

ESTATE_APP_LINK_KEY_PREFIX = "estate_app_link:"


class EstateAppLinkRecord(BaseModel):
    """Persisted tenant setting payload binding an app project to an IT Estate node."""

    model_config = ConfigDict(frozen=True)

    linked: bool = True
    app_project_id: uuid.UUID
    estate_project_id: uuid.UUID
    estate_node_key: str


class EstateAppLinkView(BaseModel):
    """Resolved read-only inherited IT Estate exposure & attack-path view for an application."""

    model_config = ConfigDict(frozen=True)

    linked: bool
    app_project_id: uuid.UUID | None = None
    estate_project_id: uuid.UUID | None = None
    estate_project_name: str | None = None
    estate_node_key: str | None = None
    inherited_exposure: str | None = None
    inherited_path_count: int = 0
    inherited_threats: list[RankedAttackPath] = Field(default_factory=list)
    controls_gaps: list[str] = Field(default_factory=list)
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


def resolve_estate_link_inheritance(
    *,
    estate_project_id: uuid.UUID,
    estate_project_name: str,
    estate_node: EstateGraphNode,
    ranked_paths: Sequence[RankedAttackPath],
    coverage_gaps: Sequence[str] = (),
    app_project_id: uuid.UUID | None = None,
) -> EstateAppLinkView:
    """Compute read-only inherited estate attack paths & exposure for a linked node (FR-E-4)."""
    target_key = estate_node.stable_key
    matching_paths = [p for p in ranked_paths if target_key in p.path_keys]
    exposure_raw = estate_node.attrs.get("exposure")
    if not exposure_raw:
        if any(
            p.entry_key.startswith("firewall:") or "internet" in p.entry_key.lower()
            for p in matching_paths
        ):
            exposure_raw = "internet"
    inherited_exposure = str(exposure_raw) if exposure_raw else None

    return EstateAppLinkView(
        linked=True,
        app_project_id=app_project_id,
        estate_project_id=estate_project_id,
        estate_project_name=estate_project_name,
        estate_node_key=target_key,
        inherited_exposure=inherited_exposure,
        inherited_path_count=len(matching_paths),
        inherited_threats=list(matching_paths),
        controls_gaps=list(coverage_gaps),
        opaque_app_notice=OPAQUE_APP_DISCLAIMER,
    )

"""Aggregated exports of canonical model and platform repositories.

Requirements: FR-A-6, FR-M-1.
"""

from __future__ import annotations

from tmp.core.model.repos_identity import PlatformRepository, TenantRepository, UserRepository
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository

__all__ = [
    "ModelVersionRepository",
    "PlatformRepository",
    "ProjectRepository",
    "RunRepository",
    "TenantRepository",
    "ThreatRepository",
    "UserRepository",
]

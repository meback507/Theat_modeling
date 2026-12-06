"""API Pydantic schemas for KB, Rule Packs, KB Import Diff, and Draft Rules (`08-API-SPEC.md` §8).

Requirements: FR-K-1, FR-K-2, FR-K-4, FR-K-5, FR-C-14.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, Field

from tmp.core.kb.importer import KBImportBundleInput


class KBSourceResponse(BaseModel):
    id: str
    name: str | None = None
    version: str | None = None
    license: str | None = None
    imported_at: dt.datetime | None = None
    item_count: int = 0


class KBSourceListResponse(BaseModel):
    items: list[KBSourceResponse] = Field(default_factory=list)


class KBItemResponse(BaseModel):
    source_id: str
    code: str
    title: str | None = None
    body: dict[str, Any] = Field(default_factory=dict)


class KBItemListResponse(BaseModel):
    items: list[KBItemResponse] = Field(default_factory=list)


class RulePackResponse(BaseModel):
    id: str
    version: str
    manifest_hash: str | None = None
    enabled: bool = True
    rule_count: int = 0


class RulePackListResponse(BaseModel):
    items: list[RulePackResponse] = Field(default_factory=list)


class SignedRulePackManifestResponse(BaseModel):
    algorithm: str
    signer_id: str
    combined_hash: str
    signature: str
    packs: list[RulePackResponse] = Field(default_factory=list)


class RulePackPinRequest(BaseModel):
    pinned_combined_hash: str | None = Field(default=None, max_length=128)
    pinned_packs: dict[str, str] = Field(default_factory=dict)


class RulePackPinResponse(BaseModel):
    project_id: uuid.UUID
    pinned_combined_hash: str | None = None
    pinned_packs: dict[str, str] = Field(default_factory=dict)


class KBImportRequest(BaseModel):
    """Admin KB version update / dry-run diff request (`FR-K-5`)."""

    bundles: list[KBImportBundleInput] = Field(min_length=1)
    dry_run: bool = True
    replace_source: bool = True


class KBSourceDiffResponse(BaseModel):
    source_id: str
    previous_version: str | None = None
    incoming_version: str
    source_changed: bool = False
    items_added: list[str] = Field(default_factory=list)
    items_updated: list[str] = Field(default_factory=list)
    items_removed: list[str] = Field(default_factory=list)
    items_unchanged_count: int = 0
    mappings_added_count: int = 0
    mappings_removed_count: int = 0
    mappings_unchanged_count: int = 0


class KBImportResponse(BaseModel):
    dry_run: bool
    applied: bool
    revision_id: uuid.UUID | None = None
    diffs: list[KBSourceDiffResponse] = Field(default_factory=list)


class KBRollbackRequest(BaseModel):
    revision_id: uuid.UUID


class DraftRuleProposeRequest(BaseModel):
    project_id: uuid.UUID | None = None
    fact_key: str = Field(min_length=1, max_length=200)
    evidence_excerpt: str = Field(min_length=1, max_length=4000)
    evidence_ref: str = Field(min_length=1, max_length=300)


class DraftRuleTestRequest(BaseModel):
    rule_yaml: str | None = None
    positive_cases: list[dict[str, Any]] | None = None
    negative_cases: list[dict[str, Any]] | None = None


class DraftRuleReviewRequest(BaseModel):
    approve: bool
    reason: str | None = None


class DraftRuleResponse(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID | None = None
    rule_id: str
    pack: str
    title: str
    rule_yaml: str
    positive_cases: list[dict[str, Any]] = Field(default_factory=list)
    negative_cases: list[dict[str, Any]] = Field(default_factory=list)
    rationale: str = ""
    source_fact_key: str | None = None
    evidence_refs: list[dict[str, Any]] = Field(default_factory=list)
    status: str
    tests_passed: bool = False
    test_results: dict[str, Any] = Field(default_factory=dict)
    proposed_by: uuid.UUID | None = None
    approved_by: uuid.UUID | None = None
    approved_at: dt.datetime | None = None
    rejected_reason: str | None = None
    created_at: dt.datetime


class DraftRuleListResponse(BaseModel):
    items: list[DraftRuleResponse] = Field(default_factory=list)

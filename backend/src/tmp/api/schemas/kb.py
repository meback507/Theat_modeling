"""API Pydantic schemas for Knowledge Base and Rule Packs endpoints (`08-API-SPEC.md` §8).

Requirements: FR-K-1, FR-K-2, FR-K-4.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from pydantic import BaseModel, Field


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

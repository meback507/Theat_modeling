"""Repository for LLM gateway call accounting (`llm_calls`).

Requirements: FR-L-7, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.llm.orm import LLMCallORM


class LLMCallRepository:
    """Tenant-isolated repository for LLM call records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def record_call(
        self,
        *,
        prompt_id: str,
        prompt_version: str,
        model: str,
        run_id: uuid.UUID | None = None,
        stage: str | None = None,
        job_class: str | None = None,
        tokens_in: int | None = None,
        tokens_out: int | None = None,
        cost_usd: Decimal | None = None,
        cache_hit: bool | None = None,
        validation: str | None = None,
        redactions: dict[str, Any] | None = None,
        latency_ms: int | None = None,
    ) -> LLMCallORM:
        tid = require_tenant_id(self._session)
        row = LLMCallORM(
            id=uuid7(),
            tenant_id=tid,
            run_id=run_id,
            stage=stage,
            prompt_id=prompt_id,
            prompt_version=prompt_version,
            model=model,
            job_class=job_class,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost_usd,
            cache_hit=cache_hit,
            validation=validation,
            redactions=redactions,
            latency_ms=latency_ms,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_call(self, call_id: uuid.UUID) -> LLMCallORM | None:
        return self._session.scalar(select(LLMCallORM).where(LLMCallORM.id == call_id))

    def list_by_run(self, run_id: uuid.UUID) -> list[LLMCallORM]:
        return list(
            self._session.scalars(select(LLMCallORM).where(LLMCallORM.run_id == run_id)).all()
        )

    def count_older_than(self, cutoff: dt.datetime) -> int:
        """Count tenant-scoped LLM call log rows strictly older than cutoff (FR-S-2)."""
        _ = require_tenant_id(self._session)
        return int(
            self._session.scalar(
                select(func.count()).select_from(LLMCallORM).where(LLMCallORM.created_at < cutoff)
            )
            or 0
        )

    def delete_older_than(self, cutoff: dt.datetime) -> int:
        """Delete tenant-scoped LLM call log rows strictly older than cutoff (FR-S-2)."""
        _ = require_tenant_id(self._session)
        stmt = delete(LLMCallORM).where(LLMCallORM.created_at < cutoff)
        result = self._session.execute(stmt)
        self._session.flush()
        rowcount = getattr(result, "rowcount", 0)
        return int(rowcount or 0)

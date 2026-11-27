"""Repositories for projects, inputs, runs, and run stages aggregates.

Requirements: FR-A-6, FR-P-1, FR-P-3, NFR-6.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import RunStatus
from tmp.core.model.orm import InputORM, ProjectORM, RunInputORM, RunORM, RunStageORM


class ProjectRepository:
    """Repository for projects and content-addressed inputs."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_project(
        self,
        *,
        kind: str,
        name: str,
        purpose: str | None = None,
        scope: dict[str, Any] | None = None,
        created_by: uuid.UUID | None = None,
    ) -> ProjectORM:
        tid = require_tenant_id(self._session)
        project = ProjectORM(
            id=uuid7(),
            tenant_id=tid,
            kind=kind,
            name=name,
            purpose=purpose,
            scope=scope or {},
            created_by=created_by,
        )
        self._session.add(project)
        self._session.flush()
        return project

    def get_project(self, project_id: uuid.UUID) -> ProjectORM | None:
        return self._session.scalar(select(ProjectORM).where(ProjectORM.id == project_id))

    def list_projects(self) -> list[ProjectORM]:
        return list(self._session.scalars(select(ProjectORM)).all())

    def create_input(
        self,
        *,
        project_id: uuid.UUID,
        kind: str,
        approach: str | None,
        sha256: str,
        size_bytes: int | None,
        storage_uri: str,
        meta: dict[str, Any] | None = None,
        created_by: uuid.UUID | None = None,
    ) -> InputORM:
        tid = require_tenant_id(self._session)
        row = InputORM(
            id=uuid7(),
            tenant_id=tid,
            project_id=project_id,
            kind=kind,
            approach=approach,
            sha256=sha256,
            size_bytes=size_bytes,
            storage_uri=storage_uri,
            meta=meta or {},
            created_by=created_by,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_input(self, input_id: uuid.UUID) -> InputORM | None:
        return self._session.scalar(select(InputORM).where(InputORM.id == input_id))


class RunRepository:
    """Repository for pipeline runs, input links, and idempotent stage records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_run(
        self,
        *,
        project_id: uuid.UUID,
        approach: str,
        status: RunStatus = RunStatus.CREATED,
        config: dict[str, Any] | None = None,
        created_by: uuid.UUID | None = None,
    ) -> RunORM:
        tid = require_tenant_id(self._session)
        run = RunORM(
            id=uuid7(),
            tenant_id=tid,
            project_id=project_id,
            approach=approach,
            status=status,
            config=config or {},
            created_by=created_by,
        )
        self._session.add(run)
        self._session.flush()
        return run

    def get_run(self, run_id: uuid.UUID) -> RunORM | None:
        return self._session.scalar(select(RunORM).where(RunORM.id == run_id))

    def attach_input(self, *, run_id: uuid.UUID, input_id: uuid.UUID) -> RunInputORM:
        tid = require_tenant_id(self._session)
        link = RunInputORM(tenant_id=tid, run_id=run_id, input_id=input_id)
        self._session.add(link)
        self._session.flush()
        return link

    def create_stage(
        self,
        *,
        run_id: uuid.UUID,
        stage: str,
        status: str,
        input_hash: str | None = None,
    ) -> RunStageORM:
        tid = require_tenant_id(self._session)
        row = RunStageORM(
            id=uuid7(),
            tenant_id=tid,
            run_id=run_id,
            stage=stage,
            status=status,
            input_hash=input_hash,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_stages(self, run_id: uuid.UUID) -> list[RunStageORM]:
        stmt = select(RunStageORM).where(RunStageORM.run_id == run_id)
        return list(self._session.scalars(stmt).all())

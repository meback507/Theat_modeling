"""Dispatcher implementations bridging RunService to Celery workers or in-process tests.

Requirements: NFR-6.
"""

from __future__ import annotations

import uuid

from tmp.core.model.run_service import RunService, StageHandler
from tmp.workers.tasks import execute_run_task, execute_stage_task


class CeleryRunDispatcher:
    """Async Celery queue dispatcher with task revocation tracking."""

    def __init__(self) -> None:
        self._active_task_ids: dict[uuid.UUID, str] = {}

    def enqueue_run(
        self, *, tenant_id: uuid.UUID, run_id: uuid.UUID, post_gate: bool = False
    ) -> None:
        if post_gate:
            async_res = execute_run_task.delay(str(tenant_id), str(run_id), post_gate=True)
        else:
            async_res = execute_run_task.delay(str(tenant_id), str(run_id))
        if async_res.id:
            self._active_task_ids[run_id] = str(async_res.id)

    def enqueue_stage(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        stage: str,
        input_hash: str,
    ) -> None:
        async_res = execute_stage_task.delay(str(tenant_id), str(run_id), stage, input_hash)
        if async_res.id:
            self._active_task_ids[run_id] = str(async_res.id)

    def revoke_run(self, *, run_id: uuid.UUID) -> None:
        task_id = self._active_task_ids.pop(run_id, None)
        if task_id:
            execute_run_task.app.control.revoke(task_id, terminate=False)


class InProcessStageDispatcher:
    """Deterministic dispatcher for offline unit/integration tests."""

    def __init__(
        self,
        *,
        auto_run: bool = True,
        run_service: RunService | None = None,
        handler: StageHandler | None = None,
    ) -> None:
        self._auto_run = auto_run
        self._run_service = run_service
        self._handler = handler
        self.enqueued_runs: list[uuid.UUID] = []
        self.revoked_runs: list[uuid.UUID] = []

    def enqueue_run(
        self, *, tenant_id: uuid.UUID, run_id: uuid.UUID, post_gate: bool = False
    ) -> None:
        self.enqueued_runs.append(run_id)
        if self._auto_run and self._run_service is not None:
            if post_gate:
                self._run_service.resume_post_gate(
                    tenant_id=tenant_id,
                    run_id=run_id,
                    handler=self._handler,
                )
            else:
                self._run_service.resume_pre_gate(
                    tenant_id=tenant_id,
                    run_id=run_id,
                    handler=self._handler,
                )

    def enqueue_stage(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        stage: str,
        input_hash: str,
    ) -> None:
        _ = input_hash
        self.enqueued_runs.append(run_id)
        if self._auto_run and self._run_service is not None:
            self._run_service.execute_stage(
                tenant_id=tenant_id,
                run_id=run_id,
                stage=stage,
                handler=self._handler,
            )

    def revoke_run(self, *, run_id: uuid.UUID) -> None:
        self.revoked_runs.append(run_id)

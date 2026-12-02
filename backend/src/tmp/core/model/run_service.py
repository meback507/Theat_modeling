"""Run orchestration state machine, idempotent stage execution, budgets, and SSE snapshots.

Zero orchestrator state lives in memory: all run and stage progress is persisted in PostgreSQL
under tenant RLS (`02-ARCHITECTURE.md` section 4, `NFR-6`, `FR-L-6`).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Any, Protocol

from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import (
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    ValidationError,
)
from tmp.core.common.ids import uuid7
from tmp.core.model.completeness_policy import evaluate_input_requirements
from tmp.core.model.enums import RunStatus
from tmp.core.model.hashing import canonical_json
from tmp.core.model.notifications import (
    NoopWebhookDispatcher,
    WebhookDispatcher,
    emit_notification_in_session,
)
from tmp.core.model.orm import (
    GateItemORM,
    InputORM,
    ModelVersionORM,
    RunORM,
    RunStageORM,
)
from tmp.core.model.repos_project import ProjectRepository, RunRepository


class StageExecutionOutcome(StrEnum):
    """Outcome returned by a single deterministic or LLM stage execution."""

    COMPLETED = "completed"
    BLOCKED_LLM = "blocked_llm"
    FAILED = "failed"
    SKIPPED = "skipped"


class StageExecutionResult(BaseModel):
    """Result payload reported by a stage handler and aggregated onto runs/run_stages."""

    outcome: StageExecutionOutcome = StageExecutionOutcome.COMPLETED
    counts: dict[str, int] = Field(default_factory=dict)
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    warnings: list[str] = Field(default_factory=list)
    result_version_id: uuid.UUID | None = None
    error_code: str | None = None
    error_message: str | None = None


StageHandler = Callable[[str, str], StageExecutionResult]
StageHandlerFactory = Callable[[uuid.UUID, uuid.UUID], StageHandler]


class RunDispatcher(Protocol):
    """Queue dispatcher interface isolating Celery/Redis transport from core/model."""

    def enqueue_run(
        self, *, tenant_id: uuid.UUID, run_id: uuid.UUID, post_gate: bool = False
    ) -> None:
        """Queue asynchronous execution of pre-gate or post-gate stages for a run."""

    def enqueue_stage(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        stage: str,
        input_hash: str,
    ) -> None:
        """Queue execution or retry of a single stage."""

    def revoke_run(self, *, run_id: uuid.UUID) -> None:
        """Best-effort revoke queued tasks for a cancelled run."""


@dataclass(frozen=True)
class StageSpec:
    """Declarative stage definition within a modeling approach pipeline."""

    name: str
    run_phase: RunStatus
    post_gate: bool = False
    llm_dependent: bool = False


PIPELINE_STAGES: dict[str, tuple[StageSpec, ...]] = {
    "code": (
        StageSpec("acquire", RunStatus.INGESTING, False, False),
        StageSpec("inventory", RunStatus.INGESTING, False, False),
        StageSpec("adapters", RunStatus.INGESTING, False, False),
        StageSpec("security_facts", RunStatus.INGESTING, False, False),
        StageSpec("deployment_artifacts", RunStatus.INGESTING, False, False),
        StageSpec("gap_fill", RunStatus.INGESTING, False, True),
        StageSpec("assemble", RunStatus.MODELING, False, False),
        StageSpec("gap_questions", RunStatus.MODELING, False, True),
        StageSpec("threat_generation", RunStatus.THREAT_GENERATION, True, True),
        StageSpec("verification", RunStatus.VERIFYING, True, True),
        StageSpec("scoring", RunStatus.SCORING, True, False),
    ),
    "artifact": (
        StageSpec("parse_artifacts", RunStatus.INGESTING, False, False),
        StageSpec("extract_documents", RunStatus.INGESTING, False, True),
        StageSpec("normalize_model", RunStatus.MODELING, False, False),
        StageSpec("gap_questions", RunStatus.MODELING, False, True),
        StageSpec("threat_generation", RunStatus.THREAT_GENERATION, True, True),
        StageSpec("verification", RunStatus.VERIFYING, True, True),
        StageSpec("scoring", RunStatus.SCORING, True, False),
    ),
    "shared": (
        StageSpec("acquire", RunStatus.INGESTING, False, False),
        StageSpec("parse_artifacts", RunStatus.INGESTING, False, False),
        StageSpec("assemble", RunStatus.MODELING, False, False),
        StageSpec("gap_questions", RunStatus.MODELING, False, True),
        StageSpec("threat_generation", RunStatus.THREAT_GENERATION, True, True),
        StageSpec("verification", RunStatus.VERIFYING, True, True),
        StageSpec("scoring", RunStatus.SCORING, True, False),
    ),
}

_TERMINAL_FAILURE_STATUSES = {
    RunStatus.FAILED,
    RunStatus.CANCELLED,
    RunStatus.BUDGET_EXCEEDED,
}

_ALLOWED_TRANSITIONS: dict[RunStatus, set[RunStatus]] = {
    RunStatus.CREATED: {RunStatus.QUEUED, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.QUEUED: {
        RunStatus.INGESTING,
        RunStatus.THREAT_GENERATION,
        *_TERMINAL_FAILURE_STATUSES,
    },
    RunStatus.INGESTING: {RunStatus.INGESTING, RunStatus.MODELING, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.MODELING: {RunStatus.MODELING, RunStatus.AWAITING_GATE, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.AWAITING_GATE: {RunStatus.THREAT_GENERATION, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.THREAT_GENERATION: {
        RunStatus.THREAT_GENERATION,
        RunStatus.VERIFYING,
        *_TERMINAL_FAILURE_STATUSES,
    },
    RunStatus.VERIFYING: {RunStatus.VERIFYING, RunStatus.SCORING, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.SCORING: {RunStatus.SCORING, RunStatus.COMPLETED, *_TERMINAL_FAILURE_STATUSES},
    RunStatus.FAILED: {
        RunStatus.QUEUED,
        RunStatus.INGESTING,
        RunStatus.MODELING,
        RunStatus.THREAT_GENERATION,
        RunStatus.VERIFYING,
        RunStatus.SCORING,
        RunStatus.CANCELLED,
    },
    RunStatus.BUDGET_EXCEEDED: {
        RunStatus.QUEUED,
        RunStatus.INGESTING,
        RunStatus.MODELING,
        RunStatus.THREAT_GENERATION,
        RunStatus.VERIFYING,
        RunStatus.SCORING,
        RunStatus.CANCELLED,
    },
    RunStatus.CANCELLED: set(),
    RunStatus.COMPLETED: set(),
}


def stages_for_approach(approach: str) -> tuple[str, ...]:
    """Return ordered stage names for the given modeling approach."""
    specs = PIPELINE_STAGES.get(approach)
    if specs is None:
        raise ValidationError(f"Unsupported run approach '{approach}'")
    return tuple(s.name for s in specs)


def assert_valid_run_transition(current: RunStatus, target: RunStatus) -> None:
    """Validate run state transition per 02-ARCHITECTURE.md section 4."""
    allowed = _ALLOWED_TRANSITIONS.get(current, set())
    if target not in allowed:
        raise ConflictError(f"Illegal run transition from '{current.value}' to '{target.value}'")


class RunStageDTO(BaseModel):
    """Serialized stage telemetry record."""

    id: uuid.UUID
    run_id: uuid.UUID
    stage: str
    status: str
    input_hash: str | None
    started_at: dt.datetime | None
    ended_at: dt.datetime | None
    counts: dict[str, Any]
    tokens_in: int
    tokens_out: int
    cost_usd: float
    warnings: list[Any]


class RunDTO(BaseModel):
    """Serialized run state and stage breakdown."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    project_id: uuid.UUID
    approach: str
    status: RunStatus
    config: dict[str, Any]
    baseline_version_id: uuid.UUID | None
    result_version_id: uuid.UUID | None
    tokens_in: int
    tokens_out: int
    cost_usd: float
    error: dict[str, Any] | None
    created_by: uuid.UUID | None
    created_at: dt.datetime
    finished_at: dt.datetime | None
    stages: list[RunStageDTO] = Field(default_factory=list)
    counts_summary: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class RunListDTO(BaseModel):
    """Cursor-paginated list of runs."""

    items: list[RunDTO]
    next_cursor: str | None = None
    total: int


class CoverageReportDTO(BaseModel):
    """Extraction tier coverage breakdown for a run (FR-C-11)."""

    run_id: uuid.UUID
    version_id: uuid.UUID | None
    adapter_pct: float
    generic_pct: float
    llm_pct: float
    unresolved_pct: float
    total_entry_points: int
    raw: dict[str, Any] = Field(default_factory=dict)


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        offset = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError("Invalid pagination cursor") from exc
    if offset < 0:
        raise ValidationError("Invalid pagination cursor")
    return offset


def _default_stage_handler(stage: str, _input_hash: str) -> StageExecutionResult:
    """Default no-op skeleton handler until ingestion/engine modules plug in (Steps 8-18)."""
    _ = stage
    return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)


class RunService:
    """Database-backed run orchestrator enforcing idempotency, budgets, and crash recovery."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings,
        dispatcher: RunDispatcher | None = None,
        stage_handler_factory: StageHandlerFactory | None = None,
        webhook_dispatcher: WebhookDispatcher | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._dispatcher = dispatcher
        self._stage_handler_factory = stage_handler_factory
        self._webhook_dispatcher: WebhookDispatcher = webhook_dispatcher or NoopWebhookDispatcher()

    def set_dispatcher(self, dispatcher: RunDispatcher | None) -> None:
        """Replace async task dispatcher (primarily for worker tests)."""
        self._dispatcher = dispatcher

    def get_dispatcher(self) -> RunDispatcher | None:
        """Return currently configured async task dispatcher."""
        return self._dispatcher

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    @staticmethod
    def _to_stage_dto(row: RunStageORM) -> RunStageDTO:
        return RunStageDTO(
            id=row.id,
            run_id=row.run_id,
            stage=row.stage,
            status=row.status,
            input_hash=row.input_hash,
            started_at=row.started_at,
            ended_at=row.ended_at,
            counts=dict(row.counts),
            tokens_in=int(row.tokens_in),
            tokens_out=int(row.tokens_out),
            cost_usd=float(row.cost_usd),
            warnings=list(row.warnings),
        )

    @classmethod
    def _to_run_dto(cls, row: RunORM, stage_rows: list[RunStageORM]) -> RunDTO:
        counts_summary: dict[str, int] = {}
        warnings: list[str] = []
        stages = [cls._to_stage_dto(s) for s in stage_rows]
        for st in stages:
            for k, v in st.counts.items():
                if isinstance(v, int | float):
                    counts_summary[k] = counts_summary.get(k, 0) + int(v)
            for w in st.warnings:
                warnings.append(str(w))

        return RunDTO(
            id=row.id,
            tenant_id=row.tenant_id,
            project_id=row.project_id,
            approach=row.approach,
            status=row.status,
            config=dict(row.config),
            baseline_version_id=row.baseline_version_id,
            result_version_id=row.result_version_id,
            tokens_in=int(row.tokens_in),
            tokens_out=int(row.tokens_out),
            cost_usd=float(row.cost_usd),
            error=dict(row.error) if row.error is not None else None,
            created_by=row.created_by,
            created_at=row.created_at,
            finished_at=row.finished_at,
            stages=stages,
            counts_summary=counts_summary,
            warnings=warnings,
        )

    def _stage_specs_map(self, approach: str) -> dict[str, StageSpec]:
        specs = PIPELINE_STAGES.get(approach)
        if specs is None:
            raise ValidationError(f"Unsupported run approach '{approach}'")
        return {s.name: s for s in specs}

    @staticmethod
    def compute_stage_input_hash(
        *,
        run_id: uuid.UUID,
        stage: str,
        input_hashes: list[str],
        baseline_version_id: uuid.UUID | None,
        config: dict[str, Any],
    ) -> str:
        payload = {
            "run_id": str(run_id),
            "stage": stage,
            "input_hashes": sorted(input_hashes),
            "baseline_version_id": str(baseline_version_id) if baseline_version_id else None,
            "config": config,
        }
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()

    def _resolve_budgets(self, run_config: dict[str, Any]) -> tuple[int, float]:
        budgets_cfg = run_config.get("budgets", {})
        if not isinstance(budgets_cfg, dict):
            budgets_cfg = {}
        token_limit = int(
            budgets_cfg.get("run_token_budget", self._settings.budgets.run_token_budget)
        )
        cost_limit = float(
            budgets_cfg.get("run_cost_budget_usd", self._settings.budgets.run_cost_budget_usd)
        )
        return max(1, token_limit), max(0.0001, cost_limit)

    def start_run(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        approach: str | None = None,
        input_ids: list[uuid.UUID] | None = None,
        config: dict[str, Any] | None = None,
        baseline_version_id: uuid.UUID | None = None,
        idempotency_key: str | None = None,
        actor_user_id: uuid.UUID | None = None,
    ) -> RunDTO:
        """Create a queued run after enforcing mandatory inputs and idempotency (FR-P-2, NFR-6)."""
        norm_idem = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        dispatched_id: uuid.UUID | None = None

        with tenant_session(self._require_factory(), tenant_id) as session:
            project = ProjectRepository(session).get_project(project_id)
            if project is None:
                raise NotFoundError(f"Project {project_id} was not found")

            effective_approach = approach or str(project.scope.get("approach", "code"))
            if effective_approach not in PIPELINE_STAGES:
                raise ValidationError(f"Unsupported run approach '{effective_approach}'")

            if norm_idem is not None:
                existing = session.scalar(
                    select(RunORM).where(
                        RunORM.project_id == project_id,
                        RunORM.idempotency_key == norm_idem,
                    )
                )
                if existing is not None:
                    stages = RunRepository(session).list_stages(existing.id)
                    return self._to_run_dto(existing, stages)

            if input_ids is not None:
                inputs = list(
                    session.scalars(
                        select(InputORM).where(
                            InputORM.project_id == project_id,
                            InputORM.id.in_(input_ids),
                        )
                    ).all()
                )
                if len(inputs) != len(set(input_ids)):
                    raise ValidationError("One or more input_ids do not belong to this project")
            else:
                inputs = list(
                    session.scalars(select(InputORM).where(InputORM.project_id == project_id)).all()
                )

            present_kinds: dict[str, list[uuid.UUID]] = {}
            for item in inputs:
                present_kinds.setdefault(item.kind, []).append(item.id)
            readiness = evaluate_input_requirements(
                approach=effective_approach,
                present_kinds=present_kinds,
                policy=self._settings.project_inputs,
            )
            if not readiness.ready_to_run:
                details = [
                    {"field": "inputs", "issue": f"missing_mandatory:{m.key}"}
                    for m in readiness.missing_mandatory
                ]
                raise ValidationError(
                    "Cannot start run: mandatory project inputs are missing",
                    details=details,
                )

            merged_config = dict(config or {})
            if "budgets" not in merged_config:
                merged_config["budgets"] = {
                    "run_token_budget": self._settings.budgets.run_token_budget,
                    "run_cost_budget_usd": self._settings.budgets.run_cost_budget_usd,
                }
            input_hashes = [i.sha256 for i in inputs]
            merged_config["input_hashes"] = sorted(input_hashes)

            resolved_baseline_id = baseline_version_id
            if resolved_baseline_id is not None:
                bver = session.scalar(
                    select(ModelVersionORM).where(ModelVersionORM.id == resolved_baseline_id)
                )
                if bver is None:
                    raise NotFoundError(f"Baseline version {resolved_baseline_id} was not found")
                if bver.project_id != project_id:
                    raise ValidationError("Baseline version does not belong to this project")
            elif not bool(merged_config.get("full_reanalysis", False)):
                resolved_baseline_id = session.scalar(
                    select(ModelVersionORM.id)
                    .where(
                        ModelVersionORM.project_id == project_id,
                        (ModelVersionORM.is_confirmed.is_(True))
                        | (ModelVersionORM.run_id.is_not(None)),
                    )
                    .order_by(ModelVersionORM.created_at.desc(), ModelVersionORM.id.desc())
                    .limit(1)
                )

            run = RunORM(
                id=uuid7(),
                tenant_id=tenant_id,
                project_id=project_id,
                approach=effective_approach,
                status=RunStatus.CREATED,
                config=merged_config,
                baseline_version_id=resolved_baseline_id,
                idempotency_key=norm_idem,
                created_by=actor_user_id,
            )
            session.add(run)
            session.flush()

            repo = RunRepository(session)
            for item in inputs:
                repo.attach_input(run_id=run.id, input_id=item.id)

            assert_valid_run_transition(run.status, RunStatus.QUEUED)
            run.status = RunStatus.QUEUED
            session.flush()
            dto = self._to_run_dto(run, [])
            dispatched_id = run.id
            session.commit()

        if self._dispatcher is not None and dispatched_id is not None:
            self._dispatcher.enqueue_run(tenant_id=tenant_id, run_id=dispatched_id)

        return dto

    def list_runs(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        limit: int = 50,
        cursor: str | None = None,
    ) -> RunListDTO:
        offset = _decode_cursor(cursor)
        clamped = max(1, min(200, limit))
        with tenant_session(self._require_factory(), tenant_id) as session:
            if ProjectRepository(session).get_project(project_id) is None:
                raise NotFoundError(f"Project {project_id} was not found")
            total = int(
                session.scalar(
                    select(func.count()).select_from(RunORM).where(RunORM.project_id == project_id)
                )
                or 0
            )
            rows = list(
                session.scalars(
                    select(RunORM)
                    .where(RunORM.project_id == project_id)
                    .order_by(RunORM.created_at.desc(), RunORM.id.desc())
                    .offset(offset)
                    .limit(clamped + 1)
                ).all()
            )
            has_more = len(rows) > clamped
            page = rows[:clamped]
            items = [self._to_run_dto(r, RunRepository(session).list_stages(r.id)) for r in page]
            next_cursor = _encode_cursor(offset + clamped) if has_more else None
            return RunListDTO(items=items, next_cursor=next_cursor, total=total)

    def get_run(self, *, tenant_id: uuid.UUID, run_id: uuid.UUID) -> RunDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = RunRepository(session).get_run(run_id)
            if row is None:
                raise NotFoundError(f"Run {run_id} was not found")
            stages = list(
                session.scalars(
                    select(RunStageORM)
                    .where(RunStageORM.run_id == run_id)
                    .order_by(RunStageORM.started_at.asc().nullslast(), RunStageORM.id.asc())
                ).all()
            )
            return self._to_run_dto(row, stages)

    def list_stages(self, *, tenant_id: uuid.UUID, run_id: uuid.UUID) -> list[RunStageDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            if RunRepository(session).get_run(run_id) is None:
                raise NotFoundError(f"Run {run_id} was not found")
            stages = list(
                session.scalars(
                    select(RunStageORM)
                    .where(RunStageORM.run_id == run_id)
                    .order_by(RunStageORM.started_at.asc().nullslast(), RunStageORM.id.asc())
                ).all()
            )
            return [self._to_stage_dto(s) for s in stages]

    def get_coverage_report(self, *, tenant_id: uuid.UUID, run_id: uuid.UUID) -> CoverageReportDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            run = RunRepository(session).get_run(run_id)
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")
            version_id = run.result_version_id or run.baseline_version_id
            raw: dict[str, Any] = {}
            if version_id is not None:
                ver = session.scalar(
                    select(ModelVersionORM).where(ModelVersionORM.id == version_id)
                )
                if ver is not None and ver.coverage_report:
                    raw = dict(ver.coverage_report)
            return CoverageReportDTO(
                run_id=run.id,
                version_id=version_id,
                adapter_pct=float(raw.get("adapter_pct", 0.0)),
                generic_pct=float(raw.get("generic_pct", 0.0)),
                llm_pct=float(raw.get("llm_pct", 0.0)),
                unresolved_pct=float(raw.get("unresolved_pct", 0.0)),
                total_entry_points=int(raw.get("total_entry_points", 0)),
                raw=raw,
            )

    def cancel_run(self, *, tenant_id: uuid.UUID, run_id: uuid.UUID) -> RunDTO:
        """Transition an active run to cancelled and ask dispatcher to revoke tasks."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            run = RunRepository(session).get_run(run_id)
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")
            assert_valid_run_transition(run.status, RunStatus.CANCELLED)
            run.status = RunStatus.CANCELLED
            run.finished_at = dt.datetime.now(dt.UTC)
            session.flush()
            stages = RunRepository(session).list_stages(run.id)
            dto = self._to_run_dto(run, stages)
            session.commit()

        if self._dispatcher is not None:
            self._dispatcher.revoke_run(run_id=run_id)
        return dto

    def retry_stage(self, *, tenant_id: uuid.UUID, run_id: uuid.UUID, stage: str) -> RunDTO:
        """Reset a stage to pending and re-queue the run from the last completed point (NFR-6)."""
        input_hash: str | None = None
        with tenant_session(self._require_factory(), tenant_id) as session:
            run = RunRepository(session).get_run(run_id)
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")
            spec_map = self._stage_specs_map(run.approach)
            if stage not in spec_map:
                raise ValidationError(
                    f"Stage '{stage}' does not belong to approach '{run.approach}'"
                )
            if run.status in {RunStatus.COMPLETED, RunStatus.CANCELLED}:
                raise ConflictError(f"Cannot retry stage on '{run.status.value}' run")

            input_hash = self.compute_stage_input_hash(
                run_id=run.id,
                stage=stage,
                input_hashes=list(run.config.get("input_hashes", [])),
                baseline_version_id=run.baseline_version_id,
                config=run.config,
            )
            stage_row = session.scalar(
                select(RunStageORM).where(
                    RunStageORM.run_id == run_id,
                    RunStageORM.stage == stage,
                    RunStageORM.input_hash == input_hash,
                )
            )
            if stage_row is not None:
                stage_row.status = "pending"
                stage_row.ended_at = None

            if run.status in {RunStatus.FAILED, RunStatus.BUDGET_EXCEEDED}:
                assert_valid_run_transition(run.status, RunStatus.QUEUED)
                run.status = RunStatus.QUEUED
                run.error = None
                run.finished_at = None

            session.flush()
            stages = RunRepository(session).list_stages(run.id)
            dto = self._to_run_dto(run, stages)
            session.commit()

        if self._dispatcher is not None and input_hash is not None:
            self._dispatcher.enqueue_stage(
                tenant_id=tenant_id,
                run_id=run_id,
                stage=stage,
                input_hash=input_hash,
            )
        return dto

    def execute_stage(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        stage: str,
        handler: StageHandler | None = None,
    ) -> RunStageDTO:
        """Execute one stage idempotently with DB row locking and budget checks (NFR-6, FR-L-6)."""
        active_handler = handler or (
            self._stage_handler_factory(tenant_id, run_id)
            if self._stage_handler_factory is not None
            else _default_stage_handler
        )

        # Phase 1 transaction: claim stage idempotently and verify budgets/status
        with tenant_session(self._require_factory(), tenant_id) as session:
            run = session.scalar(select(RunORM).where(RunORM.id == run_id).with_for_update())
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")

            spec_map = self._stage_specs_map(run.approach)
            spec = spec_map.get(stage)
            if spec is None:
                raise ValidationError(f"Unknown stage '{stage}' for approach '{run.approach}'")

            stage_input_hash = self.compute_stage_input_hash(
                run_id=run.id,
                stage=stage,
                input_hashes=list(run.config.get("input_hashes", [])),
                baseline_version_id=run.baseline_version_id,
                config=run.config,
            )
            session.execute(
                pg_insert(RunStageORM)
                .values(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    run_id=run.id,
                    stage=stage,
                    status="pending",
                    input_hash=stage_input_hash,
                )
                .on_conflict_do_nothing(constraint="uq_run_stages_idempotency")
            )
            stage_row = session.scalar(
                select(RunStageORM)
                .where(
                    RunStageORM.run_id == run.id,
                    RunStageORM.stage == stage,
                    RunStageORM.input_hash == stage_input_hash,
                )
                .with_for_update()
            )
            if stage_row is None:
                raise ConflictError("Failed to claim run_stage row")

            if run.status in {
                RunStatus.CANCELLED,
                RunStatus.COMPLETED,
                RunStatus.BUDGET_EXCEEDED,
            } or stage_row.status in {"completed", "blocked_llm", "skipped"}:
                return self._to_stage_dto(stage_row)

            token_limit, cost_limit = self._resolve_budgets(run.config)
            if (run.tokens_in + run.tokens_out) >= token_limit or float(run.cost_usd) >= cost_limit:
                assert_valid_run_transition(run.status, RunStatus.BUDGET_EXCEEDED)
                run.status = RunStatus.BUDGET_EXCEEDED
                run.error = {
                    "code": "budget_exceeded",
                    "stage": stage,
                    "message": "Run budget exhausted before starting stage",
                }
                run.finished_at = dt.datetime.now(dt.UTC)
                stage_row.status = "budget_exceeded"
                stage_row.warnings = [*stage_row.warnings, "budget_exceeded"]
                dto = self._to_stage_dto(stage_row)
                session.commit()
                return dto

            assert_valid_run_transition(run.status, spec.run_phase)
            run.status = spec.run_phase
            stage_row.status = "running"
            stage_row.started_at = stage_row.started_at or dt.datetime.now(dt.UTC)
            stage_id = stage_row.id
            session.commit()

        # Execute stage work outside DB transaction so external crash never corrupts prior stages
        try:
            exec_res = active_handler(stage, stage_input_hash)
        except ServiceUnavailableError as exc:
            with tenant_session(self._require_factory(), tenant_id) as session:
                stage_row = session.scalar(select(RunStageORM).where(RunStageORM.id == stage_id))
                if stage_row is None:
                    raise NotFoundError(f"RunStage {stage_id} disappeared") from exc
                stage_row.status = "blocked_llm"
                stage_row.ended_at = dt.datetime.now(dt.UTC)
                stage_row.warnings = [*stage_row.warnings, str(exc.message)]
                dto = self._to_stage_dto(stage_row)
                session.commit()
                return dto
        except Exception as exc:
            with tenant_session(self._require_factory(), tenant_id) as session:
                run = session.scalar(select(RunORM).where(RunORM.id == run_id))
                stage_row = session.scalar(select(RunStageORM).where(RunStageORM.id == stage_id))
                if stage_row is not None:
                    stage_row.status = "failed"
                    stage_row.ended_at = dt.datetime.now(dt.UTC)
                    stage_row.warnings = [*stage_row.warnings, f"failed:{type(exc).__name__}"]
                if run is not None and run.status not in {RunStatus.CANCELLED, RunStatus.COMPLETED}:
                    run.status = RunStatus.FAILED
                    run.error = {
                        "code": "stage_failed",
                        "stage": stage,
                        "message": f"Stage failed ({type(exc).__name__})",
                    }
                    run.finished_at = dt.datetime.now(dt.UTC)
                session.commit()
            raise

        # Phase 2 transaction: commit counts/tokens/cost and evaluate post-stage budgets
        with tenant_session(self._require_factory(), tenant_id) as session:
            run = session.scalar(select(RunORM).where(RunORM.id == run_id).with_for_update())
            stage_row = session.scalar(
                select(RunStageORM).where(RunStageORM.id == stage_id).with_for_update()
            )
            if run is None or stage_row is None:
                raise NotFoundError(f"Run {run_id} was not found")

            stage_row.counts = dict(exec_res.counts)
            stage_row.tokens_in = int(exec_res.tokens_in)
            stage_row.tokens_out = int(exec_res.tokens_out)
            stage_row.cost_usd = Decimal(f"{exec_res.cost_usd:.4f}")
            stage_row.warnings = [*stage_row.warnings, *exec_res.warnings]
            stage_row.ended_at = dt.datetime.now(dt.UTC)

            run.tokens_in = int(run.tokens_in) + int(exec_res.tokens_in)
            run.tokens_out = int(run.tokens_out) + int(exec_res.tokens_out)
            run.cost_usd = Decimal(run.cost_usd) + Decimal(f"{exec_res.cost_usd:.4f}")
            if exec_res.result_version_id is not None:
                run.result_version_id = exec_res.result_version_id

            token_limit, cost_limit = self._resolve_budgets(run.config)
            if (run.tokens_in + run.tokens_out) > token_limit or float(run.cost_usd) > cost_limit:
                stage_row.status = "budget_exceeded"
                if "budget_exceeded" not in stage_row.warnings:
                    stage_row.warnings = [*stage_row.warnings, "budget_exceeded"]
                assert_valid_run_transition(run.status, RunStatus.BUDGET_EXCEEDED)
                run.status = RunStatus.BUDGET_EXCEEDED
                run.error = {
                    "code": "budget_exceeded",
                    "stage": stage,
                    "message": "Configured token or cost budget exceeded",
                }
                run.finished_at = dt.datetime.now(dt.UTC)
            elif exec_res.outcome == StageExecutionOutcome.FAILED:
                stage_row.status = "failed"
                assert_valid_run_transition(run.status, RunStatus.FAILED)
                run.status = RunStatus.FAILED
                run.error = {
                    "code": exec_res.error_code or "stage_failed",
                    "stage": stage,
                    "message": exec_res.error_message or "Stage failed",
                }
                run.finished_at = dt.datetime.now(dt.UTC)
            else:
                stage_row.status = exec_res.outcome.value

            dto = self._to_stage_dto(stage_row)
            session.commit()
            return dto

    def resume_pre_gate(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        handler: StageHandler | None = None,
    ) -> RunDTO:
        """Execute remaining pre-gate stages up to awaiting_gate (NFR-6)."""
        initial = self.get_run(tenant_id=tenant_id, run_id=run_id)
        if initial.status in {
            RunStatus.CANCELLED,
            RunStatus.COMPLETED,
            RunStatus.AWAITING_GATE,
            RunStatus.BUDGET_EXCEEDED,
        }:
            return initial

        # Allow crash recovery when run was paused mid-stage in FAILED/INGESTING/MODELING/QUEUED
        if initial.status == RunStatus.FAILED:
            with tenant_session(self._require_factory(), tenant_id) as session:
                run = RunRepository(session).get_run(run_id)
                if run is not None:
                    assert_valid_run_transition(run.status, RunStatus.QUEUED)
                    run.status = RunStatus.QUEUED
                    run.error = None
                    run.finished_at = None
                    session.commit()

        pre_specs = [s for s in PIPELINE_STAGES[initial.approach] if not s.post_gate]
        for spec in pre_specs:
            cur = self.get_run(tenant_id=tenant_id, run_id=run_id)
            if cur.status in {RunStatus.CANCELLED, RunStatus.BUDGET_EXCEEDED, RunStatus.FAILED}:
                return cur
            self.execute_stage(
                tenant_id=tenant_id,
                run_id=run_id,
                stage=spec.name,
                handler=handler,
            )

        with tenant_session(self._require_factory(), tenant_id) as session:
            run = RunRepository(session).get_run(run_id)
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")
            if run.status not in {
                RunStatus.CANCELLED,
                RunStatus.BUDGET_EXCEEDED,
                RunStatus.FAILED,
                RunStatus.AWAITING_GATE,
                RunStatus.COMPLETED,
            }:
                assert_valid_run_transition(run.status, RunStatus.AWAITING_GATE)
                run.status = RunStatus.AWAITING_GATE
                session.flush()
                if run.result_version_id is not None:
                    open_gates = int(
                        session.scalar(
                            select(func.count())
                            .select_from(GateItemORM)
                            .where(
                                GateItemORM.version_id == run.result_version_id,
                                GateItemORM.state == "open",
                            )
                        )
                        or 0
                    )
                    if open_gates > 0:
                        emit_notification_in_session(
                            session,
                            event_type="gate.opened",
                            title="Confirmation gate opened",
                            body=f"Run {run.id} awaits gate review ({open_gates} open items).",
                            project_id=run.project_id,
                            user_id=run.created_by,
                            target_kind="run",
                            target_id=run.id,
                            payload={
                                "run_id": str(run.id),
                                "version_id": str(run.result_version_id),
                                "status": RunStatus.AWAITING_GATE.value,
                                "counts": {"open_gate_items": open_gates},
                            },
                            dispatcher=self._webhook_dispatcher,
                        )
            stages = RunRepository(session).list_stages(run.id)
            dto = self._to_run_dto(run, stages)
            session.commit()
            return dto

    def resume_post_gate(
        self,
        *,
        tenant_id: uuid.UUID,
        run_id: uuid.UUID,
        handler: StageHandler | None = None,
    ) -> RunDTO:
        """Execute remaining post-gate stages after confirmation or skip gate."""
        initial = self.get_run(tenant_id=tenant_id, run_id=run_id)
        if initial.status in {RunStatus.CANCELLED, RunStatus.COMPLETED, RunStatus.BUDGET_EXCEEDED}:
            return initial

        post_specs = [s for s in PIPELINE_STAGES[initial.approach] if s.post_gate]
        for spec in post_specs:
            cur = self.get_run(tenant_id=tenant_id, run_id=run_id)
            if cur.status in {RunStatus.CANCELLED, RunStatus.BUDGET_EXCEEDED, RunStatus.FAILED}:
                return cur
            self.execute_stage(
                tenant_id=tenant_id,
                run_id=run_id,
                stage=spec.name,
                handler=handler,
            )

        with tenant_session(self._require_factory(), tenant_id) as session:
            run = RunRepository(session).get_run(run_id)
            if run is None:
                raise NotFoundError(f"Run {run_id} was not found")
            if run.status not in {
                RunStatus.CANCELLED,
                RunStatus.BUDGET_EXCEEDED,
                RunStatus.FAILED,
                RunStatus.COMPLETED,
            }:
                assert_valid_run_transition(run.status, RunStatus.COMPLETED)
                run.status = RunStatus.COMPLETED
                run.finished_at = dt.datetime.now(dt.UTC)
                session.flush()
                emit_notification_in_session(
                    session,
                    event_type="run.completed",
                    title="Analysis run completed",
                    body=f"Run {run.id} finished cleanly.",
                    project_id=run.project_id,
                    user_id=run.created_by,
                    target_kind="run",
                    target_id=run.id,
                    payload={
                        "run_id": str(run.id),
                        "version_id": str(run.result_version_id) if run.result_version_id else None,
                        "status": RunStatus.COMPLETED.value,
                    },
                    dispatcher=self._webhook_dispatcher,
                )
            stages = RunRepository(session).list_stages(run.id)
            dto = self._to_run_dto(run, stages)
            session.commit()
            return dto

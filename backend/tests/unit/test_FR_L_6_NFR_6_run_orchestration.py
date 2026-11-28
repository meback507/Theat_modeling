"""Step 7 unit tests: run state machine, pipeline stages, Celery worker config, OpenAPI routes.

Requirements: NFR-6, FR-L-6, NFR-12.
"""

from __future__ import annotations

import datetime as dt
import uuid
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from tmp.core.common.config import load_settings
from tmp.core.common.exceptions import ConflictError, ServiceUnavailableError, ValidationError
from tmp.core.model.enums import RunStatus
from tmp.core.model.run_service import (
    PIPELINE_STAGES,
    RunDTO,
    RunService,
    RunStageDTO,
    StageExecutionOutcome,
    _decode_cursor,
    _default_stage_handler,
    _encode_cursor,
    assert_valid_run_transition,
    stages_for_approach,
)
from tmp.workers import dispatcher as dispatcher_mod
from tmp.workers import tasks as tasks_mod
from tmp.workers.celery_app import create_celery_app


def test_NFR_6_run_state_machine_transitions_and_stage_catalog() -> None:
    """NFR-6: State machine allows valid flow and blocks illegal post-terminal transitions."""
    assert_valid_run_transition(RunStatus.CREATED, RunStatus.QUEUED)
    assert_valid_run_transition(RunStatus.QUEUED, RunStatus.INGESTING)
    assert_valid_run_transition(RunStatus.INGESTING, RunStatus.MODELING)
    assert_valid_run_transition(RunStatus.MODELING, RunStatus.AWAITING_GATE)
    assert_valid_run_transition(RunStatus.AWAITING_GATE, RunStatus.THREAT_GENERATION)
    assert_valid_run_transition(RunStatus.THREAT_GENERATION, RunStatus.VERIFYING)
    assert_valid_run_transition(RunStatus.VERIFYING, RunStatus.SCORING)
    assert_valid_run_transition(RunStatus.SCORING, RunStatus.COMPLETED)
    assert_valid_run_transition(RunStatus.INGESTING, RunStatus.BUDGET_EXCEEDED)

    with pytest.raises(ConflictError):
        assert_valid_run_transition(RunStatus.COMPLETED, RunStatus.CANCELLED)

    with pytest.raises(ConflictError):
        assert_valid_run_transition(RunStatus.CANCELLED, RunStatus.INGESTING)

    code_stages = stages_for_approach("code")
    assert "acquire" in code_stages
    assert "gap_questions" in code_stages
    assert "threat_generation" in code_stages
    assert len(PIPELINE_STAGES["artifact"]) > 0


def test_NFR_6_celery_app_configures_reliable_ack_and_timeouts() -> None:
    """NFR-6: Celery configures late ack, worker-lost redelivery, and stage time limits."""
    app = create_celery_app()
    assert app.conf.task_acks_late is True
    assert app.conf.task_reject_on_worker_lost is True
    assert int(app.conf.task_soft_time_limit) > 0
    assert int(app.conf.task_time_limit) >= int(app.conf.task_soft_time_limit)


def test_NFR_6_celery_dispatcher_and_inprocess_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NFR-6: Celery and in-process dispatchers enqueue runs/stages and revoke tasks."""
    delay_calls: list[tuple[str, tuple[object, ...]]] = []
    revoked: list[tuple[str, bool]] = []

    monkeypatch.setattr(
        dispatcher_mod.execute_run_task,
        "delay",
        lambda *args: delay_calls.append(("run", args)) or SimpleNamespace(id="celery-run-1"),
    )
    monkeypatch.setattr(
        dispatcher_mod.execute_stage_task,
        "delay",
        lambda *args: delay_calls.append(("stage", args)) or SimpleNamespace(id="celery-stage-1"),
    )
    monkeypatch.setattr(
        dispatcher_mod.execute_run_task.app.control,
        "revoke",
        lambda task_id, terminate=False: revoked.append((task_id, terminate)),
    )

    tid = uuid.uuid4()
    rid = uuid.uuid4()
    celery_disp = dispatcher_mod.CeleryRunDispatcher()
    celery_disp.enqueue_run(tenant_id=tid, run_id=rid)
    celery_disp.enqueue_stage(tenant_id=tid, run_id=rid, stage="acquire", input_hash="abc")
    celery_disp.revoke_run(run_id=rid)

    assert delay_calls == [
        ("run", (str(tid), str(rid))),
        ("stage", (str(tid), str(rid), "acquire", "abc")),
    ]
    assert revoked == [("celery-stage-1", False)]

    stub_svc = MagicMock()
    inproc = dispatcher_mod.InProcessStageDispatcher(auto_run=True, run_service=stub_svc)
    inproc.enqueue_run(tenant_id=tid, run_id=rid)
    inproc.enqueue_stage(tenant_id=tid, run_id=rid, stage="inventory", input_hash="xyz")
    inproc.revoke_run(run_id=rid)

    stub_svc.resume_pre_gate.assert_called_once()
    stub_svc.execute_stage.assert_called_once()
    assert inproc.revoked_runs == [rid]


def test_NFR_6_worker_tasks_dispatch_pre_and_post_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NFR-6: Celery tasks delegate pre-gate, post-gate, and single-stage resumes."""
    built = tasks_mod._build_worker_run_service()
    assert isinstance(built, RunService)

    tid = uuid.uuid4()
    rid = uuid.uuid4()
    now = dt.datetime.now(dt.UTC)
    run_dto = RunDTO(
        id=rid,
        tenant_id=tid,
        project_id=uuid.uuid4(),
        approach="code",
        status=RunStatus.AWAITING_GATE,
        config={},
        baseline_version_id=None,
        result_version_id=None,
        tokens_in=0,
        tokens_out=0,
        cost_usd=0.0,
        error=None,
        created_by=None,
        created_at=now,
        finished_at=None,
    )
    post_dto = run_dto.model_copy(update={"status": RunStatus.COMPLETED})
    stage_dto = RunStageDTO(
        id=uuid.uuid4(),
        run_id=rid,
        stage="acquire",
        status="completed",
        input_hash="h1",
        started_at=now,
        ended_at=now,
        counts={},
        tokens_in=0,
        tokens_out=0,
        cost_usd=0.0,
        warnings=[],
    )

    mock_svc = MagicMock(spec=RunService)
    mock_svc.resume_pre_gate.return_value = run_dto
    mock_svc.resume_post_gate.return_value = post_dto
    mock_svc.execute_stage.return_value = stage_dto
    monkeypatch.setattr(tasks_mod, "_build_worker_run_service", lambda: mock_svc)

    res_pre = tasks_mod.execute_run_task.run(str(tid), str(rid))
    res_post = tasks_mod.execute_run_task.run(str(tid), str(rid), post_gate=True)
    res_stage = tasks_mod.execute_stage_task.run(str(tid), str(rid), "acquire", "h1")

    assert res_pre["status"] == "awaiting_gate"
    assert res_post["status"] == "completed"
    assert res_stage["stage_status"] == "completed"
    assert mock_svc.execute_stage.called

    # Also verify worker stage handler routes acquire/inventory/adapters and falls back
    from sqlalchemy.orm import sessionmaker

    fake_factory = sessionmaker()
    monkeypatch.setattr(
        tasks_mod,
        "execute_acquire_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"files": 3},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_inventory_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"dependencies": 2},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_adapters_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"entry_points": 4},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_security_facts_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"facts": 6, "secrets_detected": 1},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_deployment_artifacts_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"env_items": 3, "profile_fields_populated": 7},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_gap_fill_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"facts_resolved": 2},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_assemble_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"total_entry_points": 4},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_gap_questions_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"questions_generated": 1},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_threat_generation_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"threats_total": 3},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_verifying_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"threats_checked": 3},
        ),
    )
    monkeypatch.setattr(
        tasks_mod,
        "execute_scoring_stage",
        lambda **_kwargs: tasks_mod.StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"threats_scored": 3},
        ),
    )
    handler = tasks_mod._make_worker_stage_handler(load_settings(), fake_factory, tid, rid)
    acq_res = handler("acquire", "h1")
    inv_res = handler("inventory", "h1")
    adp_res = handler("adapters", "h1")
    sec_res = handler("security_facts", "h1")
    dep_res = handler("deployment_artifacts", "h1")
    gap_res = handler("gap_fill", "h1")
    asm_res = handler("assemble", "h1")
    q_res = handler("gap_questions", "h1")
    tg_res = handler("threat_generation", "h1")
    ver_res = handler("verifying", "h1")
    score_res = handler("scoring", "h1")
    other_res = handler("unhandled_custom_stage", "h1")
    assert acq_res.counts == {"files": 3}
    assert inv_res.counts == {"dependencies": 2}
    assert adp_res.counts == {"entry_points": 4}
    assert sec_res.counts == {"facts": 6, "secrets_detected": 1}
    assert dep_res.counts == {"env_items": 3, "profile_fields_populated": 7}
    assert gap_res.counts == {"facts_resolved": 2}
    assert asm_res.counts == {"total_entry_points": 4}
    assert q_res.counts == {"questions_generated": 1}
    assert tg_res.counts == {"threats_total": 3}
    assert ver_res.counts == {"threats_checked": 3}
    assert score_res.counts == {"threats_scored": 3}
    assert other_res.outcome == StageExecutionOutcome.COMPLETED


def test_NFR_6_run_service_validation_and_cursor_helpers() -> None:
    """NFR-6: Approach validation, cursors, default stage handler, and missing DB guard."""
    with pytest.raises(ValidationError):
        stages_for_approach("unsupported")

    assert _decode_cursor(_encode_cursor(15)) == 15
    assert _decode_cursor(None) == 0
    with pytest.raises(ValidationError):
        _decode_cursor("not-valid-base64!")
    with pytest.raises(ValidationError):
        _decode_cursor(_encode_cursor(-1))

    res = _default_stage_handler("acquire", "hash")
    assert res.outcome == StageExecutionOutcome.COMPLETED

    svc = RunService(session_factory=None, settings=load_settings())
    with pytest.raises(ServiceUnavailableError):
        svc.get_run(tenant_id=uuid.uuid4(), run_id=uuid.uuid4())


def test_NFR_6_FR_L_6_openapi_matches_08_api_spec_section_4() -> None:
    """NFR-12, NFR-6, FR-L-6: OpenAPI schema exposes all Section 4 run routes."""
    from tmp.api.app import create_app

    paths = create_app().openapi()["paths"]
    expected = {
        "/api/v1/projects/{project_id}/runs": {"get", "post"},
        "/api/v1/runs/{run_id}": {"get"},
        "/api/v1/runs/{run_id}/stages": {"get"},
        "/api/v1/runs/{run_id}/coverage-report": {"get"},
        "/api/v1/runs/{run_id}/cancel": {"post"},
        "/api/v1/runs/{run_id}/retry-stage": {"post"},
        "/api/v1/runs/{run_id}/events": {"get"},
    }
    for path, methods in expected.items():
        assert path in paths, f"Missing OpenAPI path: {path}"
        assert methods <= set(paths[path].keys())

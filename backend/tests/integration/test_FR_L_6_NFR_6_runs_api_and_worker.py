"""Step 7 integration tests: run API, kill-worker resume, idempotency, budget limits, SSE, RLS.

Requirements: NFR-6, FR-L-6, FR-L-8, FR-P-2, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    BudgetSettings,
    RateLimitSettings,
    WorkerSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.ids import uuid7
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role, RunStatus
from tmp.core.model.orm import AuditLogORM, ModelVersionORM, RunORM, RunStageORM
from tmp.core.model.repositories import UserRepository
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.workers.dispatcher import InProcessStageDispatcher


def _test_settings(
    postgres_url: str,
    tmp_dir: Path,
    *,
    token_budget: int = 200000,
    cost_budget_usd: float = 5.0,
    sse_max_events: int = 120,
    sse_poll_interval_seconds: float = 0.25,
) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": tmp_dir.as_uri(),
            "budgets": BudgetSettings(
                run_token_budget=token_budget,
                run_cost_budget_usd=cost_budget_usd,
            ),
            "workers": WorkerSettings(
                sse_poll_interval_seconds=sse_poll_interval_seconds,
                sse_max_events=sse_max_events,
            ),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                secret_key=os.urandom(32).hex(),
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=50,
                login_window_seconds=60,
                upload_max_requests=50,
            ),
        }
    )


def _seed_user(
    engine: Engine, tenant_id: uuid.UUID, email: str, password: str, role: Role
) -> uuid.UUID:
    factory = create_session_factory(engine)
    with tenant_session(factory, tenant_id) as session:
        user = UserRepository(session).create_user(
            email=email,
            name=email.split("@", 1)[0],
            password_hash=hash_password(password),
            role=role,
        )
        session.commit()
        return user.id


def _login_client(app: object, email: str, password: str) -> tuple[TestClient, str]:
    client = TestClient(app)  # type: ignore[arg-type]
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return client, resp.cookies["tmp_csrf"]


def _create_ready_code_project(client: TestClient, csrf: str) -> str:
    proj_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "checkout", "approach": "code"},
    ).json()["id"]
    client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        json={
            "kind": "repo",
            "url": "https://example.com/acme/checkout.git",
            "ref": "main",
            "approach": "code",
        },
    )
    return str(proj_id)


def test_NFR_6_FR_P_2_start_run_idempotency_and_kill_worker_resume(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """NFR-6, FR-P-2: Block missing mandatory inputs; deduplicate keys & resume stages."""
    _seed_user(migrated_engine, tenant.tenant_a, "ana@alpha.example", "pw-ana-1234", Role.ANALYST)
    _seed_user(migrated_engine, tenant.tenant_b, "ana@beta.example", "pw-beta-1234", Role.ANALYST)

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    app = create_app(_test_settings(db_url, tmp_path))
    # Prevent auto-enqueue during run creation so we drive kill/resume explicitly
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    client, csrf = _login_client(app, "ana@alpha.example", "pw-ana-1234")
    client_b, _ = _login_client(app, "ana@beta.example", "pw-beta-1234")

    # 1. Starting run on project without mandatory repo is blocked (422)
    empty_proj = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "empty-code", "approach": "code"},
    ).json()["id"]
    blocked = client.post(
        f"/api/v1/projects/{empty_proj}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code"},
    )
    assert blocked.status_code == 422

    # 2. Idempotency-Key deduplicates POST /projects/{id}/runs
    proj_id = _create_ready_code_project(client, csrf)
    r1 = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf, "Idempotency-Key": "run-key-001"},
        json={"approach": "code"},
    )
    r2 = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf, "Idempotency-Key": "run-key-001"},
        json={"approach": "code"},
    )
    assert r1.status_code == 202
    assert r2.status_code == 202
    assert r1.json()["run_id"] == r2.json()["run_id"]
    run_id = uuid.UUID(r1.json()["run_id"])

    # Cross-tenant isolation on run endpoints returns 404
    assert client_b.get(f"/api/v1/runs/{run_id}").status_code == 404
    assert client_b.get(f"/api/v1/runs/{run_id}/events?follow=false").status_code == 404

    # 3. Kill-worker test: fail/crash mid-pipeline, resume skips completed stages without duplicates
    calls: dict[str, int] = {}
    crash_once = {"triggered": False}

    def flaky_executor(stage: str, _input_hash: str) -> StageExecutionResult:
        calls[stage] = calls.get(stage, 0) + 1
        if stage == "adapters" and not crash_once["triggered"]:
            crash_once["triggered"] = True
            raise RuntimeError("Simulated SIGKILL worker crash")
        return StageExecutionResult(
            outcome=StageExecutionOutcome.COMPLETED,
            counts={"processed": 1},
            tokens_in=50,
            tokens_out=25,
            cost_usd=0.01,
        )

    run_svc = app.state.runtime.run_service
    try:
        run_svc.resume_pre_gate(tenant_id=tenant.tenant_a, run_id=run_id, handler=flaky_executor)
    except RuntimeError:
        pass

    assert calls.get("acquire") == 1
    assert calls.get("inventory") == 1
    assert calls.get("adapters") == 1

    # Resume with new worker instance -> completed stages acquire & inventory are NOT re-run
    resumed = run_svc.resume_pre_gate(
        tenant_id=tenant.tenant_a, run_id=run_id, handler=flaky_executor
    )
    assert resumed.status == RunStatus.AWAITING_GATE
    assert calls["acquire"] == 1
    assert calls["inventory"] == 1
    assert calls["adapters"] == 2

    # Duplicate execution of an already completed stage creates no duplicate run_stages rows
    run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="acquire",
        handler=flaky_executor,
    )
    assert calls["acquire"] == 1

    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        acquire_rows = list(
            session.scalars(
                select(RunStageORM).where(
                    RunStageORM.run_id == run_id,
                    RunStageORM.stage == "acquire",
                )
            ).all()
        )
        assert len(acquire_rows) == 1

    # Verify API inspection, coverage report, and SSE events
    detail = client.get(f"/api/v1/runs/{run_id}")
    assert detail.status_code == 200
    assert detail.json()["status"] == "awaiting_gate"
    stages_resp = client.get(f"/api/v1/runs/{run_id}/stages").json()["items"]
    assert any(s["stage"] == "acquire" and s["status"] == "completed" for s in stages_resp)
    cov_resp = client.get(f"/api/v1/runs/{run_id}/coverage-report")
    assert cov_resp.status_code == 200
    sse = client.get(f"/api/v1/runs/{run_id}/events?follow=false")
    assert sse.status_code == 200
    assert "text/event-stream" in sse.headers["content-type"]
    assert "awaiting_gate" in sse.text


def test_FR_L_6_budget_exceeded_stops_run_and_keeps_partial_results(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-L-6, FR-L-8: Budget exceeded stops run with budget_exceeded and keeps partial stages."""
    _seed_user(migrated_engine, tenant.tenant_a, "ana@alpha.example", "pw-ana-1234", Role.ANALYST)
    db_url = migrated_engine.url.render_as_string(hide_password=False)
    app = create_app(_test_settings(db_url, tmp_path, token_budget=500, cost_budget_usd=0.05))
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    client, csrf = _login_client(app, "ana@alpha.example", "pw-ana-1234")
    proj_id = _create_ready_code_project(client, csrf)

    run_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code"},
        ).json()["run_id"]
    )

    executed: list[str] = []

    def costly_handler(stage: str, _input_hash: str) -> StageExecutionResult:
        executed.append(stage)
        if stage == "acquire":
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                counts={"files": 42},
                tokens_in=200,
                tokens_out=100,
                cost_usd=0.01,
            )
        if stage == "inventory":
            # Triggers token budget exceedance (300 + 300 = 600 > 500)
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                counts={"files": 42},
                tokens_in=200,
                tokens_out=100,
                cost_usd=0.01,
            )
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    res = app.state.runtime.run_service.resume_pre_gate(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        handler=costly_handler,
    )
    assert res.status == RunStatus.BUDGET_EXCEEDED
    assert executed == ["acquire", "inventory"]
    assert res.tokens_in + res.tokens_out == 600

    stages = client.get(f"/api/v1/runs/{run_id}/stages").json()["items"]
    acquire_stage = next(s for s in stages if s["stage"] == "acquire")
    assert acquire_stage["status"] == "completed"
    assert acquire_stage["counts"]["files"] == 42

    # Retry stage and cancel workflow
    retried = client.post(
        f"/api/v1/runs/{run_id}/retry-stage",
        headers={"X-CSRF-Token": csrf},
        json={"stage": "inventory"},
    )
    assert retried.status_code == 200
    cancelled = client.post(
        f"/api/v1/runs/{run_id}/cancel",
        headers={"X-CSRF-Token": csrf},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    # blocked_llm resilience when LLM stage throws ServiceUnavailableError
    run_llm_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code"},
        ).json()["run_id"]
    )

    def llm_down_handler(stage: str, _input_hash: str) -> StageExecutionResult:
        if stage == "gap_fill":
            raise ServiceUnavailableError("LLM provider unreachable")
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    llm_res = app.state.runtime.run_service.resume_pre_gate(
        tenant_id=tenant.tenant_a,
        run_id=run_llm_id,
        handler=llm_down_handler,
    )
    assert llm_res.status == RunStatus.AWAITING_GATE
    llm_stages = client.get(f"/api/v1/runs/{run_llm_id}/stages").json()["items"]
    gap_fill_stage = next(s for s in llm_stages if s["stage"] == "gap_fill")
    assert gap_fill_stage["status"] == "blocked_llm"

    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        actions = {r.action for r in session.scalars(select(AuditLogORM)).all()}
        assert {"run.started", "run.stage_retried", "run.cancelled"}.issubset(actions)


def test_NFR_6_FR_L_6_pagination_post_gate_failures_coverage_and_sse_follow(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """NFR-6, FR-L-6: Cursor pagination, stage failures, post-gate completion, coverage, SSE."""
    _seed_user(migrated_engine, tenant.tenant_a, "ana@alpha.example", "pw-ana-1234", Role.ANALYST)
    db_url = migrated_engine.url.render_as_string(hide_password=False)
    app = create_app(
        _test_settings(
            db_url,
            tmp_path,
            token_budget=100,
            sse_max_events=2,
            sse_poll_interval_seconds=0.05,
        )
    )
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    client, csrf = _login_client(app, "ana@alpha.example", "pw-ana-1234")
    proj_id = _create_ready_code_project(client, csrf)
    inputs_list = client.get(f"/api/v1/projects/{proj_id}/inputs").json()["items"]
    input_ids = [inputs_list[0]["id"]]

    r1 = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "input_ids": input_ids},
    )
    r2 = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "config": {"budgets": {"run_token_budget": 100}}},
    )
    assert r1.status_code == 202
    assert r2.status_code == 202
    run1_id = uuid.UUID(r1.json()["run_id"])
    run2_id = uuid.UUID(r2.json()["run_id"])

    # Cursor pagination across GET /projects/{id}/runs + invalid cursor check
    page1 = client.get(f"/api/v1/projects/{proj_id}/runs?limit=1")
    assert page1.status_code == 200
    assert page1.json()["total"] == 2
    assert len(page1.json()["items"]) == 1
    next_cursor = page1.json()["next_cursor"]
    assert next_cursor
    page2 = client.get(f"/api/v1/projects/{proj_id}/runs?limit=1&cursor={next_cursor}")
    assert page2.status_code == 200
    assert len(page2.json()["items"]) == 1
    assert page2.json()["next_cursor"] is None
    assert client.get(f"/api/v1/projects/{proj_id}/runs?cursor=bad!").status_code == 422

    # SSE follow=true iterates and yields heartbeat lines on non-terminal runs
    sse_follow = client.get(f"/api/v1/runs/{run2_id}/events?follow=true")
    assert sse_follow.status_code == 200
    assert ": heartbeat" in sse_follow.text

    # Stage returning FAILED marks run failed; retry resets and post-gate reaches completed
    run_svc = app.state.runtime.run_service

    def fail_acquire(stage: str, _input_hash: str) -> StageExecutionResult:
        if stage == "acquire":
            return StageExecutionResult(
                outcome=StageExecutionOutcome.FAILED,
                error_code="clone_failed",
                error_message="Simulated clone validation error",
            )
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    failed_run = run_svc.resume_pre_gate(
        tenant_id=tenant.tenant_a, run_id=run1_id, handler=fail_acquire
    )
    assert failed_run.status == RunStatus.FAILED

    assert (
        client.post(
            f"/api/v1/runs/{run1_id}/retry-stage",
            headers={"X-CSRF-Token": csrf},
            json={"stage": "not_a_stage"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/runs/{run1_id}/retry-stage",
            headers={"X-CSRF-Token": csrf},
            json={"stage": "acquire"},
        ).status_code
        == 200
    )

    pre = run_svc.resume_pre_gate(tenant_id=tenant.tenant_a, run_id=run1_id)
    assert pre.status == RunStatus.AWAITING_GATE
    post = run_svc.resume_post_gate(tenant_id=tenant.tenant_a, run_id=run1_id)
    assert post.status == RunStatus.COMPLETED

    # Completed run cannot retry a stage (409 Conflict)
    assert (
        client.post(
            f"/api/v1/runs/{run1_id}/retry-stage",
            headers={"X-CSRF-Token": csrf},
            json={"stage": "acquire"},
        ).status_code
        == 409
    )

    # Coverage report reads ModelVersionORM.coverage_report when result_version_id is set
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        ver_id = uuid7()
        session.add(
            ModelVersionORM(
                id=ver_id,
                tenant_id=tenant.tenant_a,
                project_id=uuid.UUID(proj_id),
                run_id=run1_id,
                coverage_report={
                    "adapter_pct": 80.0,
                    "generic_pct": 15.0,
                    "llm_pct": 5.0,
                    "unresolved_pct": 0.0,
                    "total_entry_points": 20,
                },
            )
        )
        session.flush()
        run_row = session.scalar(select(RunORM).where(RunORM.id == run1_id))
        assert run_row is not None
        run_row.result_version_id = ver_id
        session.commit()

    cov = client.get(f"/api/v1/runs/{run1_id}/coverage-report")
    assert cov.status_code == 200
    assert cov.json()["adapter_pct"] == 80.0
    assert cov.json()["total_entry_points"] == 20

    # Pre-stage budget limit exhaustion stops before starting second stage
    def exact_budget_handler(stage: str, _input_hash: str) -> StageExecutionResult:
        if stage == "acquire":
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                tokens_in=100,
            )
        return StageExecutionResult(outcome=StageExecutionOutcome.COMPLETED)

    budget_res = run_svc.resume_pre_gate(
        tenant_id=tenant.tenant_a, run_id=run2_id, handler=exact_budget_handler
    )
    assert budget_res.status == RunStatus.BUDGET_EXCEEDED

"""Pipeline stages for acquire, inventory, adapters, security, deployment, gap fill, assemble.

Requirements: FR-C-1..FR-C-13, FR-E-1..FR-E-3, FR-P-6, NFR-6.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.storage import ArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.coverage_report import assemble_and_persist_coverage_report
from tmp.core.model.gate_service import ensure_gate_queue_in_session
from tmp.core.model.orm import (
    GapQuestionORM,
    InputORM,
    ProjectORM,
    RunInputORM,
    RunORM,
)
from tmp.core.model.platform_settings import load_effective_llm_settings
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.ingestion.code.acquire import (
    AcquiredWorkspace,
    acquire_git,
    acquire_zip,
    cleanup_workspace,
)
from tmp.ingestion.code.adapters import run_matching_adapters
from tmp.ingestion.code.ai_detect import detect_ai_components
from tmp.ingestion.code.assembler import (
    ensure_run_draft_version,
    load_version_graph_inputs,
    persist_adapter_results,
    persist_deployment_artifacts,
    persist_gap_fill_results,
    persist_generated_gap_questions,
    persist_inventory,
    persist_security_facts,
)
from tmp.ingestion.code.cross_source import compare_code_and_specs
from tmp.ingestion.code.deploy_artifacts import extract_deployment_artifacts
from tmp.ingestion.code.file_tree import FileTree
from tmp.ingestion.code.gap_fill import (
    run_gap_fill,
    run_gap_questions,
    select_unresolved_slices,
)
from tmp.ingestion.code.generic_extract import extract_generic_sources
from tmp.ingestion.code.inventory import inventory_repository
from tmp.ingestion.code.limits import validate_relative_path
from tmp.ingestion.code.models import ExtractedEntryPoint
from tmp.ingestion.code.sandbox import build_worker_sandbox_profile, validate_sandbox_profile
from tmp.ingestion.code.secret_scan import scan_repository_secrets
from tmp.ingestion.code.semgrep_runner import run_semgrep_rules

_ENV_VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")


def resolve_repo_https_token(
    artifact_store: ArtifactStore,
    storage_uri: str | None,
) -> str | None:
    """Resolve an optional HTTPS Git token env-var reference from a repo descriptor.

    Requirements: FR-C-1. Never stores or forwards raw inline secret strings as env names;
    requires ``token_ref`` to match ``^[A-Z][A-Z0-9_]{1,127}$`` before reading ``os.environ``.
    """
    if not storage_uri:
        return None
    try:
        raw = artifact_store.get_bytes(storage_uri)
        payload = json.loads(raw.decode("utf-8"))
    except (NotFoundError, OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    token_ref = payload.get("token_ref")
    if not isinstance(token_ref, str):
        return None
    env_name = token_ref.strip()
    if env_name.startswith("env:"):
        env_name = env_name[4:].strip()
    if not _ENV_VAR_NAME_RE.fullmatch(env_name):
        return None
    token = os.environ.get(env_name, "").strip()
    return token or None


def _resolve_work_dir(settings: AppSettings, run_id: uuid.UUID) -> Path:
    base = (
        Path(settings.ingest_limits.workspace_root).resolve()
        if settings.ingest_limits.workspace_root.strip()
        else Path(tempfile.gettempdir()) / "tmp_workspaces"
    )
    target = base / str(run_id)
    target.mkdir(parents=True, exist_ok=True)
    return target


def execute_acquire_stage(
    *,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Acquire run code inputs safely outside DB transaction and report stage metrics."""
    _ = input_hash
    profile = build_worker_sandbox_profile(settings)
    validate_sandbox_profile(profile)

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        input_rows = list(
            session.scalars(
                select(InputORM)
                .join(RunInputORM, RunInputORM.input_id == InputORM.id)
                .where(
                    RunInputORM.run_id == run_id,
                    InputORM.kind.in_(["repo", "zip", "iac"]),
                )
            ).all()
        )
        inputs_snapshot: list[tuple[str, str, dict[str, Any]]] = [
            (row.kind, row.storage_uri, dict(row.meta)) for row in input_rows
        ]

    if not inputs_snapshot:
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_code_input",
            error_message="No repository or zip archive input attached to run",
        )

    work_dir = _resolve_work_dir(settings, run_id)
    total_files = 0
    total_bytes = 0
    max_depth = 0
    warnings: list[str] = []
    acquired_workspaces: list[AcquiredWorkspace] = []

    try:
        for kind, storage_uri, meta in inputs_snapshot:
            if kind == "zip":
                payload = artifact_store.get_bytes(storage_uri)
                ws = acquire_zip(
                    payload,
                    work_dir=work_dir,
                    settings=settings,
                    source_ref=str(meta.get("filename", "upload.zip")),
                )
            elif kind == "iac":
                payload = artifact_store.get_bytes(storage_uri)
                raw_name = str(meta.get("filename", "iac.yaml"))
                if payload.startswith(b"PK\x03\x04"):
                    ws = acquire_zip(
                        payload,
                        work_dir=work_dir,
                        settings=settings,
                        source_ref=raw_name,
                    )
                else:
                    rel_path = validate_relative_path(
                        raw_name, max_depth=settings.ingest_limits.max_depth
                    )
                    dest = (work_dir / rel_path).resolve()
                    dest.relative_to(work_dir.resolve())
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(payload)
                    os.chmod(dest, stat.S_IREAD)
                    total_files += 1
                    total_bytes += len(payload)
                    max_depth = max(max_depth, len(Path(rel_path).parts))
                    continue
            elif kind == "repo":
                url = str(meta.get("url", ""))
                ref = str(meta.get("ref", "main"))
                https_token = resolve_repo_https_token(artifact_store, storage_uri)
                ws = acquire_git(
                    url,
                    work_dir=work_dir,
                    settings=settings,
                    ref=ref,
                    https_token=https_token,
                )
            else:
                continue

            acquired_workspaces.append(ws)
            total_files += ws.file_count
            total_bytes += ws.total_bytes
            max_depth = max(max_depth, ws.max_depth_seen)
            warnings.append(f"pinned_commit:{ws.pinned_commit}")
    except ValidationError as exc:
        for ws in acquired_workspaces:
            cleanup_workspace(ws)
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="validation_failed",
            error_message=exc.message,
        )

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "files": total_files,
            "total_bytes": total_bytes,
            "max_depth": max_depth,
            "inputs": len(acquired_workspaces),
        },
        warnings=warnings,
    )


def execute_inventory_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Scan acquired workspace into FileTree and persist language/dependency inventory."""
    _ = input_hash
    work_dir = _resolve_work_dir(settings, run_id)
    tree = FileTree.from_workspace_container(work_dir)
    if not tree.paths():
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_workspace",
            error_message="No acquired source files found for inventory",
        )

    inventory = inventory_repository(tree)
    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version, counts = persist_inventory(session=session, run=run, inventory=inventory)
        version_id = version.id
        session.commit()

    warnings = [f"syntax_error:{path}" for path in inventory.syntax_error_files]
    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )


def execute_adapters_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Execute matching framework adapters purely on FileTree and persist canonical model."""
    _ = input_hash
    work_dir = _resolve_work_dir(settings, run_id)
    tree = FileTree.from_workspace_container(work_dir)
    if not tree.paths():
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_workspace",
            error_message="No acquired source files found for adapters",
        )

    inventory = inventory_repository(tree)
    adapter_results = run_matching_adapters(tree, inventory=inventory)
    generic_result = extract_generic_sources(tree)
    cross_source = compare_code_and_specs(
        adapter_results=adapter_results,
        generic_result=generic_result,
    )
    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version, counts = persist_adapter_results(
            session=session,
            run=run,
            results=adapter_results,
            generic_result=generic_result,
            cross_source=cross_source,
        )
        version_id = version.id
        session.commit()

    warnings = [f"spec_mismatch:{m.kind}:{m.method} {m.path}" for m in cross_source.mismatches]
    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )


def execute_security_facts_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Run Semgrep-style rules and secret scan over FileTree (FR-C-7, FR-C-13)."""
    _ = input_hash
    work_dir = _resolve_work_dir(settings, run_id)
    tree = FileTree.from_workspace_container(work_dir)
    if not tree.paths():
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_workspace",
            error_message="No acquired source files found for security facts scan",
        )

    inventory = inventory_repository(tree)
    adapter_results = run_matching_adapters(tree, inventory=inventory)
    generic_result = extract_generic_sources(tree)

    entry_points: list[ExtractedEntryPoint] = []
    seen_ep_keys: set[str] = set()
    for res in (*adapter_results, generic_result):
        for ep in res.entry_points:
            if ep.stable_key not in seen_ep_keys:
                seen_ep_keys.add(ep.stable_key)
                entry_points.append(ep)

    semgrep_facts = run_semgrep_rules(
        tree,
        entry_points=entry_points,
        repo_dir=work_dir,
    )
    secret_facts = scan_repository_secrets(tree)
    ai_facts = detect_ai_components(tree).facts
    all_facts = [*semgrep_facts, *secret_facts, *ai_facts]

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version, counts = persist_security_facts(
            session=session,
            run=run,
            facts=all_facts,
        )
        version_id = version.id
        session.commit()

    warnings: list[str] = []
    if counts["secrets_detected"] > 0:
        warnings.append(f"secrets_detected:{counts['secrets_detected']}")

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )


def execute_deployment_artifacts_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Parse deployment artifacts, persist env_item facts, and emit env gap questions."""
    _ = input_hash
    work_dir = _resolve_work_dir(settings, run_id)
    tree = FileTree.from_workspace_container(work_dir)
    if not tree.paths():
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_workspace",
            error_message="No acquired source files found for deployment artifact scan",
        )

    extracted = extract_deployment_artifacts(tree)

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version, counts = persist_deployment_artifacts(
            session=session,
            run=run,
            extracted=extracted,
        )
        version_id = version.id
        session.commit()

    warnings: list[str] = []
    if counts["gap_questions_created"] > 0:
        warnings.append(f"env_gap_questions:{counts['gap_questions_created']}")

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )


def execute_gap_fill_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    llm_gateway: LLMGateway | None = None,
    llm_provider: LLMProvider | None = None,
) -> StageExecutionResult:
    """Resolve missing/unknown facts via P-EXTRACT-SLICE over bounded code slices (FR-C-10)."""
    _ = input_hash
    work_dir = _resolve_work_dir(settings, run_id)
    tree = FileTree.from_workspace_container(work_dir)
    if not tree.paths():
        return StageExecutionResult(
            outcome=StageExecutionOutcome.FAILED,
            error_code="missing_workspace",
            error_message="No acquired source files found for gap fill",
        )

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version, domain_nodes, domain_facts, node_ev = load_version_graph_inputs(
            session=session, run=run, label="gap_fill"
        )
        eff_settings, db_llm_cfg = load_effective_llm_settings(session, settings)
        rules_cap = compute_rules_only_capabilities(
            eff_settings,
            db_llm_config=db_llm_cfg,
            provider_override=llm_gateway or llm_provider,
        )
        if llm_gateway is None and rules_cap.rules_only_mode:
            raise ServiceUnavailableError("No LLM provider configured")
        slices = select_unresolved_slices(
            tree=tree,
            nodes=domain_nodes,
            facts=domain_facts,
            node_evidence=node_ev,
        )
        gap_res = run_gap_fill(
            tree=tree,
            slices=slices,
            settings=eff_settings,
            gateway=llm_gateway,
            provider=llm_provider,
            session=session,
            run_id=run_id,
        )
        version, counts = persist_gap_fill_results(
            session=session,
            run=run,
            result=gap_res,
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        tokens_in=gap_res.tokens_in,
        tokens_out=gap_res.tokens_out,
        cost_usd=gap_res.cost_usd,
        result_version_id=version_id,
    )


def execute_assemble_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Validate verified-absence invariants and compute tier coverage report (FR-C-11, FR-C-12)."""
    _ = (settings, input_hash)
    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        version = ensure_run_draft_version(session=session, run=run, label="assemble")
        report = assemble_and_persist_coverage_report(session=session, version_id=version.id)
        gate_items_created = ensure_gate_queue_in_session(
            session=session,
            version_id=version.id,
            run_id=run.id,
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "total_entry_points": report.total_entry_points,
            "adapter_count": report.adapter_count,
            "generic_count": report.generic_count,
            "llm_count": report.llm_count,
            "unresolved_count": report.unresolved_count,
            "facts_resolved": report.facts_resolved,
            "facts_unknown": report.facts_unknown,
            "facts_verified_absent": report.facts_verified_absent,
            "gate_items": gate_items_created,
        },
        result_version_id=version_id,
    )


def execute_gap_questions_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    llm_gateway: LLMGateway | None = None,
    llm_provider: LLMProvider | None = None,
) -> StageExecutionResult:
    """Turn remaining unresolved facts into plain-language gap questions (FR-P-6)."""
    _ = input_hash
    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")
        project = session.scalar(select(ProjectORM).where(ProjectORM.id == run.project_id))
        if project is None:
            raise NotFoundError(f"Project {run.project_id} was not found")

        eff_settings, db_llm_cfg = load_effective_llm_settings(session, settings)
        rules_cap = compute_rules_only_capabilities(
            eff_settings,
            db_llm_config=db_llm_cfg,
            provider_override=llm_gateway or llm_provider,
        )
        if llm_gateway is None and rules_cap.rules_only_mode:
            raise ServiceUnavailableError("No LLM provider configured")
        version, domain_nodes, domain_facts, _node_ev = load_version_graph_inputs(
            session=session, run=run, label="gap_questions"
        )
        existing_rows = session.scalars(
            select(GapQuestionORM).where(GapQuestionORM.project_id == run.project_id)
        ).all()
        existing_open = {
            (q.maps_to_fact_key, q.subject_id)
            for q in existing_rows
            if q.status in {"open", "answered"}
        }
        summary = {
            "name": project.name,
            "kind": project.kind,
            "approach": run.approach,
            "purpose": project.purpose,
            "exposure": project.exposure,
        }
        q_res = run_gap_questions(
            project_summary=summary,
            nodes=domain_nodes,
            facts=domain_facts,
            existing_open_keys=existing_open,
            settings=eff_settings,
            gateway=llm_gateway,
            provider=llm_provider,
            session=session,
            run_id=run_id,
        )
        version, counts = persist_generated_gap_questions(
            session=session,
            run=run,
            candidates=q_res.questions,
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        tokens_in=q_res.tokens_in,
        tokens_out=q_res.tokens_out,
        cost_usd=q_res.cost_usd,
        result_version_id=version_id,
    )

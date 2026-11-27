"""Step 6 unit tests: content-addressed storage, mandatory inputs policy, and business rule limits.

Requirements: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.completeness_policy import (
    evaluate_input_requirements,
    validate_business_rules_list,
)


def test_FR_P_3_filesystem_artifact_store_deduplicates_by_sha256_and_blocks_traversal(
    tmp_path: Path,
) -> None:
    """FR-P-3: Content-addressed storage stores each hash once per tenant and rejects traversal."""
    store = FilesystemArtifactStore(artifact_uri=tmp_path.as_uri())
    tenant_id = uuid.uuid4()
    payload = b"def hello():\n    return 'world'\n"

    first = store.put_bytes(tenant_id=tenant_id, content=payload)
    second = store.put_bytes(tenant_id=tenant_id, content=payload)

    assert first.sha256 == second.sha256
    assert first.storage_uri == second.storage_uri
    assert first.size_bytes == len(payload)
    assert first.deduplicated is False
    assert second.deduplicated is True
    assert store.exists(first.storage_uri) is True
    assert store.get_bytes(first.storage_uri) == payload

    with pytest.raises(ValidationError):
        store.get_bytes(f"{tmp_path.as_uri()}/../../etc/passwd")

    store.delete(first.storage_uri)
    assert store.exists(first.storage_uri) is False


def test_FR_P_2_FR_P_4_mandatory_input_validation_and_business_rule_limit() -> None:
    """FR-P-2, FR-P-4: Missing mandatory items reported per approach; rules capped at 20."""
    missing_code = evaluate_input_requirements(approach="code", present_kinds=set())
    assert missing_code.ready_to_run is False
    assert [m.key for m in missing_code.missing_mandatory] == ["code_source"]

    satisfied_code = evaluate_input_requirements(approach="code", present_kinds={"repo"})
    assert satisfied_code.ready_to_run is True
    assert satisfied_code.missing_mandatory == []

    missing_art = evaluate_input_requirements(approach="artifact", present_kinds={"openapi"})
    assert missing_art.ready_to_run is False
    assert [m.key for m in missing_art.missing_mandatory] == ["architecture_artifacts"]

    satisfied_art = evaluate_input_requirements(approach="artifact", present_kinds={"diagram"})
    assert satisfied_art.ready_to_run is True

    valid_rules = [f"Invariant #{i}" for i in range(1, 21)]
    assert len(validate_business_rules_list(valid_rules)) == 20

    with pytest.raises(ValidationError):
        validate_business_rules_list([f"Rule {i}" for i in range(1, 22)])


def test_FR_P_openapi_matches_08_api_spec_section_3() -> None:
    """NFR-12, FR-P-1..FR-P-8: OpenAPI schema exposes all Section 3 project endpoints."""
    from tmp.api.app import create_app

    schema = create_app().openapi()
    paths = schema["paths"]

    expected = {
        "/api/v1/projects": {"get", "post"},
        "/api/v1/projects/{project_id}": {"get", "patch", "delete"},
        "/api/v1/projects/{project_id}/members": {"get", "put"},
        "/api/v1/projects/{project_id}/completeness": {"get"},
        "/api/v1/projects/{project_id}/inputs": {"get", "post"},
        "/api/v1/projects/{project_id}/inputs/{input_id}": {"delete"},
        "/api/v1/projects/{project_id}/business-rules": {"get", "put"},
        "/api/v1/projects/{project_id}/questions": {"get"},
        "/api/v1/projects/{project_id}/questions/{question_id}/answer": {"post"},
        "/api/v1/projects/{project_id}/assumptions": {"get"},
        "/api/v1/projects/{project_id}/assumptions/{assumption_id}/confirm": {"post"},
    }
    for path, methods in expected.items():
        assert path in paths, f"Missing OpenAPI path: {path}"
        assert methods <= set(paths[path].keys())

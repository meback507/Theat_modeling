"""Step 27 PostgreSQL integration tests: vuln imports API, dedupe/grouping, RBAC & RLS.

Requirements: FR-X-1, FR-X-2, FR-X-3, FR-I-4, FR-A-3, FR-A-6.
"""

from __future__ import annotations

import io
import uuid
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_X_1_to_3_I_4_vuln_importers import (
    _cyclonedx_json_bytes,
    _dependency_check_json_bytes,
    _sarif_codeql_bytes,
    _sarif_semgrep_bytes,
    _trivy_json_bytes,
    _zap_json_bytes,
    _zap_xml_bytes,
)

from tmp.api.app import create_app
from tmp.cli.main import main as cli_main
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    FeatureFlags,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.auth_service import Principal, TokenService
from tmp.core.model.enums import Role
from tmp.core.model.repositories import UserRepository


def _settings_for(postgres_url: str, tmp_path: Path, *, vuln_enabled: bool = True) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(vuln_context=vuln_enabled),
            "auth": AuthSettings(
                cookie_secure=False,
                secret_key="step27-test-key",  # noqa: S106
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=100, login_window_seconds=60, upload_max_requests=100
            ),
        }
    )


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"X-CSRF-Token": res.cookies["tmp_csrf"]}


def test_FR_X_feature_flag_disables_vuln_routes(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Feature flag `features.vuln_context=False` hides vuln API without touching core tables."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as sess:
        UserRepository(sess).create_user(
            email="u@flag.test",
            name="Lead",
            password_hash=hash_password("FlagPass!123"),
            role=Role.SECURITY_LEAD,
        )
        sess.commit()

    app = create_app(_settings_for(postgres_url, tmp_path, vuln_enabled=False))
    with TestClient(app) as client:
        hdrs = _login(client, "u@flag.test", "FlagPass!123")
        resp = client.get("/api/v1/vuln/imports", headers=hdrs)
        assert resp.status_code == 404
        resp2 = client.get("/api/v1/vuln/findings", headers=hdrs)
        assert resp2.status_code == 404


def test_FR_X_1_to_3_I_4_import_normalize_group_rls_and_cli_e2e(
    postgres_url: str,
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
    tmp_path: Path,
) -> None:
    """End-to-end import of all tool formats, cross-tool grouping, idempotency, CLI & RLS."""
    factory = create_session_factory(migrated_engine_with_vuln)
    with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
        repo_a = UserRepository(sess)
        lead_a = repo_a.create_user(
            email="lead_a@vuln.test",
            name="Lead A",
            password_hash=hash_password("PassA!12345"),
            role=Role.SECURITY_LEAD,
        )
        repo_a.create_user(
            email="viewer_a@vuln.test",
            name="Viewer A",
            password_hash=hash_password("PassV!12345"),
            role=Role.VIEWER,
        )
        ci_user = repo_a.create_user(
            email="ci_a@vuln.test",
            name="CI A",
            password_hash=hash_password("PassCI!12345"),
            role=Role.CI_CLIENT,
        )
        sess.commit()
        ci_principal = Principal(
            user_id=ci_user.id,
            tenant_id=tenant_with_vuln.tenant_a,
            email=ci_user.email,
            name=ci_user.name,
            role=Role.CI_CLIENT,
            auth_method="bearer",
            token_scopes=["runs:write"],
        )

    with tenant_session(factory, tenant_with_vuln.tenant_b) as sess_b:
        UserRepository(sess_b).create_user(
            email="lead_b@vuln.test",
            name="Lead B",
            password_hash=hash_password("PassB!12345"),
            role=Role.SECURITY_LEAD,
        )
        sess_b.commit()

    ci_token = (
        TokenService(session_factory=factory)
        .create_token(
            principal=ci_principal,
            name="step27-ci",
            scopes=["runs:write"],
        )
        .secret
    )
    _ = lead_a

    cfg = _settings_for(postgres_url, tmp_path, vuln_enabled=True)
    app = create_app(cfg)

    with TestClient(app) as client_a, TestClient(app) as client_b, TestClient(app) as client_v:
        hdrs_a = _login(client_a, "lead_a@vuln.test", "PassA!12345")
        hdrs_b = _login(client_b, "lead_b@vuln.test", "PassB!12345")
        hdrs_v = _login(client_v, "viewer_a@vuln.test", "PassV!12345")

        # Viewer forbidden from uploading imports
        r_forbid = client_v.post(
            "/api/v1/vuln/imports",
            headers=hdrs_v,
            files=[("files", ("trivy.json", _trivy_json_bytes(), "application/json"))],
        )
        assert r_forbid.status_code == 403

        # Malformed file rejected cleanly with 422
        r_bad = client_a.post(
            "/api/v1/vuln/imports",
            headers=hdrs_a,
            files=[("files", ("bad.sarif", b"{bad json", "application/json"))],
        )
        assert r_bad.status_code == 422
        assert r_bad.json()["error"]["code"] == "validation_failed"

        # Batch upload multiple tools -> groups duplicates cleanly
        r_imp = client_a.post(
            "/api/v1/vuln/imports",
            headers={**hdrs_a, "Idempotency-Key": "step27-batch-1"},
            files=[
                ("files", ("semgrep.sarif", _sarif_semgrep_bytes(), "application/json")),
                ("files", ("codeql.sarif", _sarif_codeql_bytes(), "application/json")),
                ("files", ("trivy.json", _trivy_json_bytes(), "application/json")),
                ("files", ("sbom.cdx.json", _cyclonedx_json_bytes(), "application/json")),
                ("files", ("depcheck.json", _dependency_check_json_bytes(), "application/json")),
                ("files", ("zap.json", _zap_json_bytes(), "application/json")),
                ("files", ("zap.xml", _zap_xml_bytes(), "application/xml")),
            ],
        )
        assert r_imp.status_code == 202, r_imp.text
        imp_body = r_imp.json()
        assert len(imp_body["imports"]) == 7
        # Raw = 1 semgrep + 1 codeql + 2 trivy + 1 cdx + 1 depcheck + 1 zap_json + 1 zap_xml = 8
        assert imp_body["total_findings"] == 8
        # Root cause groups = 4 (SQLi OrderRepo, Log4j CVE-2021-44228, AWS S3 misconfig, ZAP XSS)
        assert imp_body["total_groups"] == 4
        assert imp_body["deduplicated_count"] == 4

        # Idempotent replay returns same import IDs without duplicating findings
        r_replay = client_a.post(
            "/api/v1/vuln/imports",
            headers={**hdrs_a, "Idempotency-Key": "step27-batch-1"},
            files=[("files", ("semgrep.sarif", _sarif_semgrep_bytes(), "application/json"))],
        )
        assert r_replay.status_code == 202
        assert r_replay.json()["import_id"] == imp_body["import_id"]

        # List imports and findings groups
        r_list = client_a.get("/api/v1/vuln/imports")
        assert r_list.status_code == 200
        assert r_list.json()["total"] == 7

        r_groups = client_a.get("/api/v1/vuln/findings")
        assert r_groups.status_code == 200
        groups_body = r_groups.json()
        assert groups_body["total"] == 4
        assert groups_body["raw_findings_total"] == 8

        log4j_group = next(
            g for g in groups_body["items"] if "cve-2021-44228" in g["root_cause_key"]
        )
        assert log4j_group["raw_count"] == 3  # trivy + cdx + depcheck
        assert log4j_group["severity"] == "critical"

        # Verify import detail endpoint and finding filter queries
        r_imp_detail = client_a.get(f"/api/v1/vuln/imports/{imp_body['import_id']}")
        assert r_imp_detail.status_code == 200
        assert r_imp_detail.json()["counts"]["raw_findings"] == 1

        r_filt = client_a.get("/api/v1/vuln/findings", params={"filter[severity]": "critical"})
        assert r_filt.status_code == 200
        assert r_filt.json()["total"] == 2  # SQLi (9.1 critical) + Log4j (critical)

        r_q = client_a.get("/api/v1/vuln/findings", params={"q": "log4j", "mapped": "false"})
        assert r_q.status_code == 200
        assert r_q.json()["total"] == 1

        assert client_a.get("/api/v1/vuln/findings", params={"cursor": "bad"}).status_code == 422
        assert (
            client_a.post(
                "/api/v1/vuln/imports",
                headers=hdrs_a,
                data={"snapshot_id": str(uuid.uuid4())},
                files=[("files", ("trivy.json", _trivy_json_bytes(), "application/json"))],
            ).status_code
            == 404
        )

        r_detail = client_a.get(f"/api/v1/vuln/findings/{log4j_group['id']}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert len(detail["findings"]) == 3
        assert {f["tool"] for f in detail["findings"]} >= {"trivy", "cyclonedx", "dependency_check"}

        # Cross-tenant RLS isolation: Tenant B cannot see Tenant A's imports or groups
        assert client_b.get("/api/v1/vuln/imports", headers=hdrs_b).json()["total"] == 0
        assert client_b.get("/api/v1/vuln/findings", headers=hdrs_b).json()["total"] == 0
        assert client_b.get(f"/api/v1/vuln/imports/{imp_body['import_id']}").status_code == 404
        assert client_b.get(f"/api/v1/vuln/findings/{log4j_group['id']}").status_code == 404

        # CLI `tmp findings import` using CI_CLIENT bearer token against ASGI app
        cli_file = tmp_path / "cli_trivy.json"
        cli_file.write_bytes(_trivy_json_bytes())
        out_buf = io.StringIO()
        err_buf = io.StringIO()

        def _sync_forward(request: httpx.Request) -> httpx.Response:
            r = client_a.request(
                request.method,
                str(request.url),
                content=request.read(),
                headers={
                    k: v
                    for k, v in request.headers.items()
                    if k.lower() not in {"host", "content-length"}
                },
            )
            return httpx.Response(r.status_code, headers=dict(r.headers), content=r.content)

        rc = cli_main(
            [
                "--server",
                "http://testserver",
                "--token",
                ci_token,
                "findings",
                "import",
                str(cli_file),
            ],
            transport=httpx.MockTransport(_sync_forward),
            stdout=out_buf,
            stderr=err_buf,
        )
        assert rc == 0, err_buf.getvalue()
        assert client_a.get("/api/v1/vuln/imports").json()["total"] == 8
        _ = uuid.UUID(imp_body["import_id"])

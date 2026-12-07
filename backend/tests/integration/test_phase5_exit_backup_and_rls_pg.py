"""Phase 5 Exit PostgreSQL RLS sweep and full DB + artifact backup/restore verification.

Requirements: FR-A-6, NFR-1, NFR-14.
"""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from psycopg.errors import InsufficientPrivilege
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from testcontainers.community.postgres import PostgresContainer

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, load_settings, resolve_secret_key
from tmp.core.common.db import (
    create_db_engine,
    create_session_factory,
    system_session,
    tenant_session,
)
from tmp.core.common.migrations import downgrade_database, upgrade_database
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role
from tmp.core.model.orm import ProjectORM, UserORM
from tmp.core.model.repositories import TenantRepository
from tmp.core.model.tenant_keys import TenantKeyService


def test_phase5_exit_full_rls_and_backup_restore_with_keys_and_artifacts(
    tmp_path: Path,
) -> None:
    """NFR-1/NFR-14/FR-A-6: Forced RLS on every tenant table + full DB/artifact backup & restore."""
    with PostgresContainer("postgres:16-alpine") as container:
        raw_url = container.get_connection_url()
        pg_url = (
            raw_url.replace("postgresql+psycopg2://", "postgresql+psycopg://", 1)
            if raw_url.startswith("postgresql+psycopg2://")
            else raw_url.replace("postgresql://", "postgresql+psycopg://", 1)
        )
        upgrade_database(pg_url, include_vuln=True)
        engine = create_db_engine(pg_url)
        sf = create_session_factory(engine)
        artifact_dir = tmp_path / "artifacts"
        backup_zip = tmp_path / "artifacts_backup.zip"
        artifact_dir.mkdir(parents=True, exist_ok=True)

        try:
            # 1. Verify RLS enabled & forced across EVERY public table holding tenant_id
            with engine.connect() as conn:
                rows = conn.execute(
                    text(
                        """
                        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                        FROM pg_class c
                        JOIN pg_namespace n ON n.oid = c.relnamespace
                        JOIN pg_attribute a ON a.attrelid = c.oid
                        WHERE n.nspname = 'public'
                          AND c.relkind = 'r'
                          AND a.attname = 'tenant_id'
                          AND a.attnum > 0
                          AND NOT a.attisdropped
                        """
                    )
                ).fetchall()
                table_flags = {r[0]: (bool(r[1]), bool(r[2])) for r in rows}
                assert "tenant_keys" in table_flags
                assert "draft_rules" in table_flags
                assert "vuln_snapshots" in table_flags
                lookup_unforced = {"tenants", "users", "api_tokens"}
                for tbl, (rls_on, rls_forced) in table_flags.items():
                    assert rls_on is True, f"Table {tbl} missing ENABLE ROW LEVEL SECURITY"
                    if tbl not in lookup_unforced:
                        assert rls_forced is True, f"Table {tbl} missing FORCE ROW LEVEL SECURITY"

            # 2. Seed Tenant A/B state: branding, pin, rotated DEK v1+v2, TOTP & artifact
            settings = load_settings().model_copy(
                update={
                    "database_url": pg_url,
                    "artifact_uri": artifact_dir.as_uri(),
                    "auth": AuthSettings(
                        cookie_secure=False,
                        session_ttl_seconds=3600,
                        secret_key="phase5-exit-backup-restore-secret-32b",  # noqa: S106
                    ),
                }
            )
            master_secret = resolve_secret_key(settings)
            totp_b32 = pyotp.random_base32()
            pw = "Phase5ExitPass123!"

            with system_session(sf) as sys_sess:
                trepo = TenantRepository(sys_sess)
                ta = trepo.create(name="p5-alpha").id
                tb = trepo.create(name="p5-beta").id
                sys_sess.commit()

            key_svc = TenantKeyService(session_factory=sf, master_secret=master_secret)
            v1_ct, ver1 = key_svc.encrypt_for_tenant(
                tenant_id=ta,
                plaintext=b"historical-v1-backup-payload",
                purpose="artifact",
            )
            assert ver1 == 1

            uid_a = uuid.uuid4()
            with tenant_session(sf, ta) as sa:
                sa.add(
                    UserORM(
                        id=uid_a,
                        tenant_id=ta,
                        email="p5-admin@alpha.example",
                        name="P5 Admin",
                        role=Role.ADMIN,
                        password_hash=hash_password(pw),
                    )
                )
                proj_a = ProjectORM(
                    id=uuid.uuid4(),
                    tenant_id=ta,
                    kind="application",
                    name="p5-resilience-app",
                    settings={
                        "rule_pack_pin": {
                            "pinned_combined_hash": "a" * 64,
                            "pinned_packs": {"starter-stride": "v1"},
                        }
                    },
                    created_by=uid_a,
                )
                sa.add(proj_a)
                sa.commit()
                proj_id = proj_a.id

            # Write encrypted v1 blob to content-addressed artifact store + rotate key to v2
            store = FilesystemArtifactStore(artifact_uri=artifact_dir.as_uri())
            stored_art = store.put_bytes(tenant_id=ta, content=v1_ct)

            # Set user TOTP using v1 first, then rotate to v2 so user TOTP upgrades & v1 retires
            totp_v1_ct, _ = key_svc.encrypt_for_tenant(
                tenant_id=ta,
                plaintext=totp_b32.encode("utf-8"),
                purpose="totp",
            )
            with tenant_session(sf, ta) as sa:
                user_row = sa.get(UserORM, uid_a)
                assert user_row is not None
                user_row.totp_secret_enc = totp_v1_ct
                sa.commit()

            rot = key_svc.rotate_key(tenant_id=ta, actor_user_id=uid_a)
            assert rot.new_key.key_version == 2

            # 3. Back up DB (pg_dump -Fc) and artifact store ZIP, then WIPE BOTH completely
            dump_cmd = (
                f"PGPASSWORD='{container.password}' pg_dump "
                f"-U {container.username} -d {container.dbname} -Fc -f /tmp/p5_exit.dump"
            )
            dump_res = container.exec(["sh", "-c", dump_cmd])
            assert dump_res.exit_code == 0, dump_res.output.decode("utf-8", errors="replace")

            shutil.make_archive(str(backup_zip.with_suffix("")), "zip", str(artifact_dir))
            assert backup_zip.is_file()

            shutil.rmtree(artifact_dir)
            assert not artifact_dir.exists()
            downgrade_database(pg_url, include_vuln=True, revision="base")
            upgrade_database(pg_url, include_vuln=True)

            # 4. Restore artifact store and database from backups
            artifact_dir.mkdir(parents=True, exist_ok=True)
            shutil.unpack_archive(str(backup_zip), str(artifact_dir), "zip")
            restore_cmd = (
                f"PGPASSWORD='{container.password}' pg_restore "
                f"-U {container.username} -d {container.dbname} "
                "--clean --if-exists --no-owner /tmp/p5_exit.dump"
            )
            restore_res = container.exec(["sh", "-c", restore_cmd])
            assert restore_res.exit_code == 0, restore_res.output.decode("utf-8", errors="replace")

            # 5. Verify post-restore decryption of retired v1 artifact + v2 TOTP login + RLS
            assert store.exists(stored_art.storage_uri)
            restored_bytes = store.get_bytes(stored_art.storage_uri)
            pt_v1, restored_ver = key_svc.decrypt_for_tenant(
                tenant_id=ta,
                ciphertext=restored_bytes,
                purpose="artifact",
            )
            assert pt_v1 == b"historical-v1-backup-payload"
            assert restored_ver == 1

            app = create_app(settings)
            c_admin = TestClient(app)
            login_resp = c_admin.post(
                "/api/v1/auth/login",
                json={
                    "email": "p5-admin@alpha.example",
                    "password": pw,
                    "totp_code": pyotp.TOTP(totp_b32).now(),
                },
            )
            assert login_resp.status_code == 200, login_resp.text
            keys_resp = c_admin.get("/api/v1/settings/keys")
            assert keys_resp.status_code == 200
            assert {k["key_version"]: k["status"] for k in keys_resp.json()["items"]} == {
                1: "retired",
                2: "active",
            }
            pin_resp = c_admin.get(f"/api/v1/projects/{proj_id}/rule-pack-pin")
            assert pin_resp.status_code == 200
            assert pin_resp.json()["pinned_combined_hash"] == "a" * 64

            # Cross-tenant isolation holds strictly after restore
            with tenant_session(sf, tb) as sb:
                assert sb.execute(text("SELECT id FROM projects")).fetchall() == []
                assert sb.execute(text("SELECT id FROM tenant_keys")).fetchall() == []
                with pytest.raises((ProgrammingError, IntegrityError)) as exc_info:
                    sb.execute(
                        text(
                            "INSERT INTO tenant_keys "
                            "(id, tenant_id, key_version, algorithm, wrapped_dek, "
                            "dek_fingerprint, status) VALUES "
                            "(:id, :tid, 77, 'AES-256-GCM', :w, '0011223344556677', 'retired')"
                        ),
                        {"id": uuid.uuid4(), "tid": ta, "w": b"z" * 28},
                    )
                    sb.flush()
                assert isinstance(exc_info.value.orig, InsufficientPrivilege)
        finally:
            engine.dispose()

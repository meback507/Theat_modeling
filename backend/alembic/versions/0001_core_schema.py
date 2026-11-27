"""Core schema, enumerations, evidence constraints, and RLS policies.

Mirrors docs/spec/03-DATA-MODEL.md sections 1, 2, and 4.
Requirements: FR-A-6, FR-M-1, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_core"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES = [
    "users",
    "project_members",
    "api_tokens",
    "projects",
    "inputs",
    "runs",
    "run_inputs",
    "run_stages",
    "model_versions",
    "nodes",
    "edges",
    "facts",
    "evidence",
    "assumptions",
    "gate_items",
    "threats",
    "threat_targets",
    "threat_facts",
    "threat_tags",
    "controls_applied",
    "requirements",
    "test_cases",
    "comments",
    "audit_log",
    "llm_calls",
    "settings",
]

KB_TABLES = [
    "kb_sources",
    "kb_items",
    "kb_mappings",
    "rule_packs",
]


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS citext")
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tmp_runtime') THEN
                CREATE ROLE tmp_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOLOGIN;
            END IF;
            EXECUTE format('GRANT tmp_runtime TO %I', current_user);
        END
        $$;
        """
    )

    op.execute("CREATE TYPE source_type AS ENUM ('deterministic', 'llm', 'human', 'imported')")
    op.execute("CREATE TYPE fact_status AS ENUM ('proposed', 'confirmed', 'rejected', 'unknown')")
    op.execute("CREATE TYPE confidence_band AS ENUM ('low', 'medium', 'high')")
    op.execute(
        "CREATE TYPE threat_state AS ENUM ('proposed', 'accepted', 'rejected', "
        "'needs_info', 'mitigated', 'verified', 'risk_accepted')"
    )
    op.execute("CREATE TYPE verification_state AS ENUM ('verified', 'plausible', 'needs_info')")
    op.execute(
        "CREATE TYPE run_status AS ENUM ("
        "'created', 'queued', 'ingesting', 'modeling', 'awaiting_gate', "
        "'threat_generation', 'verifying', 'scoring', 'completed', "
        "'failed', 'cancelled', 'budget_exceeded')"
    )
    op.execute(
        "CREATE TYPE layer AS ENUM ("
        "'business_context', 'design_code', 'data', 'identity_access', "
        "'apis_integrations', 'supply_chain', 'deployment_env', 'operations', 'ai_components')"
    )
    op.execute("CREATE TYPE severity AS ENUM ('info', 'low', 'medium', 'high', 'critical')")
    op.execute(
        "CREATE TYPE role AS ENUM ('admin', 'security_lead', 'analyst', 'viewer', 'ci_client')"
    )

    op.execute(
        """
        CREATE TABLE tenants (
            id uuid PRIMARY KEY,
            name text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE users (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            email citext UNIQUE NOT NULL,
            name text,
            password_hash text,
            totp_secret_enc bytea,
            role role NOT NULL DEFAULT 'analyst',
            is_active boolean NOT NULL DEFAULT true,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE project_members (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL,
            user_id uuid NOT NULL,
            role role NOT NULL,
            PRIMARY KEY (project_id, user_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE api_tokens (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            user_id uuid NOT NULL,
            name text,
            token_hash text NOT NULL,
            scopes text[] NOT NULL,
            expires_at timestamptz,
            last_used_at timestamptz
        )
        """
    )

    op.execute(
        """
        CREATE TABLE projects (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            kind text NOT NULL CONSTRAINT ck_projects_kind
                CHECK (kind IN ('application', 'estate')),
            name text NOT NULL,
            purpose text,
            scope jsonb NOT NULL DEFAULT '{}'::jsonb,
            exposure text,
            data_sensitivity text[],
            threat_actors text[],
            compliance text[],
            methodology text,
            taxonomies text[],
            risk_method text NOT NULL DEFAULT 'qualitative_matrix',
            business_rules jsonb NOT NULL DEFAULT '[]'::jsonb,
            settings jsonb NOT NULL DEFAULT '{}'::jsonb,
            archived boolean NOT NULL DEFAULT false,
            created_by uuid,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE inputs (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            kind text NOT NULL,
            approach text CONSTRAINT ck_inputs_approach
                CHECK (approach IN ('code', 'artifact', 'shared')),
            sha256 text NOT NULL,
            size_bytes bigint,
            storage_uri text NOT NULL,
            meta jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_by uuid,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE runs (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            approach text NOT NULL,
            status run_status NOT NULL DEFAULT 'created',
            config jsonb NOT NULL DEFAULT '{}'::jsonb,
            baseline_version_id uuid,
            result_version_id uuid,
            tokens_in bigint NOT NULL DEFAULT 0,
            tokens_out bigint NOT NULL DEFAULT 0,
            cost_usd numeric(12, 4) NOT NULL DEFAULT 0,
            error jsonb,
            created_by uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            finished_at timestamptz
        )
        """
    )

    op.execute(
        """
        CREATE TABLE run_inputs (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            input_id uuid NOT NULL REFERENCES inputs(id) ON DELETE CASCADE,
            PRIMARY KEY (run_id, input_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE run_stages (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            stage text NOT NULL,
            status text NOT NULL,
            input_hash text,
            started_at timestamptz,
            ended_at timestamptz,
            counts jsonb NOT NULL DEFAULT '{}'::jsonb,
            tokens_in bigint NOT NULL DEFAULT 0,
            tokens_out bigint NOT NULL DEFAULT 0,
            cost_usd numeric(12, 4) NOT NULL DEFAULT 0,
            warnings jsonb NOT NULL DEFAULT '[]'::jsonb,
            CONSTRAINT uq_run_stages_idempotency UNIQUE (run_id, stage, input_hash)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE model_versions (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            parent_id uuid,
            run_id uuid,
            label text,
            is_confirmed boolean NOT NULL DEFAULT false,
            completeness jsonb NOT NULL DEFAULT '{}'::jsonb,
            coverage_report jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE nodes (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            stable_key text NOT NULL,
            type text NOT NULL,
            name text NOT NULL,
            parent_node_id uuid,
            attrs jsonb NOT NULL DEFAULT '{}'::jsonb,
            content_hash text NOT NULL,
            layer layer,
            CONSTRAINT uq_nodes_version_key UNIQUE (version_id, stable_key)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE edges (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            stable_key text NOT NULL,
            type text NOT NULL,
            src_node_id uuid NOT NULL,
            dst_node_id uuid NOT NULL,
            attrs jsonb NOT NULL DEFAULT '{}'::jsonb,
            content_hash text NOT NULL,
            CONSTRAINT uq_edges_version_key UNIQUE (version_id, stable_key)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE facts (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            subject_kind text NOT NULL CONSTRAINT ck_facts_subject
                CHECK (subject_kind IN ('node', 'edge', 'project')),
            subject_id uuid NOT NULL,
            key text NOT NULL,
            value jsonb NOT NULL,
            source_type source_type NOT NULL,
            extractor text,
            extractor_version text,
            confidence numeric(3, 2) NOT NULL CONSTRAINT ck_facts_confidence
                CHECK (confidence BETWEEN 0 AND 1),
            band confidence_band NOT NULL,
            status fact_status NOT NULL DEFAULT 'proposed',
            searched jsonb,
            layer layer,
            locked boolean NOT NULL DEFAULT false,
            first_seen_version uuid,
            last_seen_version uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_facts_unknown_requires_searched CHECK (
                status <> 'unknown' OR (searched IS NOT NULL AND jsonb_typeof(searched) = 'array')
            ),
            CONSTRAINT ck_facts_absent_requires_searched CHECK (
                value <> 'false'::jsonb OR (
                    searched IS NOT NULL
                    AND jsonb_typeof(searched) = 'array'
                    AND jsonb_array_length(searched) > 0
                )
            )
        )
        """
    )

    op.execute(
        """
        CREATE TABLE evidence (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            owner_kind text NOT NULL CONSTRAINT ck_evidence_owner_kind
                CHECK (owner_kind IN ('fact', 'threat', 'node', 'edge', 'finding')),
            owner_id uuid NOT NULL,
            kind text NOT NULL CONSTRAINT ck_evidence_kind
                CHECK (kind IN ('file', 'diagram', 'document', 'answer', 'scanner')),
            ref text NOT NULL,
            range jsonb,
            input_id uuid,
            content_hash text,
            excerpt_redacted text CONSTRAINT ck_evidence_excerpt_len CHECK (
                excerpt_redacted IS NULL OR char_length(excerpt_redacted) <= 600
            )
        )
        """
    )

    op.execute(
        """
        CREATE TABLE assumptions (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            fact_id uuid NOT NULL REFERENCES facts(id) ON DELETE CASCADE,
            reason text NOT NULL,
            confirmed_by uuid,
            confirmed_at timestamptz
        )
        """
    )

    op.execute(
        """
        CREATE TABLE gate_items (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            fact_id uuid,
            node_id uuid,
            reason text NOT NULL,
            priority numeric(6, 3) NOT NULL,
            state text NOT NULL DEFAULT 'open' CONSTRAINT ck_gate_items_state CHECK (
                state IN ('open', 'confirmed', 'edited', 'rejected', 'unknown')
            ),
            resolved_by uuid,
            resolved_at timestamptz
        )
        """
    )

    op.execute(
        """
        CREATE TABLE threats (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            threat_key text NOT NULL,
            title text NOT NULL,
            scenario text NOT NULL,
            weakness_class text,
            attack_vector text,
            layer layer NOT NULL,
            state threat_state NOT NULL DEFAULT 'proposed',
            verification verification_state NOT NULL,
            confidence numeric(3, 2) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
            likelihood smallint,
            impact smallint,
            risk_score numeric(5, 2),
            risk_level severity,
            risk_factors jsonb,
            risk_rationale text,
            risk_override jsonb,
            residual_risk severity,
            unconfirmed_model boolean NOT NULL DEFAULT false,
            assignee uuid,
            due_date date,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_threats_version_key UNIQUE (version_id, threat_key)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE threat_targets (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            threat_id uuid NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
            target_kind text NOT NULL,
            target_id uuid NOT NULL,
            PRIMARY KEY (threat_id, target_kind, target_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE threat_facts (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            threat_id uuid NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
            fact_id uuid NOT NULL REFERENCES facts(id) ON DELETE CASCADE,
            PRIMARY KEY (threat_id, fact_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE threat_tags (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            threat_id uuid NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
            scheme text NOT NULL,
            code text NOT NULL,
            PRIMARY KEY (threat_id, scheme, code)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE controls_applied (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            threat_id uuid NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
            control_id text NOT NULL,
            status text,
            evidence_fact_id uuid,
            PRIMARY KEY (threat_id, control_id)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE requirements (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            threat_id uuid,
            title text NOT NULL,
            body text,
            standard_ref text,
            status text NOT NULL DEFAULT 'open',
            owner uuid,
            due_date date
        )
        """
    )

    op.execute(
        """
        CREATE TABLE test_cases (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            threat_id uuid NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
            kind text,
            title text,
            spec jsonb NOT NULL,
            status text NOT NULL DEFAULT 'draft'
        )
        """
    )

    op.execute(
        """
        CREATE TABLE comments (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            target_kind text,
            target_id uuid,
            author uuid,
            body text,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE audit_log (
            id bigserial PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            actor uuid,
            action text NOT NULL,
            target_kind text,
            target_id uuid,
            summary jsonb,
            at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE llm_calls (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            run_id uuid,
            stage text,
            prompt_id text NOT NULL,
            prompt_version text NOT NULL,
            model text NOT NULL,
            job_class text,
            tokens_in integer,
            tokens_out integer,
            cost_usd numeric(10, 5),
            cache_hit boolean,
            validation text,
            redactions jsonb,
            latency_ms integer,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE settings (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            key text NOT NULL,
            value jsonb NOT NULL,
            PRIMARY KEY (tenant_id, key)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE kb_sources (
            id text PRIMARY KEY,
            name text,
            version text,
            license text,
            imported_at timestamptz DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE kb_items (
            source_id text NOT NULL REFERENCES kb_sources(id) ON DELETE CASCADE,
            code text NOT NULL,
            title text,
            body jsonb,
            PRIMARY KEY (source_id, code)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE kb_mappings (
            from_source text NOT NULL,
            from_code text NOT NULL,
            to_source text NOT NULL,
            to_code text NOT NULL,
            kind text NOT NULL,
            PRIMARY KEY (from_source, from_code, to_source, to_code, kind)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE rule_packs (
            id text NOT NULL,
            version text NOT NULL,
            manifest_hash text,
            enabled boolean,
            PRIMARY KEY (id, version)
        )
        """
    )

    # Deferred constraint triggers for evidence-required-unless-unknown
    op.execute(
        """
        CREATE OR REPLACE FUNCTION tmp_check_fact_evidence() RETURNS trigger AS $$
        BEGIN
            IF NEW.status <> 'unknown' THEN
                IF NOT EXISTS (
                    SELECT 1 FROM evidence e
                    WHERE e.tenant_id = NEW.tenant_id
                      AND e.owner_kind = 'fact'
                      AND e.owner_id = NEW.id
                ) THEN
                    RAISE EXCEPTION 'Fact % with status % requires at least one evidence row',
                        NEW.id, NEW.status USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;

        CREATE CONSTRAINT TRIGGER trg_facts_require_evidence
        AFTER INSERT OR UPDATE ON facts
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION tmp_check_fact_evidence();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION tmp_check_threat_evidence() RETURNS trigger AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM evidence e
                WHERE e.tenant_id = NEW.tenant_id
                  AND e.owner_kind = 'threat'
                  AND e.owner_id = NEW.id
            ) THEN
                RAISE EXCEPTION 'Threat % requires at least one evidence row',
                    NEW.id USING ERRCODE = '23514';
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;

        CREATE CONSTRAINT TRIGGER trg_threats_require_evidence
        AFTER INSERT OR UPDATE ON threats
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION tmp_check_threat_evidence();
        """
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION tmp_check_evidence_orphan() RETURNS trigger AS $$
        BEGIN
            IF OLD.owner_kind = 'fact' AND (
                TG_OP = 'DELETE' OR NEW.owner_kind <> 'fact' OR NEW.owner_id <> OLD.owner_id
            ) THEN
                IF EXISTS (
                    SELECT 1 FROM facts f
                    WHERE f.id = OLD.owner_id
                      AND f.tenant_id = OLD.tenant_id
                      AND f.status <> 'unknown'
                ) AND NOT EXISTS (
                    SELECT 1 FROM evidence e
                    WHERE e.owner_kind = 'fact'
                      AND e.owner_id = OLD.owner_id
                      AND e.tenant_id = OLD.tenant_id
                ) THEN
                    RAISE EXCEPTION 'Cannot remove last evidence for fact %',
                        OLD.owner_id USING ERRCODE = '23514';
                END IF;
            ELSIF OLD.owner_kind = 'threat' AND (
                TG_OP = 'DELETE' OR NEW.owner_kind <> 'threat' OR NEW.owner_id <> OLD.owner_id
            ) THEN
                IF EXISTS (
                    SELECT 1 FROM threats t
                    WHERE t.id = OLD.owner_id
                      AND t.tenant_id = OLD.tenant_id
                ) AND NOT EXISTS (
                    SELECT 1 FROM evidence e
                    WHERE e.owner_kind = 'threat'
                      AND e.owner_id = OLD.owner_id
                      AND e.tenant_id = OLD.tenant_id
                ) THEN
                    RAISE EXCEPTION 'Cannot remove last evidence for threat %',
                        OLD.owner_id USING ERRCODE = '23514';
                END IF;
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql;

        CREATE CONSTRAINT TRIGGER trg_evidence_require_owner_integrity
        AFTER DELETE OR UPDATE ON evidence
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION tmp_check_evidence_orphan();
        """
    )

    # Row-level security for tenants and every tenant-scoped table
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON tenants
        USING (id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        """
    )
    op.execute("GRANT SELECT ON tenants TO tmp_runtime")

    for tbl in TENANT_TABLES:
        op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {tbl}
            USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
            """
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {tbl} TO tmp_runtime")

    for kb_tbl in KB_TABLES:
        op.execute(f"GRANT SELECT ON {kb_tbl} TO tmp_runtime")

    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tmp_runtime")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_evidence_require_owner_integrity ON evidence")
    op.execute("DROP TRIGGER IF EXISTS trg_threats_require_evidence ON threats")
    op.execute("DROP TRIGGER IF EXISTS trg_facts_require_evidence ON facts")
    op.execute("DROP FUNCTION IF EXISTS tmp_check_evidence_orphan()")
    op.execute("DROP FUNCTION IF EXISTS tmp_check_threat_evidence()")
    op.execute("DROP FUNCTION IF EXISTS tmp_check_fact_evidence()")

    for kb_tbl in reversed(KB_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {kb_tbl} CASCADE")

    for tbl in reversed(TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {tbl} CASCADE")

    op.execute("DROP TABLE IF EXISTS tenants CASCADE")

    for enum_name in (
        "role",
        "severity",
        "layer",
        "run_status",
        "verification_state",
        "threat_state",
        "confidence_band",
        "fact_status",
        "source_type",
    ):
        op.execute(f"DROP TYPE IF EXISTS {enum_name}")

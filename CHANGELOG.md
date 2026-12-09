# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

- Defaulted blank repository ref to `HEAD` in [ProjectPrimitives.tsx](file:///d:/threat-model-platform-spec/frontend/src/components/projects/ProjectPrimitives.tsx) & [schemas/projects.py](file:///d:/threat-model-platform-spec/backend/src/tmp/api/schemas/projects.py), omitted `--branch` for `HEAD` and surfaced token-redacted clone error details in [acquire.py](file:///d:/threat-model-platform-spec/backend/src/tmp/ingestion/code/acquire.py), and supported optional `env:` prefix in `resolve_repo_https_token` ([stage.py](file:///d:/threat-model-platform-spec/backend/src/tmp/ingestion/code/stage.py)) (`FR-C-1`, `DEC-0074`).
- Added `TMP_GIT_ALLOWLIST` and `TMP_WORKSPACE_ROOT` env overrides ([config.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/common/config.py)), validated descriptor `token_ref` lookup via `resolve_repo_https_token` in [stage.py](file:///d:/threat-model-platform-spec/backend/src/tmp/ingestion/code/stage.py), POSIX `Username` (`x-access-token`) handling in `_create_askpass_script` ([acquire.py](file:///d:/threat-model-platform-spec/backend/src/tmp/ingestion/code/acquire.py)), and `deploy/docker-compose.yml` + `.env.example` forwarding for `TMP_GIT_ALLOWLIST`, `TMP_WORKSPACE_ROOT`, `GIT_TOKEN`, and `GITHUB_TOKEN` (`FR-C-1`, `DEC-0073`).
- Clarified 1-based line-number (never character-offset) units for `quote_location` in [P-VERIFY-THREAT/v1.md](file:///d:/threat-model-platform-spec/backend/prompts/P-VERIFY-THREAT/v1.md), [P-VERIFY-THREAT/schema.json](file:///d:/threat-model-platform-spec/backend/prompts/P-VERIFY-THREAT/schema.json), and validation retry feedback ([gateway.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/llm/gateway.py)) after live Gemini connectivity testing (`DEC-0072`).

### First-Time Administrator UI Setup (`FR-A-1`, `FR-A-5`)
- Added `AuthService.needs_initial_setup` and advisory-locked `AuthService.bootstrap_initial_admin` ([auth_service.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/model/auth_service.py)), plus `GET /api/v1/auth/setup-status` and fail-closed `POST /api/v1/auth/bootstrap` (`201`, `@audited`, returns `409 Conflict` once any user exists) in [routers/auth.py](file:///d:/threat-model-platform-spec/backend/src/tmp/api/routers/auth.py) & [schemas/auth.py](file:///d:/threat-model-platform-spec/backend/src/tmp/api/schemas/auth.py).
- Updated [api/auth.ts](file:///d:/threat-model-platform-spec/frontend/src/api/auth.ts) and [LoginScreen.tsx](file:///d:/threat-model-platform-spec/frontend/src/features/auth/LoginScreen.tsx) to automatically present a **Create Administrator Account** form on fresh zero-user deployments, validate password confirmation, create the initial Admin user + session, and sign straight in (`DEC-0071`).

### LLM Settings End-to-End Wiring — UI Job-Class Models, Gemini Gateway Normalization & Worker DB Merge (`FR-S-1`, `FR-L-1`, `FR-L-2`)
- Added shared `merge_llm_settings` ([capabilities.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/common/capabilities.py)) and `load_effective_llm_settings` ([platform_settings.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/model/platform_settings.py)) so all pipeline stages and services (`ingestion/code/stage.py`, `ingestion/artifacts/stage.py`, `engine/stage.py`, `engine/scoring.py`, `engine/rule_learning.py`, `verification/stage.py`, `outputs/service.py`, `vuln/service.py`) resolve UI-saved Postgres LLM providers and models rather than falling back to static YAML defaults.
- Updated [gateway.py](file:///d:/threat-model-platform-spec/backend/src/tmp/core/llm/gateway.py) to auto-prefix `gemini/` and strip duplicate `/v1beta` suffixes for `gemini` providers, updated `_run_canned_llm_test` ([container.py](file:///d:/threat-model-platform-spec/backend/src/tmp/api/deps/container.py)) to reject unconfigured `"configured-in-settings"` models clearly, and added optional `${GEMINI_API_KEY:-}` / `${OPENAI_API_KEY:-}` / `${ANTHROPIC_API_KEY:-}` / `${LLM_API_KEY:-}` forwarding to `api` and `worker-engine` in [deploy/docker-compose.yml](file:///d:/threat-model-platform-spec/deploy/docker-compose.yml) (plus commented hints in [.env.example](file:///d:/threat-model-platform-spec/.env.example)).
- Updated [SettingsScreen.tsx](file:///d:/threat-model-platform-spec/frontend/src/features/settings/SettingsScreen.tsx) to default new providers to `primary`, validate uppercase env var names inline before submission, and expose editable **Models per job class** (`extraction`, `reasoning`, `vision`, `reporting`) per `FR-S-1` (`DEC-0069`).
- Added root [compose.yaml](file:///d:/threat-model-platform-spec/compose.yaml) (`name: deploy`, `include: [deploy/docker-compose.yml]`) and updated [README.md](file:///d:/threat-model-platform-spec/README.md) so plain `docker compose up` works directly from the repository root while reusing the `deploy` project and volumes (`DEC-0070`).

### Deployment Hardening — Docker Stack Asset Bundling, Auto-Migrate & Live Boot Verification (`US-7`, `NFR-10`)
- Fixed [backend/Dockerfile](file:///d:/threat-model-platform-spec/backend/Dockerfile) to copy `kb/`, `prompts/`, and `rules/`, install `tmp` editably so `parents[4]` runtime asset/config lookups resolve to `/app`, create UID `10001`-owned `/data/artifacts`, and default `HOME=/tmp`; updated [frontend/Dockerfile](file:///d:/threat-model-platform-spec/frontend/Dockerfile) to `npm ci` and added root [.dockerignore](file:///d:/threat-model-platform-spec/.dockerignore).
- Added `migrate` init service, shared `artifact_data` volume, `api` healthcheck, and `TMP_SECRET_KEY` / `TMP_COOKIE_SECURE` / `TMP_ARTIFACT_URI` wiring in [deploy/docker-compose.yml](file:///d:/threat-model-platform-spec/deploy/docker-compose.yml) & [.env.example](file:///d:/threat-model-platform-spec/.env.example); verified full stack boot, DB/web readiness, admin bootstrap, login (`200 OK`), and Celery worker readiness (`DEC-0068`).

### Step 47 — Phase 5 Exit: Complete Self-Security Checklist, Backup/Restore & Dependency Audit (`NFR-1..14`)
- **Zero-CVE Dependency & License Reconciliation (`NFR-13`):** Resolved `dompurify` (`GHSA-qm7q-q8h9-jg8q`, `GHSA-hrxw-jjj6-2g2j`) cleanly via `"overrides": { "dompurify": "3.5.1" }` in `frontend/package.json` plus patch lockfile bumps (`cross-spawn@7.1.2`, `minimatch@11.0.10`) without downgrading `monaco-editor@0.58.0`; verified `0` vulnerabilities in both `pip_audit` and `npm audit` and reconciled `THIRD_PARTY.md`.
- **Browser/API Security Headers & Phase 5 Self-Threat Model:** Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` headers to FastAPI responses (`tmp/api/app.py`) and CSP + security headers to `deploy/Caddyfile`; authored `docs/security/self-threat-model-phase5.{md,json}` completing all 8 Self-security checklist items.
- **Live Backup/Restore & RLS Exhaustive Verification:** Added `backend/tests/unit/test_phase5_exit_security.py` and `backend/tests/integration/test_phase5_exit_backup_and_rls_pg.py` verifying forced RLS across every `tenant_id` table (`tenant_keys`, `draft_rules`, `vuln_*`), `allow_tools: false` across all 13 prompt packs, `metadata_only` redaction, and full PostgreSQL + artifact store wipe/restore recovery with retired & active DEKs intact (`DEC-0067`).

### Step F11 — Phase 5 UI Hardening Controls (`FR-A-2`, `FR-A-6`, `FR-D-8`, `FR-E-4`, `FR-K-3`, `FR-O-8`, `FR-S-2`, `FR-S-4`)
- **OIDC Login & Admin Hardening Panels:** Extended `LoginScreen` with OIDC provider discovery, PKCE authorize trigger, and callback code/state exchange; added Admin `Branding & keys` tab (`Phase5AdminPanels.tsx`) for report template branding, signed rule-pack verification, tenant DEK inventory & online rotation, tenant ops metrics summary, plus dry-run/execute retention sweep actions in `SettingsScreen`.
- **Hybrid Drift, Estate Posture & Rule Pinning (`Phase5ProjectPanels.tsx`):** Surfaced design-vs-code reconciliation findings and read-only linked IT Estate posture on `ProjectOverviewScreen`, plus active branding summary and project rule-pack version pinning on `ReportsExportsScreen`; verified 13/13 Vitest suites (`41/41` tests, 0 `axe-core` violations), ESLint 0 errors, strict `tsc -b`, and production Vite build (`DEC-0066`).

### Step 46 — Per-Tenant Encryption Keys, Online Rotation & Operational Sweeps (`FR-A-6`, `FR-S-2`, `FR-S-4`, `NFR-1`, `NFR-14`)
- **Envelope KMS & Per-Tenant Keys (`NFR-1`, `FR-A-6`, `NFR-14`):** Added `tmp.core.common.crypto` (HKDF-SHA256 KEK derivation, AES-256-GCM DEK wrapping bound to `(tenant_id, key_version)` AAD, versioned `TMPK1` payload framing), reversible Alembic migration `0009_tenant_keys` (`tenant_keys` table with partial active-version index + `FORCE ROW LEVEL SECURITY`), `TenantKeyORM`, and `TenantKeyService` supporting non-blocking online key rotation and legacy/active TOTP secret re-encryption wired into `AuthService`.
- **Operational Admin Controls (`FR-S-2`, `FR-S-4`):** Added Admin endpoints `GET /api/v1/settings/keys`, `POST /api/v1/settings/keys/rotate` (`settings.keys.rotated` audit log), `POST /api/v1/settings/retention/sweep` (triggering `apply_retention_policy` with `dry_run` toggle), and `GET /api/v1/ops/tenant-summary` (RLS-scoped operational metrics & active DEK version) (`DEC-0065`).

### Step 45 — Signed Rule Packs, Version Pinning & Output Template Branding (`FR-K-3`, `FR-O-8`, `FR-A-5`)
- **Rule Pack Signing & Pinning (`FR-K-3`):** Added canonical starter rule-pack manifest signing (`hmac-sha256` + `ed25519`) and verification (`sign_rule_pack_manifest`, `verify_rule_pack_manifest`, `assert_rule_pack_pin_matches`), `GET /api/v1/rules/packs/signature`, project pin settings endpoints (`GET/PUT /api/v1/projects/{project_id}/rule-pack-pin`), and strict pin enforcement inside `generate_candidates_for_run`.
- **Sanitized Report Branding (`FR-O-8`):** Added Admin-only per-tenant report branding (`GET/PUT /api/v1/settings/branding`, `settings.branding.updated` audit trail, control-character stripping, `#RRGGBB` accent color validation) and wired `ReportBranding` into Markdown, DOCX, and PDF exports via `OutputsService` while keeping `UNCONFIRMED MODEL` and `not_assessed` disclosures intact (`DEC-0064`).

### Step 44 — Hybrid Design-vs-Code Reconciliation, Drift Alerts & Linked Estate References (`FR-D-8`, `FR-R-7`, `FR-E-4`)
- Created `backend/src/tmp/verification/hybrid.py` (`reconcile_hybrid_design_vs_code`, `reconcile_version_hybrid_drift_in_session`, `get_version_hybrid_drift`) identifying undocumented code endpoints, unimplemented design components, fact value drifts, and flow drifts.
- Integrated hybrid drift detection and `"design_vs_code.drift"` notifications (`NotificationORM` + `ALLOWED_WEBHOOK_EVENTS`) into `execute_verifying_stage` (`verification/stage.py`) and added `GET /api/v1/versions/{version_id}/hybrid-drift` (`api/routers/versions.py`).
- Created `backend/src/tmp/estate/links.py` (`resolve_estate_link_inheritance`) and extended `EstateService` + `api/routers/estate.py` with `PUT /api/v1/estate/projects/{estate_id}/app-links/{app_id}` and `GET/DELETE /api/v1/estate/app-links/{app_id}` for read-only inherited estate exposure & attack paths.
- Added unit tests (`test_FR_D_8_R_7_E_4_hybrid_and_links.py`) and PostgreSQL RLS integration tests (`test_FR_D_8_R_7_E_4_hybrid_and_links_pg.py`).

### Step 43 — Generic OIDC Login Adapter (`FR-A-2`, `FR-A-5`)
- Added `OidcSettings` (`enabled=false` default, `client_secret_env` / `shared_hs256_secret_env` env refs only) inside `backend/src/tmp/core/common/config.py`.
- Created `backend/src/tmp/core/model/oidc.py` providing signed PKCE S256 state challenges, single-use replay prevention (`OidcReplayStore`), cryptographic `RS256` JWKS and `HS256` ID-token signature/claim verification (rejecting `alg=none`, expired/wrong `iss`/`aud`/`nonce`, and unverified emails), `HttpxOidcAdapter`, and safe JIT role clamping.
- Extended `AuthService` (`get_oidc_public_config`, `begin_oidc_login`, `authenticate_oidc`) and `backend/src/tmp/api/routers/auth.py` with `GET /api/v1/auth/oidc/{config,authorize}` and `POST /api/v1/auth/oidc/callback` (`404` when disabled, `HttpOnly` + CSRF cookies, `auth.oidc_login` audit logs).
- Added unit tests (`test_FR_A_2_oidc_adapter.py`) and PostgreSQL RLS integration tests (`test_FR_A_2_A_5_oidc_auth_pg.py`).

### Step 42 — Phase 4 Exit: Reference IT Estate Evaluation & Security Review (`FR-IT-1..8`)
- Created synthetic reference IT Estate benchmark `eval/synthetic/ref_it_estate/` (`scope.json`, `edge_firewall.csv`, `iac_network.tf`, `ad_entra.json`, `cmdb.csv`, `cloud_snapshot.json`, `flow_logs.csv`) and gold ground truth `eval/gold/ref_it_estate/expected.json`.
- Created offline estate benchmark runner `eval/estate_runner.py` (`evaluate_estate_benchmark`), verifying `1.0` attack-path recall, top-path ranking accuracy, `1.0` design-vs-observed conflict accuracy, `1.0` coverage/evidence/stability, and mandatory `OPAQUE_APP_DISCLAIMER` + ranked-path-first compliance.
- Authored Phase 4 security addendum `docs/security/self-threat-model-phase4.md` and added exit evaluation + adversarial/redaction tests `backend/tests/unit/test_phase4_exit_estate_eval.py`.

### Step F10 — IT Estate UI Workspace (`S16`, `FR-IT-1..8`)
- Added typed Estate API client in `frontend/src/api/estate.ts`.
- Built S16 IT Estate workspace in `frontend/src/features/estate/EstateScreen.tsx` and `frontend/src/features/estate/EstateTabs.tsx` with all 6 tabs (`Overview`, `Sources`, `Graph`, `Attack paths`, `Coverage map`, `Reports`), prominent `OPAQUE_APP_DISCLAIMER` banner, opaque-asset / design-vs-observed conflict badges, unknown `searched[]` markers, ranked attack-path hop inspector, loading/empty/error/permission-denied/disabled states, and strict design-token styling.
- Wired `/estate` route and feature-flag nav visibility (`GET /api/v1/estate/catalog` probe) in `frontend/src/App.tsx`.
- Added Vitest + `axe-core` UI test suite `frontend/src/features/estate/EstateScreen.test.tsx`.

### Step 41 — IT Estate ATT&CK Control Coverage Map, Ranked-Path Exports & Boundary Verification (`FR-IT-5`, `FR-IT-6`, `FR-IT-8`)
- Created `backend/src/tmp/estate/coverage.py` (`build_estate_attack_coverage_map`) classifying ATT&CK techniques strictly into `covered`, `partial`, `gap`, or `unknown` (preserving non-empty `searched[]` and never defaulting unknown controls to safe).
- Created `backend/src/tmp/estate/exports.py` (`render_estate_export`) rendering ranked-attack-path-first `md`, `json`, and CSV-formula-safe `csv` exports prominently embedding `OPAQUE_APP_DISCLAIMER`.
- Extended `EstateService` (sharing `_compute_snapshot_paths`), `backend/src/tmp/api/schemas/estate.py`, and `backend/src/tmp/api/routers/estate.py` with `GET /api/v1/estate/projects/{id}/coverage-map`, `POST /api/v1/estate/projects/{id}/exports`, and `GET /api/v1/estate/projects/{id}/exports/{export_id}/download`.
- Added unit tests (`test_FR_IT_5_6_8_estate_coverage_and_exports.py`, including AST boundary verification) and PostgreSQL RLS integration tests (`test_FR_IT_5_6_8_estate_coverage_exports_pg.py`).

### Step 40 — Recursive-CTE Estate Attack-Path Engine & ATT&CK Ranking (`FR-IT-4`, `FR-IT-8`)
- Added cycle-safe PostgreSQL recursive CTE query `GraphQueryService.find_estate_attack_paths` (`EstateRawPath`) in `backend/src/tmp/core/model/graph_queries.py`.
- Created `backend/src/tmp/estate/paths.py` for entry/crown-jewel identification, ATT&CK technique mapping, gap penalties (never downgrading on `unknown` facts), and deterministic composite ranking (`score_cte_estate_paths`, `rank_estate_paths_in_memory`).
- Extended `EstateService`, `backend/src/tmp/api/schemas/estate.py`, and `backend/src/tmp/api/routers/estate.py` with `GET /api/v1/estate/projects/{project_id}/{paths,graph,threats}`.
- Added unit tests (`test_FR_IT_4_8_estate_attack_paths.py`) and PostgreSQL CTE integration tests (`test_FR_IT_4_8_estate_paths_cte_pg.py`).

### Step 39 — IT Estate Multi-Source Ingestors & Pipeline Persistence (`FR-IT-2`, `FR-IT-6`, `FR-IT-7`)

- **Offline Static IT Estate Ingestors (`tmp.estate.ingestors`, `87%+` coverage):**
  - Implemented bounded, UTF-8/CSV/JSON-validated parsers for all 6 required sources (`firewall`, `ad_entra`, `cmdb`, `cloud_snapshot`, `flow_log`, and `iac` delegating directly to `extract_deployment_artifacts`), keeping missing MFA/control attributes explicitly `unknown` with non-empty `searched[]`, preserving `Redactor`-scrubbed evidence, and locking `application_asset` CMDB records strictly to `opaque=true`, `application_depth="none"`.
  - Implemented `merge_estate_ingestions` detecting `design`-vs-`observed` fact conflicts across multi-source runs (`FR-IT-7`).
- **Estate Source Upload & Pipeline Persistence (`tmp.estate.service`, `api/routers/estate.py`, `api/schemas/estate.py`):**
  - Added `GET/POST /api/v1/estate/projects/{id}/sources` (`@audited`, rate-limited multipart upload stored in `ArtifactStore` + `inputs`) and `POST /api/v1/estate/projects/{id}/runs` persisting `runs`, `model_versions`, `nodes`, `edges`, and dual `design`/`observed` `facts` under PostgreSQL RLS (`90%+` `tmp.estate` coverage, `DEC-0057`).

### Step 38 — IT Estate Scope, Node/Edge Catalog, Provenance & Opaque App Guards (`FR-IT-1`, `FR-IT-3`, `FR-IT-6`, `FR-IT-7`)

- **Estate Catalog & Guards (`tmp.estate.catalog`, `93%` coverage):**
  - Defined canonical IT Estate node types (`server`, `workstation`, `subnet`, `firewall`, `identity_provider`, `privileged_account`, `cloud_account`, `cluster`, `saas_tenant`, `application_asset`) and edge types (`reachability`, `permission_trust`, `admin_access`, `data_flow`).
  - Implemented `EstateScope` validation (`sites`, `networks`, `accounts`, `environment_type`, `crown_jewels`, `data_classes`), `design`-vs-`observed` provenance tagging/conflict detection (`annotate_estate_fact`, `detect_design_vs_observed_conflicts`), and opaque application asset depth guards (`build_opaque_application_asset`, `validate_estate_fact_subject_depth`, `OPAQUE_APP_DISCLAIMER`).
- **Feature-Flagged Estate API (`tmp.estate.service`, `api/routers/estate.py`, `api/schemas/estate.py`):**
  - Added optional `kind` filtering in `ProjectService.list_projects` and built `EstateService` + `@audited` endpoints `GET /api/v1/estate/catalog`, `POST/GET /api/v1/estate/projects`, and `GET /api/v1/estate/projects/{id}` gated behind `features.estate` (`404` when disabled) and verified under PostgreSQL RLS (`DEC-0056`).

### Step 37 & Phase 3 Exit — Cloud/AI Evaluation, Prompt-Injection Hardening & CI Snippets (`FR-H-1`, `FR-D-4`, `FR-D-5`, `FR-T-9`, `FR-C-14`, `FR-I-5`)

- **Cloud + AI/LLM + Visio/Lucidchart Evaluation Benchmark (`eval/cloud_ai_runner.py`, `eval/runner.py`, `eval/smoke.py`, `eval/synthetic/cloud_ai_arch/`, `eval/gold/cloud_ai_arch/`):**
  - Added `cloud_ai_arch` combining FastAPI endpoints, `langchain`/`openai`/`qdrant-client` dependencies, Terraform wildcard IAM policy, Kubernetes root/LoadBalancer manifests, OOXML Visio (`.vsdx`), and Lucidchart JSON diagrams.
  - Added `eval/cloud_ai_runner.py` exercising real `detect_ai_components`, `extract_deployment_artifacts`, `parse_visio_bytes`, `parse_lucidchart_bytes`, and `evaluate_rules_on_graph` (`cloud` + `llm` packs), wired into `eval/runner.py` and `eval/smoke.py` (`entry_point_recall=1.0`, `entry_point_precision=1.0`, `auth_fact_accuracy=1.0`, `evidence_validity_rate=1.0`, `unsupported_absence_rate=0.0`, `hallucinated_reference_rate=0.0`, `threat_recall=1.0`, `threat_precision=1.0`, `stability=1.0`, exceeding `plain_llm`).
- **Prompt Attribute Neutralization, CI Templates & Phase 3 Security Addendum (`tmp.core.llm.prompts`, `docs/ci/`, `docs/security/self-threat-model-phase3.md`):**
  - Hardened `_safe_block_ref` in `prompts.py` so untrusted filenames/metadata in `<data ref="...">` also neutralize `</data>` tags and line breaks, verified against adversarial `P-DIAGRAM-VISION` and `P-RULE-PROPOSE` fixtures (`test_phase3_exit_cloud_ai_eval.py`, `test_phase1_exit_security.py`).
  - Documented Phase 3 trust boundaries and controls in `docs/security/self-threat-model-phase3.md` and finalized `docs/ci/` CI/CD snippets (`FR-I-5`, `DEC-0055`).

### Step F9 — Phase 3 UI Workflows (`FR-D-4`, `FR-D-5`, `FR-T-9`, `FR-T-11`, `FR-T-12`, `FR-K-5`, `FR-C-14`, `FR-O-7`, `FR-X-15`)

- **Visio/Lucidchart Uploads, Vision Confidence Warning & AI Taxonomies (`ProjectPrimitives.tsx`, `ProjectInputsScreen.tsx`, `NewProjectWizard.tsx`, `api/settings.ts`):**
  - Extended `FileDropzone` in `ProjectPrimitives.tsx` to accept `.vsdx`, `.vdx`, `.lucid`, `.json`, `.csv`, `.png`, `.jpg`/`.jpeg`, and `.pdf` with clear supported-format hints, plus an explicit low-confidence (`<= 0.50`) Confirmation Gate warning `Banner` when `.png`/`.jpg`/`.jpeg`/`.pdf` vision diagrams are selected; badged registered vision inputs with `Vision (low <= 0.50 · gate required)` in `ProjectInputsScreen.tsx`.
  - Added `OWASP LLM` (`owasp_llm`) and `ATLAS` (`atlas`) taxonomy support across `NewProjectWizard.tsx` (`S3`), `SettingsScreen.tsx` (`S14` Frameworks tab), and typed `SupportedTaxonomy` helpers.
- **AND/OR Threat Attack Trees & PASTA 7-Stage Workflow (`AttackTreePanel.tsx`, `ThreatInspector.tsx`, `PastaWorkflowPanel.tsx`, `ProjectOverviewScreen.tsx`, `ModelGraphScreen.tsx`, `api/threats.ts`):**
  - Added `AttackTreePanel` inside `ThreatInspector.tsx` (`S9`) displaying nested AND/OR gates, verified/open/unknown status badges, evidence/fact/control chips, loading/error-with-retry/empty states, and an inline Mermaid diagram toggle (`GET /api/v1/threats/{id}/attack-tree`).
  - Added `PastaWorkflowPanel` inside `ProjectOverviewScreen.tsx` (`S4`, auto-expanded for `PASTA` projects and toggleable otherwise) and `ModelGraphScreen.tsx` (`S8` `PASTA Stages` tab) displaying Stages 1–7 objectives, element/threat counts, highlights, loading/forbidden/error/empty states (`GET /api/v1/versions/{id}/pasta`).
- **Admin KB Diff/Rollback, Rule Learning Gate & Adapters Panels (`Phase3AdminPanels.tsx`, `SettingsScreen.tsx`):**
  - Wired `KB updates` (dry-run delta preview -> apply -> rollback), `Rule learning` (404-safe feature-disabled banner + snippet test gate keeping `Approve` disabled until positive/negative tests pass + `Reject`), and `Adapters` (Jira/DefectDojo/SonarQube env-var ref config) into `SettingsScreen.tsx` (`S14`) with loading/empty/error/RBAC states and zero `axe-core` serious/critical violations (`36/36` Vitest passing, ESLint/strict `tsc -b`/Vite build green).

### Step 36 — Optional Jira, DefectDojo & SonarQube Adapters (`FR-O-7`, `FR-X-15`)

- **Isolated Adapter Clients (`tmp.adapters.{http_base,jira,defectdojo,sonarqube}`):**
  - Added shared env-var credential ref checks, redacted HTTP execution (`ExternalServiceError`), and SARIF v2.1.0 normalization (`http_base.py`) with zero ORM or domain-pipeline imports (`87%` adapter coverage, `13/13` `import-linter` contracts).
  - Implemented `JiraAdapter` (issue push and two-way status reconciliation), `DefectDojoAdapter` (`import-scan` SARIF push and paginated finding pull), and `SonarQubeAdapter` (`api/issues/search` live pull into normalized Vulnerability Context findings).
- **Adapter Settings & API Bridge (`platform_settings.py`, `api/routers/{settings,adapters}.py`):**
  - Added Admin `GET/PUT /api/v1/settings/adapters` rejecting inline secrets cleanly (`422`) and `@audited` sync routes `POST /api/v1/adapters/jira/sync`, `/defectdojo/sync`, and `/sonarqube/pull` bridging to `ReviewService` / `VulnService` while keeping standalone operation 100% independent (`DEC-0054`).

### Step 35 — KB Update Dry-Run Diff & Feature-Flagged Rule Learning (`FR-K-5`, `FR-C-14`)

- **Reversible KB Version Updates & Dry-Run Diff (`tmp.core.kb.{importer,orm,repositories,service}`, `api/routers/kb.py`):**
  - Implemented `compute_kb_import_diff`, `apply_kb_import`, and `rollback_kb_import` in `importer.py` computing exact per-source `items_added`, `items_updated`, `items_removed`, and mapping deltas without touching DB state during `dry_run=true`.
  - Added reversible Alembic migration `0008_step35_kb_revisions_and_draft_rules.py` (`0008_kb_rev_draft_rules`) with global `kb_import_revisions` snapshots and exposed Admin-only `@audited` routes `POST /api/v1/kb/import` and `POST /api/v1/kb/import/rollback` (`91%` coverage on `importer.py`, `90%` on `service.py`, `93%` on `repositories.py`).
- **Feature-Flagged Rule Learning (`prompts/P-RULE-PROPOSE/`, `tmp.engine.{rule_learning,candidates,stage}`, `api/routers/kb.py`):**
  - Added prompt `P-RULE-PROPOSE` (`job_class="reasoning"`, `allow_tools=false`) passing all prompt-injection fixtures (`test_phase1_exit_security.py`), allowed `"learned"` pack in `rule.schema.json`, and enforced PG RLS + DB constraint `ck_draft_rules_approval_invariant` requiring `tests_passed = true` and `approved_by IS NOT NULL` for `status = 'approved'`.
  - Gated `/api/v1/rules/drafts*` behind `features.rule_learning` (`404` when off), enforced Admin/Security Lead approval after positive/negative graph test pass (`88%` coverage on `rule_learning.py`), and ensured `generate_candidates_for_run` loads learned rules strictly when approved & test-passing (`DEC-0053`).

### Step 34 — AI/LLM OWASP & ATLAS Analysis, PASTA Workflow & Attack Trees (`FR-T-9`, `FR-T-11`, `FR-T-12`)

- **AI/LLM KB Taxonomies, Detection & Rules (`backend/kb/`, `backend/rules/llm/`, `tmp.ingestion.code.ai_detect`):**
  - Expanded `frameworks_standards.yaml` (`owasp_llm` `LLM01`–`LLM10`), `weaknesses_patterns.yaml` (`atlas` `AML.T0020`–`AML.T0056` + cross-mappings), and `SUPPORTED_TAXONOMIES` (`owasp_llm`, `atlas`).
  - Added `tmp.ingestion.code.ai_detect` (`detect_ai_components`) identifying LLM SDKs, RAG vector stores, and agent orchestrators while marking unverified prompt/guardrail controls strictly as `unknown` with `searched[]`; added validated rules `AI-002`..`AI-005` with `.test.yaml` unknown-handling cases (`92%` coverage on `ai_detect.py`).
- **PASTA 7-Stage Workflow & Evidence-Grounded Attack Trees (`tmp.engine.{methodology,attack_tree,merge}`, `tmp.review.service`, `tmp.api.routers.threats`):**
  - Implemented `tmp.engine.methodology` (`PASTA_STAGE_DEFINITIONS`, `classify_threat_pasta_stage`, `build_pasta_workflow_plan`) and additive `PASTA:Stage<N>` tagging in `merge.py` when `methodology == "pasta"` without altering default STRIDE analysis (`86%` coverage).
  - Implemented `tmp.engine.attack_tree` (`build_attack_tree_for_threat`, `render_attack_tree_mermaid`) deriving deterministic AND/OR attack trees and Mermaid graphs grounded in real threat facts, tags, controls, and unknown gaps (`97%` coverage), exposed via `GET /api/v1/threats/{threat_id}/attack-tree` and `GET /api/v1/versions/{version_id}/pasta` (`DEC-0052`).

### Step 33 — Feature-Flagged Image & PDF Vision Diagram Extraction (`FR-D-5`, `FR-L-2`)

- **Shared Extractor & Vision Diagram Pipeline (`tmp.ingestion.artifacts.{documents,vision,stage}`):**
  - Refactored `P-DOC-EXTRACT` normalization into shared `apply_extraction_payload` in `documents.py` cleanly parameterized across document and vision flows.
  - Added `tmp.ingestion.artifacts.vision` (`extract_vision_diagram_blocks`, `run_vision_diagram_extraction`) validating PNG/JPEG/`%PDF-` headers safely, gating execution on `features.vision_input` (`TMP_FEATURE_VISION_INPUT`, emitting `"vision_input_feature_disabled"` when off), invoking `P-DIAGRAM-VISION` (`job_class="vision"`, `allow_tools=false`), strictly capping every confidence `<= 0.5`, and persisting proposed `artifact.vision_extracted` facts so all vision items route through Confirmation Gate review (`DEC-0051`).
  - Wired `.png`, `.jpg`/`.jpeg`, and diagram/scanned `.pdf` handling into `execute_extract_documents_stage`, verified across unit (`84%` `vision.py` coverage, prompt-injection fixtures) and PostgreSQL RLS pipeline tests (`GateService.get_gate_queue`).

### Step 32 — Cloud Rule Pack, Visio (`.vsdx`/`.vdx`) & Lucidchart Parsers (`FR-D-4`)

- **Cloud Rule Pack (`backend/rules/cloud/CLD-*.yaml`, `backend/rules/rule.schema.json`):**
  - Added `"cloud"` pack support in `rule.schema.json` and 5 schema-validated cloud rules with `.test.yaml` suites (`CLD-IAM-001`, `CLD-STG-001`, `CLD-NET-001`, `CLD-K8S-001`, `CLD-AUD-001`) tagging `ATT&CK-Cloud`, `CCM`, `CWE`, `NIST`, and `STRIDE` using cataloged `03-DATA-MODEL.md` facts.
- **Visio & Lucidchart Parsers (`tmp.ingestion.artifacts.{visio,lucidchart,models,stage}`):**
  - Added XXE-safe (`defusedxml`), path-traversal/zip-bomb-guarded Visio (`.vsdx` ZIP OOXML + `.vdx` XML) and Lucidchart (Standard JSON, `.lucid` ZIP archive, CSV) parsers plus shared `safe_read_zip_entries` & `finalize_diagram_elements` helpers (`DEC-0050`).
  - Wired binary archive diagram dispatch into `parse_artifact_bytes` / `execute_parse_artifacts_stage`, preserving diagram element-id evidence and `unresolved` markers for custom vendor shapes (`83%` coverage across `visio.py`, `lucidchart.py`, and `models.py`).

### Step 31 & Phase 2b Exit — Labeled Vulnerability Context Evaluation & Self-Security Addendum (`FR-H-4`)

- **Labeled Vulnerability Context Benchmark Suite (`eval/synthetic/{mini_payments,mini_spring_billing}/vc_inputs/`, `eval/gold/*/findings_labels.json`):**
  - Added realistic multi-tool scanner/SBOM/exploit-intel suites (`semgrep.sarif`, `codeql.sarif`, `zap.json`, `zap.xml`, `trivy.json`, `depcheck.json`, `sbom.cdx.json`, `sbom.spdx.json`, `epss.csv`, `kev.json`) paired with frozen OTM snapshots, verified vs. unverified controls, and signed-off downgrade proposals (`DEC-0049`).
- **VC Evaluation Pipeline & Smoke Integration (`eval/vc_runner.py`, `eval/runner.py`, `eval/smoke.py`, `tests/unit/test_FR_H_4_vuln_context_eval.py`):**
  - Implemented `evaluate_vc_benchmark` exercising real `tmp.vuln` parsers, deduplicators (`assign_root_cause_keys`), mappers (`resolve_group_mapping`), intel loaders, factor/tier evaluators (`evaluate_finding_factors`, `compute_deterministic_tier`), and `validate_downgrade_proposal`, wired into `analyze_benchmark_static` and `eval/smoke.py` (`vc_benchmarks`).
  - Verified Phase 2b Exit metrics across both `mini_payments` and `mini_spring_billing` (`wrongly_downgraded_exploitable_findings: 0.0`, `vc_mapping_accuracy: 1.0 >= 0.85`, `vc_dedupe_accuracy: 1.0 >= 0.90`), confirmed adversarial unverified controls never downgrade exploitable items (`mp-f1`..`mp-f6`), and added `docs/security/self-threat-model-phase2b.md`.

### Step F8 — Vulnerability Context UI Screens (`S13a`–`S13c`), Downgrade Guard & Sign-Off Flows (`FR-X-5`, `FR-X-9`, `FR-X-10`, `FR-X-12`)

- **Typed Vulnerability Context API Client (`frontend/src/api/vuln.ts`, `api/client.ts`):**
  - Added typed client functions for snapshots (`platform_model`, `otm_import`, `none`), multipart scanner/SBOM imports, EPSS/KEV intel uploads, per-attack-class control effectiveness, deterministic assessments, manual remaps, guarded downgrade proposals, Security Lead sign-off, and blob export downloads (`apiRequestBlob`).
- **Vulnerability Context Workspace (`S13a`–`S13c`, `frontend/src/features/vuln/VulnerabilityContextScreen.tsx`, `VulnDialogs.tsx`, `App.tsx`):**
  - Added `/vuln` workspace route and nav item implementing snapshot freezing (`S13a`), scanner & exploit-intel uploads, `raw -> groups` deduplicated inbox (`S13b`) displaying **original severity (`SeverityBadge`) beside tier (`TierBadge`)**, explicit `"no-architectural-context"` (with context questionnaire) and `"stale-snapshot"` `Banner` warnings, and detail inspector (`S13c`) showing factor rationales, model-drafted explanation notice, manual remap, verified-control management, and OpenVEX/CycloneDX VEX/SARIF/CSV/Management/Feedback exports.
  - Added guarded `ProposeDowngradeDialog` (strictly restricting evidence selection to verified snapshot controls + required reason + expiry + snapshot-change re-review) and `SignOffDowngradeDialog` restricted exclusively to `role === "security_lead"`, passing ESLint, `tsc -b`, `vite build`, and all `32` Vitest + zero-`axe` checks.

### Step 30 — Vulnerability Context VEX, Prioritized & Feedback Exports + DB Privilege Isolation (`FR-X-12`..`FR-X-14`)

- **VEX, Prioritized List & Report Exporters (`tmp.vuln.exports`, `api/routers/vuln.py`, `api/schemas/vuln.py`):**
  - Added schema-validated **OpenVEX v0.2.0** (`vex_openvex`) and **CycloneDX 1.5 JSON VEX** (`vex_cyclonedx`) exporters emitting `not_affected` judgments (with canonical reachability / inline-mitigation justifications) for verified downgraded/unreachable dependency findings (`FR-X-12`).
  - Added prioritized **CSV** (formula-injection safe), **JSON**, **SARIF 2.1.0** (enriched with `properties.tmp` tier, original severity, mapped node, linked threat, EPSS/KEV, verified controls, and re-review flags), Markdown **management report** (`report`), and JSON **model feedback report** (`feedback` listing confirmed exploits and modeled threats lacking scanner coverage), served via `POST /api/v1/vuln/exports` (`FR-X-13`, `08-API-SPEC.md` §9).
- **Database & Module Write-Isolation Enforcement (`alembic/versions_vuln/0002_vuln_isolated_role.py`, `tmp.vuln.service`, `core/common/db.py`):**
  - Added reversible `0002_vuln_isolated_role.py` (`0002_vuln_role`) creating PostgreSQL role `tmp_vuln_runtime` granted `SELECT` ONLY on canonical core/model tables and write access strictly on `vuln_*` tables; switched `VulnService` (`_tenant_session`) to execute under `tmp_vuln_runtime` (`DEC-0048`).
  - Verified AST zero-import boundary (`FR-X-14`) across all core/model/pipeline modules (`13/13` `import-linter` contracts) and real PostgreSQL `InsufficientPrivilege` rejection using a read-only-to-model DB role (`test_FR_X_12_to_14_*`, `93%` `exports.py` coverage).

### Step 29 — Vulnerability Context Assessment Engine, Exploit Intel & Downgrade Guard (`FR-X-5`, `FR-X-7`..`FR-X-11`)

- **Exploit Intelligence Ingestion & Per-Attack-Class Control Effectiveness (`tmp.vuln.intel`, `tmp.vuln.guard`, `api/routers/vuln.py`):**
  - Added FIRST EPSS CSV/JSON and CISA KEV JSON/CSV parsers (`PUT /api/v1/vuln/intel/{kind}`) storing normalized exploit signals into `vuln_exploit_intel`.
  - Implemented `GET/PUT /api/v1/vuln/snapshots/{id}/controls` enforcing `verified=true` evidence requirements and canonical per-attack-class matching (`FR-X-11`).
- **Deterministic Factor Assessment & `P-VULN-EXPLAIN` (`tmp.vuln.assessor`, `backend/prompts/P-VULN-EXPLAIN/`):**
  - Added deterministic evaluation over `reachability`, `exposure`, `authentication`, `data_affected`, `verified_controls`, `known_exploitation` (`EPSS`/`KEV`), and `linked_threat`, supporting `source="none"` snapshots with context questionnaires and explicit `"No architectural context. Ranking uses exploit data only."` labeling (`FR-X-5`, `FR-X-8`, `FR-X-10`).
  - Added schema-locked `P-VULN-EXPLAIN` prompt and deterministic fallback drafting grounded explanations (`review_again_if`) while guaranteeing LLM outputs can never alter deterministic tiers (`FR-X-7`, `DEC-0047`).
- **Downgrade Guard, Security Lead Sign-Off & Snapshot-Change Re-Review (`tmp.vuln.guard`, `tmp.vuln.service`, `api/routers/vuln.py`):**
  - Added `POST/GET /api/v1/vuln/assessments`, `GET /api/v1/vuln/assessments/{id}`, `POST /api/v1/vuln/assessments/{id}/decisions`, and `POST /api/v1/vuln/decisions/{id}/sign-off`.
  - Blocked direct `override` downgrades on `high`/`critical` findings, enforced verified matching-attack-class control evidence + reason + future expiry + `Role.SECURITY_LEAD` sign-off on `downgrade_proposed`, preserved `original_severity` beside tiers (`FR-X-10`), and automatically triggered `re_review_required` (+ tier restoration on revoked controls) across snapshot, control, and mapping changes (`FR-X-9`).

### Step 28 — Vulnerability Context Frozen Snapshots & Architecture Mapping (`FR-X-4`..`FR-X-7`)

- **Read-Only Model Snapshot Serializer & Frozen Snapshot Modes (`tmp.core.model.snapshots`, `tmp.vuln.snapshots`):**
  - Added strict read-only `read_model_version_snapshot` serializer on canonical model tables (`nodes`, `edges`, `facts`, `evidence`, `threats`, `threat_targets`, `controls_applied`) producing frozen Open Threat Model (OTM) JSONB documents with deterministic SHA-256 `content_hash`.
  - Added `parse_otm_snapshot` (validating uploaded JSON/YAML OTM files with `yaml.safe_load`) and `build_none_snapshot` (explicit `"No architectural context. Ranking uses exploit data only."` banner) (`FR-X-4`, `FR-X-5`, `DEC-0046`).
- **Deterministic + `P-VULN-MAP` Mapping & Manual Remap API (`tmp.vuln.mapper`, `backend/prompts/P-VULN-MAP/`, `tmp.vuln.service`, `api/routers/vuln.py`):**
  - Implemented deterministic mapping over frozen `vuln_snapshots.otm` in priority order (URL/HTTP endpoint -> IaC resource -> package/PURL -> source file path) (`FR-X-6`), falling back on ties only to validated `P-VULN-MAP` LLM suggestions capped by `llm_confidence_cap` (`llm_mapped`) while keeping unmapped groups visible (`unmapped`).
  - Added `POST /api/v1/vuln/snapshots`, `GET /api/v1/vuln/snapshots`, and `POST /api/v1/vuln/findings/{group_id}/mapping` (`manual`, `confidence=1.0`), wired automatic snapshot mapping into `import_findings`, registered `P-VULN-MAP` in prompt injection suite, and verified across unit & PostgreSQL RLS integration tests (`84%` Step 28 module coverage, `13/13` `import-linter` contracts, `mypy --strict` clean on `tmp.core`).

### Step 27 — Vulnerability Context Importers, Normalization, Grouping & CLI (`FR-X-1`..`FR-X-3`, `FR-I-4`)

- **Isolated Finding Parsers & Root-Cause Deduplication (`tmp.vuln.models`, `tmp.vuln.parsers`, `tmp.vuln.dedupe`):**
  - Implemented XXE-safe (`defusedxml`), size-bounded, secret/PII-redacted parsers and format auto-detection for SARIF 2.x, CycloneDX (JSON/XML), SPDX JSON, Trivy JSON (`Vulnerabilities`, `Misconfigurations`, redacted `Secrets`), OWASP Dependency-Check JSON, and OWASP ZAP (JSON/XML), rejecting empty, corrupt, unrecognized, or XXE payloads with typed `ValidationError` (`422`).
  - Normalized findings with deterministic per-tool SHA-256 `fingerprint` and canonical cross-tool `root_cause_key` (`pkg:cve|pkg|ver`, `url:weakness|method|path|param`, `res:weakness|resource`, `code:weakness|file|anchor_line` with `±3`-line SAST proximity merging) so Trivy + CycloneDX + SPDX + Dependency-Check, Semgrep + CodeQL, and ZAP JSON + XML duplicates merge cleanly (`FR-X-2`, `FR-X-3`).
- **`VulnService`, Feature-Flagged `/api/v1/vuln/*` API & CLI (`tmp.vuln.service`, `tmp.vuln.repositories`, `api/routers/vuln.py`, `api/schemas/vuln.py`, `cli/{client,main}.py`):**
  - Added `POST /api/v1/vuln/imports` (`202`, `AutomationPrincipal` allowing `CI_CLIENT`, multipart `files`/`file`, `Idempotency-Key`, rate limiting, `@audited`), `GET /api/v1/vuln/imports`, `GET /api/v1/vuln/imports/{id}`, `GET /api/v1/vuln/findings` (filtered by severity, mapped, snapshot, tier, `q`), and `GET /api/v1/vuln/findings/{group_id}` gated behind `features.vuln_context` / `TMP_FEATURE_VULN_CONTEXT` (`DEC-0045`).
  - Added `tmp findings import [--snapshot S] [--tool T] [--format F] FILE...` (`FR-I-4`) talking strictly over HTTP multipart API, verified across Step 27 unit & PostgreSQL RLS integration tests (`85%` coverage across `tmp.vuln` + `routers/vuln`, `13/13` `import-linter` contracts kept).

### Phase 2 Exit — Artifact Benchmark, Incremental Efficiency, `NFR-8` Usability & Self-Security Checklist

- **Artifact-Only Benchmark & Evaluation (`eval/synthetic/mini_payments_artifacts/`, `eval/gold/mini_payments_artifacts/`, `eval/runner.py`, `eval/smoke.py`):**
  - Added synthetic artifact-only architecture pack (`openapi.yaml`, `architecture.mmd`, `diagram.drawio`, `design.md`) with labeled gold model/threats and OpenAPI + architectural CWE baseline evaluation; extended `eval/smoke.py` (`DEFAULT_BENCHMARKS`) so `ci/all` continuously verifies artifact-only benchmarks (`entry_point_recall: 1.0`, `threat_recall: 1.0`, `evidence_validity_rate: 1.0`, `stability: 1.0`, `beats_baseline: true`, `violations: []`).
- **Rules-Only Document Extraction Parity (`tmp/ingestion/artifacts/stage.py`, `DEC-0044`):**
  - Added `compute_rules_only_capabilities` guard in `execute_extract_documents_stage` so Approach 2 (`artifact`) runs complete cleanly in rules-only mode without requiring live LLM calls while emitting explicit `"llm_unavailable_deterministic_only"` and `"rules_only_mode"` warnings.
- **Phase 2 Exit PostgreSQL Suite & Self-Security Addendum (`tests/integration/test_phase2_exit_eval_and_usability.py`, `docs/security/self-threat-model-phase2.md`):**
  - Verified full PostgreSQL Approach 2 pipeline -> eval thresholds + exports (`pdf`, `otm`, `sarif`, `svg`), diff + incremental refresh efficiency (`<= 0.30`) with preserved review states, `NFR-8` baseline creation well under 15 minutes, draw.io XXE / malformed OTM rejection, `CI_CLIENT` `403` isolation, formula-safe audit CSV export, and full `./ci/all` (`200` backend tests, `89.48%` coverage; `30` Vitest tests; `vite build`; `pip_audit` `0` CVEs; `npm audit --omit=dev` `0` CVEs).

### Step F7 — Phase 2 Screens (`S11`, `S12` Complete, `S14`, `S15`, Rules-Only & Budget Banners)

- **Versions & Diff Screen (`S11`, `frontend/src/features/versions/VersionsDiffScreen.tsx`, `frontend/src/api/runs.ts`):**
  - Added typed `VersionDiffResponse` client and `/projects/:projectId/versions` route + tab displaying version history, baseline-vs-target comparison dropdowns, side-by-side Model Changes (`+` / `~` / `-` nodes & facts) and Threat Changes (`New`, `Changed`, `Reopened`, `Resolved`) panels, `[Set as baseline]` incremental run action, and JSON `[Export diff]`.
- **Settings (`S14`, `SettingsScreen.tsx`) & Audit Log (`S15`, `AuditLogScreen.tsx`, `frontend/src/api/settings.ts`):**
  - Added `/settings` (Admin-only RBAC with `PermissionDeniedState`) providing tabbed configuration for LLM providers (env-var secret refs only, masked `****` display, `[Test connection]`, `[Save]`, rules-only toggle), Frameworks, Risk matrix thresholds, Retention windows, Tenant Users & Roles, and General workspace preferences.
  - Added `/audit` (`admin` / `security_lead` RBAC) with action/actor/target/date filters, cursor pagination, and formula-safe `[Export CSV]`.
- **Complete S12 Exports & Banners (`ReportsExportsScreen.tsx`, `RunDetailScreen.tsx`, `App.tsx`, `Phase2Screens.test.tsx`):**
  - Widened `S12` Reports & Exports to all 11 backend formats (`pdf`, `docx`, `md`, `otm`, `sarif`, `svg`, `mermaid`, `drawio`, `tests`, `csv`, `json`) plus `include_test_cases` toggle.
  - Added explicit `rules-only-mode` capability warning banners across `RunDetailScreen`, `ReportsExportsScreen`, and `SettingsScreen` alongside `budget-exceeded` and `unconfirmed-model` banners, verified across `eslint`, `tsc -b`, `vite build`, `vitest` (`30` tests across `9` files), and `axe-core` zero-violation checks.

### Step 26 — Extra Verification, Rules-Only Mode, Settings, Retention, Expiry & Notifications (`FR-V-4`, `FR-V-5`, `FR-V-8`, `FR-L-8`, `FR-S-1`, `FR-S-2`, `FR-R-3`, `FR-R-5`, `FR-R-8`)

- **Extra Verification Checks (`tmp.verification.checks`, `verifier.py`, `verification/stage.py`):**
  - Added cross-source checker (`detect_cross_source_conflicts`, `FR-V-4`) and logical fact contradiction detector (`detect_fact_contradictions`, `FR-V-8`) opening deduplicated high-priority `GateItemORM` rows and downgrading affected unconfirmed threats to `VerificationState.NEEDS_INFO`.
  - Added alternate-seed/temperature stability sampling (`FR-V-5`: `GatewayRequest.seed` / `temperature_override`, `sample_threat_stability`, `evaluate_stability_verdicts`) flagging divergent verdicts under `threat.risk_override["stability"]` and emitting `"unstable_threats_detected"`.
- **Rules-Only Capability Detection & Admin Settings / Audit (`tmp.core.common.capabilities`, `platform_settings.py`, `auth_service.py`, `api/routers/settings.py`, `api/routers/audit.py`):**
  - Added `compute_rules_only_capabilities` (`FR-L-8`) integrated across `engine/stage.py`, `verification/stage.py`, and `GET /settings/llm` exposing `rules_only_mode` and exact `unavailable_capabilities`.
  - Implemented `GET/PUT /settings/{llm,frameworks,retention}`, `POST /settings/llm/test` (`LLMGateway` canned prompt health check), and `FR-S-2` retention policy sweeps (`apply_retention_policy`) preserving confirmed baseline inputs, enforcing env-var-only secret refs (`api_key_env`), and auditing all changes.
  - Implemented `GET /audit` (`admin`, `security_lead` RBAC) with `action`/`actor`/`target_kind`/`since`/`until` filters, cursor pagination, tenant isolation, and formula-safe CSV export.
- **Suppression Candidates, Risk Acceptance Expiry & Signed Webhooks (`0007_step26_suppressions_notifications.py`, `notifications.py`, `review/service.py`, `run_service.py`):**
  - Added reversible Alembic migration `0007_step26_suppressions_notifications.py` (`0007_suppressions_notifs`) with RLS policies for `suppression_candidates` (`FR-R-3`) and `notifications` (`FR-R-8`).
  - Rejecting a threat stores a `SuppressionCandidateORM` that automatically annotates matching regenerated threats (`suppression_candidate` metadata + tag) in subsequent runs while preserving evidence rules.
  - Implemented `ReviewService.accept_threat_risk`, `sweep_expired_risk_acceptances` (`FR-R-5`: transitions expired acceptances back to `PROPOSED` and opens a tracked `RequirementORM` task owned by assignee), and in-app notifications + HMAC-SHA256 webhook dispatches (`X-TMP-Signature`, IDs/summaries only) across assignments, threat state changes, expiries, gate openings, and completed runs (`DEC-0043`).

### Step 25 — CI Mode (`FR-I-2`, `FR-I-3`)

- **CLI Diff Gate & Remote Token Mode (`tmp.cli.main`, `tmp.cli.client`, `tmp.core.model.diff`):**
  - Added `tmp diff --base A --head B [--fail-on info|low|medium|high|critical] [--no-fail-on-reopened] [--out FILE]` (`FR-I-2`) and `CliApiClient.get_diff(...)`, plus `--baseline` support on `tmp run start`.
  - Extended `DiffThreatSnapshot` / `load_model_diff_input` with `residual_risk` so `evaluate_diff_fail_on` checks effective post-control severity across active new and reopened unmitigated threats, exiting with code `2` (`08-API-SPEC.md` §12) when blocked and `0` when below threshold or mitigated/rejected/risk-accepted.
- **Scoped `Role.CI_CLIENT` Permissions & CI Snippets (`projects.py`, `runs.py`, `exports.py`, `docs/ci/`):**
  - Added scoped `AutomationPrincipal` granting `Role.CI_CLIENT` API token access strictly to input upload, run start (with `Baseline`), export generation, and read/diff endpoints while preserving `403` enforcement on admin/gate/review mutations (`DEC-0042`).
  - Added ready-made CI templates in `docs/ci/` (`github-actions.yml`, `gitlab-ci.yml`, `Jenkinsfile`, `README.md`) and verified via `tests/unit/test_FR_I_2_I_3_ci_mode.py` and `tests/integration/test_FR_I_2_I_3_ci_mode_e2e.py` (`83.68%` `tmp.cli` coverage).

### Step 24 — Rich Outputs & Test Case Generation (`FR-O-2`..`FR-O-6`, `FR-T-8`)

- **OTM 0.2.0 Round-Trip & DFD Diagrams (`tmp.outputs.otm`, `tmp.outputs.dfd`, `otm_parser.py`):**
  - Implemented `render_otm_export` emitting OTM 0.2.0 YAML/JSON preserving full model/evidence/fact/threat provenance inside `attributes.tmp`, updated `otm_parser.py` asset extraction for `tmp_provenance`, and verified lossless canonical round-trip back through `parse_otm_document` with zero unresolved elements.
  - Implemented Mermaid (`flowchart LR` with nested trust-boundary `subgraph`s), self-contained XML-safe vector SVG (`html.escape`, zero scripts/external assets, threat badges, unconfirmed watermark), and draw.io `mxfile` XML DFD generators verified back through `parse_mermaid_diagram` and `parse_drawio_xml`.
- **SARIF 2.1.0 & Rich Reports (`tmp.outputs.sarif`, `tmp.outputs.reports`, `backend/prompts/P-REPORT-SUMMARY/`):**
  - Implemented valid SARIF 2.1.0 export (`render_sarif_export`) mapping severities, physical artifact lines, suppressions (`rejected`/`risk_accepted`/`mitigated`), and `FR-O-9` provenance under `runs[0].properties.tmp`.
  - Implemented standalone PDF 1.4 (`FlateDecode` streams), OOXML Word `.docx`, and enriched Markdown report renderers backed by `P-REPORT-SUMMARY` (`LLMGateway` + deterministic fallback), unconditionally stating `UNCONFIRMED MODEL` labels, full 9-layer coverage with explicit `"not assessed"` layers, model assumptions, and per-threat cited evidence (extractable through Step 22 `extract_document_passages` and redacted of secrets/PII).
- **Requirements & Grouped Test Cases (`tmp.outputs.req_tests`, `backend/prompts/P-REQ-TESTS/`, `0006_exports_tests_format`):**
  - Implemented deterministic + `P-REQ-TESTS` generator producing requirements (strictly constraining `standard_ref` values to `KBItemORM` mitigation/standard catalogs) and typed verification test cases (`authorization`, `injection`, `config`, `zap_context`, `semgrep_rule`), wired cleanly after worker `scoring` and into `OutputsService.generate_req_tests`.
  - Added reversible Alembic migration `0006_exports_tests_format` allowing `format='tests'` in `exports` (`application/zip` grouping files under `authorization/`, `injection/`, `config/`, `zap_context/`, `semgrep_rule/` plus `manifest.json`), wired prompt-injection coverage for both new prompts in `test_phase1_exit_security.py`, and verified via `tests/unit/test_FR_O_2_to_O_6_T_8_rich_outputs_and_req_tests.py` and `tests/integration/test_FR_O_2_to_O_6_T_8_outputs_pipeline.py` (`87.51%` `tmp.outputs` coverage, `DEC-0041`).

### Step 23 — Versions, Diff, and Incremental Refresh (`FR-M-4`, `FR-M-7`, `FR-R-4`)

- **Canonical Version Diff Engine & API (`tmp.core.model.diff`, `gate_service.py`, `api/routers/versions.py`, `api/schemas/gate.py`):**
  - Implemented key- and `content_hash`-based diffing comparing nodes, edges, normalized subject facts, and canonical `threat_key` threats across two versions (`added`/`removed`/`changed`/`unchanged` entities plus `new`/`changed`/`resolved`/`reopened`/`unchanged` threat lifecycle transitions).
  - Exposed `GET /api/v1/versions/{version_a}/diff/{version_b}` (`VersionDiffResponse`) enforcing strict tenant isolation (`404`) and same-project integrity (`422` when comparing versions across projects).
- **Same-Project Baseline Selection & Incremental LLM Skip (`tmp.core.model.run_service`, `tmp.engine.incremental`, `slicer.py`, `stage.py`, `scoring.py`, `verification/stage.py`, `workers/tasks.py`):**
  - Updated `RunService.start_run` to validate explicit `baseline_version_id` against the project and auto-select the latest confirmed/completed same-project version when `full_reanalysis` is unset.
  - Implemented `prepare_incremental_refresh` and `build_reasoning_slices(..., focus_node_keys=...)` so unchanged non-mitigated baseline threats, evidence, targets, facts, tags, and risk scores clone forward while dirty nodes/edges/facts trigger fresh LLM reasoning without re-sending unchanged components to `P-THREAT-CONTEXT`, `P-ABUSE-CASE`, `P-VERIFY-THREAT`, or `P-RISK-FACTORS`.
  - Verified unit diffing/scoping (`tests/unit/test_FR_M_4_M_7_R_4_diff_and_incremental.py`), PostgreSQL end-to-end token savings + reopen/diff API + edge/fact carry-forward (`tests/integration/test_FR_M_4_M_7_R_4_versions_diff_and_incremental_pipeline.py`), and `89.77%` combined module coverage (`DEC-0040`).

### Step 22 — Document Extraction and Normalizer (`FR-D-3`, `FR-D-6`, `FR-D-7`)

- **Document Passage Extraction & `P-DOC-EXTRACT` (`tmp.ingestion.artifacts.documents`, `backend/prompts/P-DOC-EXTRACT/`):**
  - Added bounded deterministic text passage extraction for `.md`, `.txt`, `.docx` (ZIP symlink/traversal guarded + XXE-safe `defusedxml`), and `.pdf` (`FlateDecode`/uncompressed `BT..ET` stream text extraction), capturing exact line/page coordinates per passage.
  - Authored versioned `P-DOC-EXTRACT` prompt bundle (`v1.md`, `schema.json`, `meta.yaml`) enforcing zero tools, secret/PII redaction, confidence capping (`<= 0.8`), mandatory passage `evidence_ids`, and safe `unknown` fallback; verified against all 6 prompt-injection fixtures in `test_phase1_exit_security.py`.
  - Reconciles document-extracted entities with existing diagram nodes by normalized name so document flows and data classes enrich diagram elements cleanly under `extract_documents`.
- **Normalizer & Minimum Viable Model Check (`tmp.ingestion.artifacts.normalizer`, `tmp.ingestion.artifacts.stage`, `tmp.workers.tasks`):**
  - Implemented `plan_normalizer_proposals`, `evaluate_mvm`, and `persist_normalizer_and_mvm` proposing missing trust boundaries (`internet`, `app-zone`, `data-zone` containment) and missing flow attributes (`flow.protocol`, `flow.authn`, `data.classes`) strictly as proposed facts linked into `AssumptionORM` without inventing verified encryption.
  - Enforced the Minimum Viable Model (`FR-D-7`) gate requiring components, actors, flows, and real evidence-backed `data_classes`, emitting deduplicated `GapQuestionORM` items for missing categories (`mvm.components`, `mvm.actors`, `mvm.flows`, `mvm.data_classes`).
  - Wired `execute_extract_documents_stage` and `execute_normalize_model_stage` into `tmp.workers.tasks._make_worker_stage_handler` (reaching `AWAITING_GATE` across full Approach 2 runs) and verified via `tests/unit/test_FR_D_3_D_6_D_7_documents_and_normalizer.py` and `tests/integration/test_FR_D_3_D_6_D_7_artifact_pipeline.py`.

### Step 21 — Structured Artifact Parsers (`FR-D-1`, `FR-D-2`)

- **Structured Diagram & Schema Parsers (`tmp.ingestion.artifacts`):**
  - Implemented XXE-safe `draw.io` (`mxfile`/`mxGraphModel` including bounded base64+deflate streams via `defusedxml==0.7.1`, `PSFL`), Mermaid (`flowchart`/`graph`/`sequenceDiagram` + Mermaid v11 `@{ shape: ... }` syntax), PlantUML (classic + C4 macros/boundaries), Structurizr DSL (`workspace`/`model`/`group`/`enterprise`/relationships), and Open Threat Model (`otm` YAML/JSON with `attributes.tmp` provenance preservation) parsers extracting typed canonical nodes, `contains` boundary edges, `data_flow` edges with protocol/encryption metadata, and diagram element-ID evidence (`kind="diagram"`, `ref="<filename>#<element_id>"`).
  - Enforced strict zero-guess handling (`AGENTS.md` Rule 2): unrecognized diagram shapes, stereotypes, Structurizr constructs, and OTM component types become explicit `unresolved` items (`UnresolvedArtifactShape` + `artifact.unresolved_shape` placeholder node + `FactStatus.UNKNOWN` `artifact.element_kind` fact with `searched[]`) instead of being guessed.
  - Implemented OpenAPI 3.x and GraphQL SDL parsers (`FR-D-2`) extracting `app.http_endpoint` and `entry_point.graphql` nodes, authn facts (`authn.required`, `authn.mechanism` reusing shared `map_openapi_scheme` with `oidc` support, `FactStatus.UNKNOWN` when omitted), `input.object_id_param`, `data_asset` schema/type nodes with sensitive field classification (`pci`/`pii`/`credentials`), and request/response `data_flow` edges with `spec_path` document evidence.
- **Pipeline Stage & Worker Integration (`tmp.ingestion.artifacts.stage`, `tmp.workers.tasks`):**
  - Added idempotent `execute_parse_artifacts_stage` and `persist_artifact_parse_results`, persisting canonical graph records and surfacing unresolved/unconfirmed items into `GateItemORM` under PostgreSQL RLS, and wired `"parse_artifacts"` dispatch into `_make_worker_stage_handler`.
- **Verification & Dependencies (`pyproject.toml`, `THIRD_PARTY.md`, Step 21 Tests):**
  - Added `defusedxml>=0.7.1,<1.0.0` (`PSFL`) to `backend/pyproject.toml` and `THIRD_PARTY.md`, and verified all 7 structured formats, unresolved routing, XXE/malformed/size rejection, and PostgreSQL RLS persistence via `tests/unit/test_FR_D_1_D_2_structured_artifact_parsers.py` (`11` tests) and `tests/integration/test_FR_D_1_D_2_artifact_stage_pipeline.py` (`85.28%` `ingestion/artifacts` coverage).

### Phase 1 Exit — Evaluation Benchmarks, `plain_llm` Baseline Proof & Self-Security Checklist

- **Shared Redaction, Log-Safety & Prompt Hardening (`tmp.core.common.redaction`, `logging.py`, `prompts.py`, `outputs/exporters.py`):**
  - Centralized `Redactor` / `RedactionResult` in `tmp.core.common.redaction` (`detect-secrets` + regex secret/PII patterns), enforced redaction + `metadata_only` field filtering inside `JsonFormatter`, neutralized `<data>` / `</data>` tags across template variables in `assemble_prompt`, and scrubbed exported JSON/CSV/Markdown bundles via `render_export_bytes`.
- **End-to-End Rule & Pipeline Calibration (`assembler.py`, `fastapi.py`, `evaluator.py`, `rules/semgrep/sinks.yaml`):**
  - Persisted canonical `input.object_id_param` facts for all app entry points in `assembler.py`, expanded `FastAPIAdapter` object-ID detection to handler `*_id` arguments, propagated deployment/env default facts to child nodes in `evaluator.py`, and extended `tmp-sink-sql` regex matching to handle Java string-concatenated SQL queries with embedded quotes (`DEC-0037`).
- **Evaluation Benchmarks & `plain_llm` Comparison (`eval/synthetic/mini_spring_billing`, `eval/gold/mini_spring_billing`, `eval/baselines/plain_llm.py`, `eval/runner.py`, `eval/smoke.py`):**
  - Added synthetic Java Spring Boot billing benchmark (`mini_spring_billing` + gold suite) alongside `mini_payments` Python FastAPI benchmark and verified `eval/smoke.py` + full 11-stage PostgreSQL pipeline execution beat `plain_llm.py` on `evidence_validity_rate`, `stability`, and `threat_precision` while meeting all `12-TEST-EVAL.md` thresholds.
- **Self-Security Checklist & Operational Recovery (`deploy/scripts/{backup.sh,restore.sh}`, `docs/security/self-threat-model-phase1.{json,md}`, `tests/**/test_phase1_exit_*`):**
  - Produced and reviewed the platform's own self-threat model over its API/ingestion/LLM/deployment tree (`docs/security/self-threat-model-phase1.{json,md}`, `5` reviewed & mitigated findings citing verified repo evidence).
  - Added PostgreSQL `pg_dump` / grant-preserving `pg_restore` scripts (`deploy/scripts/`), verified live backup -> wipe -> restore -> RLS preservation via `testcontainers`, verified RLS dynamically across every `tenant_id` table, verified all 7 prompts against all 6 prompt-injection fixtures, verified role-matrix HTTP enforcement, verified executable build-script non-execution, and audited all dependencies against `THIRD_PARTY.md`.

### Step F6 — Overview (`S4`), Coverage (`S10`), Reports & Exports (`S12`) + Phase 1 Playwright E2E

- **Outputs & Requirements Typed API Client (`frontend/src/api/outputs.ts`, `frontend/src/api/threats.ts`):**
  - Added `getVersionCoverage`, `createVersionExport`, and `getExportStatus` matching `08-API-SPEC.md` §7 (`POST /api/v1/versions/{vid}/exports`, `GET /api/v1/exports/{eid}`), plus `listProjectRequirements` and `patchProjectRequirement` (`08-API-SPEC.md` §6).
- **Overview, Coverage & Exports Screens (`frontend/src/features/reports/*`, `ThreatRegisterScreen.tsx`, `App.tsx`):**
  - Implemented `ProjectOverviewScreen` (`S4`) displaying 360 completeness summary (`06-UI-DESIGN-SYSTEM.md` §9 bounded bar), active confirmation/review counts, top threats, editable security requirements status table (`analyst`/`admin`/`security_lead` enabled, `viewer` locked), `unconfirmed-model` alert banner, and loading/empty/error/permission-denied states.
  - Implemented `CoverageMatrixScreen` (`S10`) displaying 9-layer completeness status indicators (`Covered` / `Partial` / `Not assessed` with accessible labels and hatched missing-layer bar), `no-architectural-context` & `unconfirmed-model` banners, and interactive 5×5 likelihood × impact risk grid linking directly to filtered `/projects/:id/threats?risk=...`.
  - Implemented `ReportsExportsScreen` (`S12`) supporting CSV/JSON/Markdown export job generation (`include_unconfirmed` checkbox with unconfirmed model notice, `viewer` lock), polling (`202` -> `200`) to authenticated download link (`/api/v1/exports/{id}/download`).
  - Wired `/projects/:id`, `/projects/:id/coverage`, `/projects/:id/reports`, and `?risk=` deep-linking inside `App.tsx` (`NavRail` and workspace `Tabs`).
- **Accessibility Fixes from Live Chromium Audit (`frontend/src/design/index.css`, `Controls.tsx`, `Shell.tsx`):**
  - Replaced `hover:opacity-90` on primary/danger `Button` variants with CSS `color-mix` hover tokens (`.tmp-hover-accent`, `.tmp-hover-danger`) so white button labels keep `>= 4.5:1` contrast under `:hover`.
  - Updated `TopBar` command-palette trigger to include screen-reader label text cleanly without WCAG `label-content-name-mismatch`, and placed `<PageHeader>` and `<Tabs>` inside `<main>` so all page controls sit within ARIA landmarks.
- **Full-Slice Phase 1 Playwright E2E (`frontend/e2e/phase1_slice.spec.ts`):**
  - Added end-to-end browser test covering `login -> create project -> blocked wizard -> add repo -> gap question -> start run -> confirmation gate -> model graph -> threat review -> 360 coverage -> markdown export` plus real-Chromium `axe-core` audit (`0` violations across both `vite dev` and built `vite preview`).
  - Verified via `OverviewCoverageExportsFlow.test.tsx` (`26` Vitest tests across F1..F6 + `axe-core`), Playwright Chromium E2E (`3` specs passing), `eslint` (`0` errors), `tsc -b --noEmit`, `vite build` (zero CDN URLs), and full `./ci/all` + `pip-audit`.

### Step F5 — Threat register + keyboard review + inspector (`S9`)

- **Threat Review Typed API Client (`frontend/src/api/threats.ts`):**
  - Added typed client functions matching `08-API-SPEC.md` §6: `listVersionThreats` (bracketed `filter[state|risk|layer|tag|verification|assignee]`, sort, pagination), `getThreatDetail`, `patchThreat`, `acceptThreatRisk`, `postThreatComment`, `bulkUpdateThreats`, and `createProjectRequirement`.
- **Keyboard & Bulk Selection Extensions (`frontend/src/components/data/DataTable.tsx`):**
  - Extended virtualized `DataTable` cleanly with optional `onSelectionChange`, `bulkActions` toolbar slot, and `j`/`k`/`a`/`r`/`u` keyboard review shortcut callbacks.
- **Screens S9 & Inspector (`frontend/src/features/threats/*`, `App.tsx`):**
  - Implemented `ThreatInspector` displaying scenario, risk likelihood/impact + audited override form, residual risk badge, `EvidenceChip` + offline `EvidenceViewer`, supporting facts with `ProvenanceGlyph`, mapped controls/standard refs, requirements + inline creation, test cases, `@mention` comments, `ConfirmDialog` rejection reason, and `security_lead`-gated Risk Acceptance (`expires_on` + reason).
  - Implemented `ThreatRegisterScreen` (`S9`) with multi-faceted filters, client formula-safe CSV export of the current view, bulk accept/needs-info actions, `unconfirmed-model` banner, RBAC viewer hints, and loading/empty/error/permission-denied states wired into `/projects/:id/threats`.
  - Verified via `ThreatRegisterFlow.test.tsx` (`22` Vitest tests passing across F1..F5 + `axe-core`), `eslint`, `tsc -b --noEmit`, `vite build`, and full `./ci/all`.

### Step F4 — Model graph with React Flow + inspector (`S8`)

- **Model Graph & Node Detail Bindings (`frontend/src/api/runs.ts`):**
  - Added typed client functions `getVersionSummary`, `getVersionGraph` (`layer`, `min_confidence`, `include_unconfirmed`), and `getVersionNodeDetail` matching `08-API-SPEC.md` §5.
- **React Flow Canvas, ELK Auto-Layout & Node Inspector (`frontend/src/features/model/*`):**
  - Added `@xyflow/react@13.0.3` (`MIT`) and `elkjs@0.12.2` (`EPL-2.0` elected per `DEC-0035`) in [THIRD_PARTY.md](THIRD_PARTY.md), bundled locally via `elk.bundled.js` (`elkLayout.ts`) with nested trust-boundary group boxes (`trustBoundary`), token-styled typed entity nodes (`modelEntity`), `ProvenanceGlyph` markers, and dashed edges for unconfirmed assumptions (`ModelGraphCanvas.tsx`).
  - Implemented `NodeInspector` showing node metadata, facts with `UnknownPattern` (`searched[]`), inline `PATCH /facts/{fid}` editing, evidence chips wired to `EvidenceViewer`, and linked threat navigation.
  - Implemented `ModelGraphScreen` (`S8`) with `layer` / `min_confidence` / `include_unconfirmed` filters, toggleable minimap, `[Graph view] / [Table view]` accessible toggle, `unconfirmed-model` banner, loading/empty/error/permission-denied states, wired into `App.tsx` (`/projects/:id/model` and `/projects/:id/threats` placeholder).
  - Verified via `ModelGraphFlow.test.tsx` (`19` Vitest tests passing across F1..F4 + `axe-core`), `eslint`, `tsc -b --noEmit`, `vite build`, and full `./ci/all`.

### Step F3 — Run detail and confirmation gate + Monaco evidence (`S6`, `S7`)

- **Runs & Gate Typed API Client (`frontend/src/api/runs.ts`):**
  - Added typed contracts and endpoints for `/projects/{id}/runs`, `/runs/{id}`, `/runs/{id}/coverage-report`, `/runs/{id}/cancel`, `/runs/{id}/retry-stage`, SSE `/runs/{id}/events`, `/projects/{id}/versions`, `/versions/{id}/gate`, `/versions/{id}/facts`, `/gate-items/{id}/resolve`, `/facts/{id}`, `/versions/{id}/gate/bulk-confirm`, and `/versions/{id}/gate/approve`.
- **Offline Monaco Evidence Viewer (`frontend/src/components/evidence/MonacoPane.tsx`, `EvidenceViewer.tsx`):**
  - Added `monaco-editor@0.58.0` (`MIT`) in [THIRD_PARTY.md](THIRD_PARTY.md), mounted directly with Vite local WebWorker bundling (`?worker`) and zero external CDN URLs (`DEC-0034`), read-only editor decorations (`.tmp-evidence-highlight`), and an accessible line-numbered fallback for `jsdom`/constrained environments.
- **Screens S6, S7 & App Routing (`frontend/src/features/runs/*`, `App.tsx`):**
  - Implemented `RunDetailScreen` (`S6`) with live SSE stage updates, token/cost/warning summaries, extraction coverage breakdown, stage failure messages, `[Retry stage]`, `[Cancel run]` (`ConfirmDialog`), `[Open gate]`, plus loading/empty/error/permission-denied states.
  - Implemented `ConfirmationGateScreen` (`S7`) 3-pane workspace with priority-ranked queue (`j`/`k`/`a`/`r`/`u`/`e` keyboard review + visible buttons), node facts card + `searched[]` absence badges, `ConfirmDialog` reject reason + `"unconfirmed model"` Skip gate modal, `[Bulk confirm high confidence]` with `[Undo bulk confirm]` token rollback, and side-by-side `EvidenceViewer`.
  - Wired `/projects/:id/runs/:runId`, `/projects/:id/gate`, and `/projects/:id/model` in `App.tsx`.
  - Verified via 16 Vitest + `axe-core` tests (`RunsAndGateFlow.test.tsx`), `eslint`, `tsc -b --noEmit`, `vite build`, and full `./ci/all`.

### Step F2 — Projects list, wizard, inputs + gap questions (`S2`, `S3`, `S5`)

- **Typed Project & Inputs API Client (`frontend/src/api/client.ts`, `auth.ts`, `projects.ts`):**
  - Extracted shared HTTP/CSRF helper into `frontend/src/api/client.ts` (supporting JSON and `FormData` multipart uploads cleanly) and added typed client bindings for `/api/v1/projects/*` (`list`, `get`, `create`, `update`, `archive`, `inputs`, `completeness`, `questions`, `business-rules`, `runs`).
- **Design-System Project Primitives (`frontend/src/components/projects/ProjectPrimitives.tsx`):**
  - Implemented `WizardStepper`, `RepoSourceForm`, `FileDropzone`, `CompletenessPanel` (mandatory/recommended checklists + 9-layer readiness with hatched `"Not assessed"` markers), and inline `GapQuestionForm` (`boolean`, `choice`, `text` locking answers as `Human`-sourced with `ProvenanceGlyph`).
- **Screens S2, S3, S5 & App Routing (`frontend/src/features/projects/*`, `App.tsx`):**
  - Implemented `ProjectsListScreen` (`S2`) with search, `Kind`/`Status`/`Owner` filters, saved view presets, client clone `Duplicate` (`DEC-0033`), `ConfirmDialog` archival, RBAC gating, plus loading/empty/error/permission-denied states.
  - Implemented 5-step `NewProjectWizard` (`S3`: Basics -> Approach -> Inputs -> Context -> Review) creating/updating project drafts and blocking Step 3 `Continue` whenever mandatory inputs are missing (`FR-P-2`).
  - Implemented `ProjectInputsScreen` (`S5`) with `[Add input type]` switcher, registered inputs table, inline `GapQuestionForm`, completeness meter, and `[Start run]` (`Idempotency-Key`) wired into `App.tsx` (`/projects`, `/projects/new`, `/projects/:id/inputs`, `/projects/:id/runs/:runId`).
  - Verified via 12 Vitest + `axe-core` tests (`ProjectsFlow.test.tsx`), `eslint`, `tsc -b --noEmit`, and `vite build`.

### Step 20 — Basic exports and CLI (`FR-O-1`, `FR-O-9`, `FR-I-1`)

- **Database Schema & Model (`alembic/versions/0005_exports.py`, `03-DATA-MODEL.md`, `tmp/core/model/orm.py`):**
  - Added tenant-isolated `exports` table via reversible Alembic migration `0005_exports` (with RLS `tenant_isolation`, `tmp_runtime` grants, `ArtifactStore` pointer, and `(tenant_id, version_id, idempotency_key)` uniqueness, `DEC-0032`) and `ExportORM`.
- **CSV / JSON / Markdown Register Exporters (`tmp/outputs/exporters.py`, `service.py`, `api/routers/exports.py`):**
  - Implemented `render_csv_export`, `render_json_export`, and `render_markdown_export` embedding `model_version`, `run_id`, completeness score, confidence summary, and explicit `unconfirmed_model` banners while neutralizing spreadsheet formula injection.
  - Exposed `POST /api/v1/versions/{vid}/exports` (`202`, `Idempotency-Key`), `GET /api/v1/exports/{eid}`, and `GET /api/v1/exports/{eid}/download` (explicitly audit-logged via `AuditService`).
- **Standalone HTTP CLI (`tmp/cli/client.py`, `tmp/cli/main.py`):**
  - Implemented `tmp` CLI commands (`login`, `project create`, `input add`, `run start [--wait]`, `run wait`, `export`) speaking purely over `/api/v1/*` via `httpx` with zero server imports and verified end-to-end against PostgreSQL + ASGI test server.

### Step 19 — Review lifecycle and requirements (`FR-R-1`, `FR-R-2`, `FR-R-6`)

- **Threat State Machine & Mentions (`tmp/review/state_machine.py`):**
  - Implemented `ALLOWED_THREAT_TRANSITIONS` and `validate_threat_transition` enforcing legal review transitions (`ConflictError` on illegal jumps such as `proposed/needs_info/rejected -> mitigated`), required non-empty reasons on `rejected` and `risk_accepted`, `Role.SECURITY_LEAD` RBAC + valid non-past `expires_on` on `risk_accepted`, and `extract_mentions` for `@handle` / `@email` parsing.
- **Review Lifecycle Service (`tmp/review/service.py`, `DEC-0031`):**
  - Implemented `ReviewService` with filtered/sorted/paginated register listing (`filter[state|risk|layer|tag|verification|assignee]` and flat aliases), full threat dossier aggregation (`evidence`, `facts`, `controls` + KB standard refs, `requirements`, `test_cases`, `comments`), atomic `bulk_update_threats`, audited `patch_threat` / risk override / risk acceptance, tenant-scoped `@mention` comment resolution, and security requirements tracking (`open`, `in_progress`, `done`, `wont_fix`).
- **API Endpoints & Verification (`api/routers/threats.py`, `api/schemas/review.py`):**
  - Exposed all `08-API-SPEC.md` §6 endpoints (`/versions/{vid}/threats`, `/threats/{tid}`, `/threats/{tid}/risk-accept`, `/threats/{tid}/comments`, `/threats/bulk`, `/projects/{pid}/requirements`, `/threats/{tid}/tests`) wrapped with `@audited` (`FR-A-5`) and added unit + PostgreSQL integration tests.

### Step 18 — Risk, controls, 360 coverage (`FR-T-6`, `FR-T-7`, `FR-T-10`)

- **Prompt Bundle & Risk Scoring (`backend/prompts/P-RISK-FACTORS/`, `tmp/core/model/risk.py`):**
  - Authored `P-RISK-FACTORS` (`v1.md`, `meta.yaml`, `schema.json`) per `09-LLM-PROMPTS.md` (`allow_tools: false`, factor bounds `1..5`, explicit `unknown_template`).
  - Implemented deterministic `compute_deterministic_risk_score` supporting `qualitative_matrix`, `dread`, and `cvss_like` methods (`DEC-0030`), `RiskService` for tenant-scoped `settings` (`GET/PUT /api/v1/settings/risk` restricted to `Role.ADMIN`), and `override_threat_risk` enforcing a non-empty `reason` and recording `AuditLogORM` entries.
- **Control Mapping & Residual Risk (`tmp/engine/controls.py`, `tmp/engine/scoring.py`):**
  - Implemented `evaluate_threat_controls` importing built-in `mitigations` KB catalogs (`MIT-*` -> ASVS, NIST SP 800-53, CIS mappings), reading verified control presence from confirmed `control.present` and mapped security facts (`ControlAppliedORM`), and computing deterministic `residual_risk` (`FR-T-7`).
  - Wired `execute_scoring_stage` (preserving human risk overrides, supporting deterministic-only fallback, and recording `P-RISK-FACTORS` prompt versions) into Celery worker task dispatch.
- **360 Coverage Matrix & Verification (`tmp/engine/coverage360.py`, `api/routers/versions.py`):**
  - Added 9-layer 360 coverage matrix (`build_coverage_360`, `GET /api/v1/versions/{version_id}/coverage`) merging into `ModelVersionORM.coverage_report` and explicitly flagging layers without evidence as `not_assessed` (`hatched: true`).
  - Added unit (`test_FR_T_6_T_7_T_10_risk_controls_coverage.py`) and PostgreSQL integration (`test_FR_T_6_T_7_T_10_risk_controls_coverage_pipeline.py`) tests.

### Step 17 — Verification layer (`FR-V-1`..`FR-V-3`, `FR-V-6`, `FR-V-7`)

- **Standalone Evidence Checker (`tmp/verification/evidence_checker.py`, `DEC-0029`):**
  - Implemented `EvidenceSourceIndex` and `check_threat_evidence` verifying `file` existence and `(start_line, end_line)` bounds across workspaces and ZIP/IaC/diagram/document `ArtifactStore` inputs without importing `tmp.ingestion`, rejecting path traversal, nonexistent files/lines, missing diagram elements, and unknown `input_id` or answer refs.
- **LLM Verifier, Confidence Propagation & Free-Text Sanitizer (`tmp/verification/verifier.py`, `sanitizer.py`):**
  - Implemented `verify_threat_record` invoking `P-VERIFY-THREAT` through `LLMGateway`, guarding `"verified"` promotions, assigning `VerificationState` (`verified`, `plausible`, `needs_info`), downgrading `"contradicted"` threats to `needs_info` with deduplicated open `GateItemORM` rows (`priority=0.95`), enforcing `propagate_min_confidence` across supporting facts (`FR-V-3`), and sanitizing free-text threat fields against `<script>`, `<system>`, `<data>`, control/bidi characters, and secrets (`FR-V-7`).
- **Pipeline Stage & Verification (`tmp/verification/stage.py`, `tmp/workers/tasks.py`):**
  - Wired `execute_verifying_stage` into Celery worker dispatch for `"verifying"`, supporting graceful deterministic-only fallback when unconfigured and recording `runs.config.prompt_versions["P-VERIFY-THREAT"]`.
  - Added unit (`test_FR_V_1_V_3_V_6_V_7_verification.py`, covering all 6 fixtures in `tests/fixtures/injection/`) and PostgreSQL integration (`test_FR_V_verifying_stage_pipeline.py`) tests.

### Step 16 — Threat reasoning and merge (`FR-T-2`..`FR-T-5`)

- **Prompt Bundles (`backend/prompts/P-THREAT-CONTEXT/`, `backend/prompts/P-ABUSE-CASE/`):**
  - Authored `P-THREAT-CONTEXT` (`v1.md`, `meta.yaml`, `schema.json`) and `P-ABUSE-CASE` (`v1.md`, `meta.yaml`, `schema.json`) per `09-LLM-PROMPTS.md` (`allow_tools: false`, nonce-delimited `<data>` blocks, schema caps, explicit `unknown_template`).
- **Context Slicing, Grounded Reasoning & Abuse Cases (`tmp/engine/slicer.py`, `tmp/engine/reasoning.py`):**
  - Implemented Tier-1/Tier-2 per-component / per-boundary `build_reasoning_slices` (facts, rule candidates, and up to 3 redacted `DataBlock` excerpts per slice) plus `extract_workflow_payload`.
  - Implemented `run_contextual_reasoning` and `run_abuse_case_reasoning` rejecting any LLM output lacking a valid supplied `fact_id` or `evidence_id`, valid `target_ref`, or violated invariant (`P-ABUSE-CASE`), enforcing gateway confidence capping and min-confidence propagation.
- **Canonical Key Merge & Pipeline Stage (`tmp/engine/merge.py`, `tmp/engine/stage.py`, `tmp/workers/tasks.py`):**
  - Implemented `merge_threat_candidates` grouping duplicate candidates by `canonical_threat_key` with unioned tags/evidence/mitigations/rules, priority scenario selection, `unconfirmed_model` propagation, taxonomy prioritization (`FR-T-5`), and idempotent DB persistence (`persist_merged_threats`).
  - Wired `execute_threat_generation_stage` (supporting graceful deterministic-only fallback when no LLM provider is configured or reachable) into `"threat_generation"` Celery task dispatch.
- **Verification:**
  - Added unit (`test_FR_T_2_T_5_reasoning_and_merge.py`) and PostgreSQL integration (`test_FR_T_2_T_5_threat_generation_pipeline.py`) tests covering slice bounds, ungrounded LLM threat rejection, abuse-case invariant checks, duplicate merge tag unioning, `runs.config.prompt_versions`, `unconfirmed_model` flag inheritance, and deterministic fallback.

### Step 15 — Knowledge base, rule engine, candidate generation (`FR-K-1`, `FR-K-2`, `FR-K-4`, `FR-T-1`)

- **Spec & License Bookkeeping (`03-DATA-MODEL.md`, `DECISIONS.md`, `THIRD_PARTY.md`):**
  - Added `api.spec_mismatch` to `03-DATA-MODEL.md` §6 Fact Key Catalog (`DEC-0028`) and recorded licenses/versions for all 14 starter Knowledge Base catalogs (`cwe`, `capec`, `attack_enterprise`, `attack_cloud`, `atlas`, `owasp_top10`, `owasp_api`, `owasp_llm`, `owasp_asvs`, `linddun`, `nist_800_53`, `cis_controls`, `csa_ccm`, `mitigations`) in `THIRD_PARTY.md`.
- **Knowledge Base Seed Bundles, Importer & Rule Loader (`backend/kb/`, `backend/rules/rule.schema.json`, `tmp/core/kb/`):**
  - Added concise identifier-and-title KB seed manifests (`weaknesses_patterns.yaml`, `frameworks_standards.yaml`, `mitigations.yaml` with cross-framework mappings and all 15 starter controls from `10-KNOWLEDGE-RULES.md` §5), idempotent `KBRepository`/`importer.py` enforcing non-empty license/version and length guards against pasted prose, and `KBQueryService`.
  - Authored JSON Schema `rule.schema.json`, schema-validating loader (`rules_loader.py`), deterministic SHA-256 `RulePackManifestSet`, and DB persistence (`rule_packs`).
- **27 Starter Rules & Rule Engine (`backend/rules/*/*.yaml`, `tmp/engine/evaluator.py`, `tmp/engine/candidates.py`):**
  - Authored all 27 starter rules across 8 packs (`stride`, `owasp_api`, `supply_chain`, `deployment`, `operations`, `graph_queries`, `llm`, `linddun`), each paired with `.test.yaml` cases covering positive hits, negative controls, and explicit unknown handling.
  - Implemented deterministic rule and restricted graph-query DSL evaluator (`evaluate_rules_on_graph`, `generate_candidates_for_run`) enforcing verified-absence `searched[]` checks, minimum confidence propagation, tag/mitigation attachment, canonical threat key generation (`canonical_threat_key_for`), and recording `rule_pack_hash` / `rule_packs` in `runs.config`.
- **API Endpoints (`tmp/api/schemas/kb.py`, `tmp/api/routers/kb.py`, `container.py`, `app.py`):**
  - Exposed `GET /api/v1/kb/sources`, `GET /api/v1/kb/items`, and `GET /api/v1/rules/packs` (`08-API-SPEC.md` §8) with OpenAPI parity and authentication checks.
- **Verification:**
  - Added unit (`test_FR_K_1_K_2_K_4_T_1_kb_and_rules.py`) and PostgreSQL integration (`test_FR_K_1_K_2_T_1_kb_rules_and_api.py`) tests covering KB license validation, all 27 starter rule `.test.yaml` suites, graph CTE execution, `runs.config` hashing, and API endpoints.

### Step 14 — Confirmation gate (`FR-G-1`..`FR-G-5`, `FR-M-3`)

- **Confirmation Gate & Model Inspection Service (`tmp/core/model/gate_service.py`, `tmp/core/common/config.py`, `backend/config/defaults.yaml`):**
  - Implemented priority-scored queue planning (`compute_gate_priority` = `impact * (1 - confidence)`, `plan_gate_candidates`, `ensure_gate_queue_in_session`) prioritizing cross-source disagreements, internet-facing entry points, authn/authz/secrets/rate-limit facts, sensitive datastores, trust boundaries, and low-confidence/unknown items.
  - Implemented `GateService` actions (`resolve_gate_item` for `confirm|edit|reject|unknown` locking facts as `SourceType.HUMAN`, `bulk_confirm` + single-use `undo_bulk_confirm` backed by `AuditLogORM` snapshot within configurable `model.gate_undo_window_seconds` = `600`, `approve_gate` with `skip=true` propagating `unconfirmed_model` onto `ThreatORM` and `RunORM.config`, plus version/graph/node/fact read and `patch_fact` edit operations).
- **Re-Run Locked Fact Preservation & Pipeline Integration (`tmp/ingestion/code/assembler.py`, `stage.py`, `run_service.py`, `api/deps/container.py`):**
  - Updated `ensure_run_draft_version` and ingestion persisters (`persist_inventory`, `persist_adapter_results`, `persist_security_facts`, `persist_deployment_artifacts`) to auto-link prior project versions when `baseline_version_id` is absent and carry forward locked human facts (`carry_forward_locked_facts`) before deterministic fact upserts.
  - Wired `ensure_gate_queue_in_session` into `execute_assemble_stage` and connected shared dispatcher updates between `RunService` and `GateService` in `AppRuntime`.
- **API Endpoints & OpenAPI Parity (`tmp/api/schemas/gate.py`, `tmp/api/routers/versions.py`):**
  - Exposed all `08-API-SPEC.md` §5 endpoints (`/projects/{project_id}/versions`, `/versions/{version_id}`, `/versions/{version_id}/graph`, `/versions/{version_id}/nodes/{node_id}`, `/versions/{version_id}/facts`, `/facts/{fact_id}`, `/versions/{version_id}/gate`, `/gate-items/{gate_item_id}/resolve`, `/versions/{version_id}/gate/bulk-confirm`, `/versions/{version_id}/gate/approve`) with `@audited` logging and `WriterPrincipal` RBAC.
- **Verification:**
  - Added unit tests (`test_FR_G_1_G_5_confirmation_gate.py`) and end-to-end PostgreSQL integration test (`test_FR_G_1_G_5_gate_api_and_rerun_pipeline.py`) verifying priority ordering, side-by-side evidence, bulk confirm + undo, locked fact persistence across re-runs, gate skip propagation, immutability on confirmed versions, tenant isolation, and OpenAPI parity.

### Step 13 — Gap fill, coverage report, gap questions (`FR-C-10`, `FR-C-11`, `FR-C-12`, `FR-P-6`)

- **Prompt Bundle & Coverage Engine (`backend/prompts/P-GAP-QUESTIONS/`, `tmp/core/model/coverage_report.py`):**
  - Added versioned `P-GAP-QUESTIONS` (`meta.yaml`, `schema.json`, `v1.md`) prompt bundle targeting metadata-only unresolved/low-confidence facts (`maxItems: 20`).
  - Implemented `ExtractionCoverageReport` (`compute_extraction_coverage_report`, Hamilton largest-remainder basis-point rounding guaranteeing exact `100.0%` tier sum across adapter/generic/LLM/unresolved) and `validate_verified_absence_facts` (`value=false` requires non-empty `searched[]`) persisted to `model_versions.coverage_report`.
- **LLM Slice Gap Fill & Pipeline Integration (`tmp/ingestion/code/gap_fill.py`, `assembler.py`, `stage.py`, `workers/tasks.py`):**
  - Implemented bounded slice selection (`select_unresolved_slices`), `P-EXTRACT-SLICE` invocation through `LLMGateway` (`confidence <= 0.8`, evidence-ID/quote validation, verified-absence `searched[]` checks, zero whole-repo prompts), and `P-GAP-QUESTIONS` candidate filtering (`run_gap_questions`, no code sent).
  - Wired `execute_gap_fill_stage`, `execute_assemble_stage` (deterministic even in rules-only mode), `execute_gap_questions_stage`, and `"gap_fill"` / `"assemble"` / `"gap_questions"` Celery worker routing (`ServiceUnavailableError` maps cleanly to `blocked_llm` without halting `assemble`).
- **Verification:**
  - Added unit tests (`test_FR_C_10_C_11_C_12_gap_fill_and_coverage.py`) and full PostgreSQL integration test (`test_FR_C_10_C_11_C_12_P_6_gap_pipeline.py`) verifying bounded slices, schema/evidence-ID rejection, verified-absence rejection, exact `100.0%` coverage sum via `/api/v1/runs/{run_id}/coverage-report`, gap question answering, `LLMCallORM` accounting, and offline `blocked_llm` handling.

### Step 12 — Deployment artifacts and environment profile (`FR-C-9`, `FR-E-1`..`FR-E-3`)

- **Spec & Decisions (`03-DATA-MODEL.md`, `DECISIONS.md`):**
  - Added `deploy.ingress_path` and `deploy.config_management` to `03-DATA-MODEL.md` §6 (`DEC-0026`), and documented line-preserving pure-Python Dockerfile/HCL2 parsing alongside PyYAML (`DEC-0025`).
- **Deployment Artifact Extractors (`tmp/ingestion/code/deploy_artifacts.py`):**
  - Implemented static, credential-free parsers for Dockerfile, Compose, Kubernetes/Helm (safe template stripping without `helm` execution), Terraform (`.tf` / `.tf.json`), CloudFormation, and CI/CD configs (GitHub Actions, GitLab CI, Jenkinsfile, CircleCI, Azure Pipelines), emitting `env_item` nodes and canonical `deploy.*`, `secrets.*`, `build.*`, and `ops.*` facts with `Redactor`-sanitized line-range evidence.
- **Standalone Environment Profile, Gap Questionnaire Sync & API (`tmp/core/model/environment.py`, `project_service.py`, `assembler.py`, `stage.py`, `workers/tasks.py`, `api/routers/versions.py`):**
  - Built 9-field standalone `FR-E-1` environment profile assembler with per-field provenance, human-answer precedence, and idempotent `GapQuestionORM` generation/carry-forward; wired `execute_deployment_artifacts_stage`, `"iac"` acquisition handling, worker routing, `_layer_for_fact_key` mappings, and `GET /api/v1/versions/{version_id}/environment`.
- **Verification:**
  - Added unit tests (`test_FR_C_9_FR_E_deployment_artifacts_and_profile.py`) and end-to-end PostgreSQL integration test (`test_FR_C_9_FR_E_environment_profile_pipeline.py`) verifying artifact parsing without cloud credentials, secret redaction, gap question answering into `confirmed` human facts, tenant isolation, and OpenAPI schema parity.

### Step 11 — Security facts engine and secret scanning (`FR-C-7`, `FR-C-13`)

- **Spec & Decisions (`03-DATA-MODEL.md`, `DECISIONS.md`):**
  - Added catalog fact keys (`input.object_id_param`, `input.pagination_limit`, `output.verbose_errors`, `output.field_filtering`, `authn.password_hashing`, `http.security_headers`) in `03-DATA-MODEL.md` §6 (`DEC-0024`).
  - Documented dual-mode bundled Semgrep-style YAML evaluation and optional CLI execution (`DEC-0023`).
- **Project-Owned Semgrep Rules & Runner (`backend/rules/semgrep/`, `tmp/ingestion/code/semgrep_runner.py`):**
  - Authored 15 original Semgrep-style rules across `sinks.yaml`, `authz_and_session.yaml`, and `input_output_headers.yaml` emitting canonical `input.reaches_sink`, `authz.*`, `session.cookie_flags`, `authn.password_hashing`, `output.*`, `input.pagination_limit`, and `http.security_headers` facts bound to `app.http_endpoint` or `component:application` with redacted evidence excerpts.
- **Secret Scanning & Pipeline Persistence (`tmp/ingestion/code/secret_scan.py`, `assembler.py`, `stage.py`, `workers/tasks.py`):**
  - Implemented repository secret detection (`secrets.hardcoded` storing `{type, location}` only, never raw secret values; empty/clean scans record `searched[]`) with `Redactor` enforcement in evidence/value persistence and `execute_security_facts_stage` worker routing.
- **Verification:**
  - Added positive/negative unit tests (`test_FR_C_7_C_13_security_facts_and_secrets.py`) and end-to-end PostgreSQL integration test (`test_FR_C_7_C_13_security_facts_stage_pipeline.py`) verifying sink/authz facts and secret redaction across facts, evidence, warnings, and logs.

### Step 10 — Java adapter, generic extraction, OpenAPI (`FR-C-5`, `FR-C-6`)
- Added `tree-sitter-java` (`0.23.5`, `MIT`) to `backend/pyproject.toml`, `backend/requirements.lock`, and `THIRD_PARTY.md`.
- Added Maven (`pom.xml`) and Gradle (`build.gradle`, `build.gradle.kts`) parsing (`ingestion/code/manifests.py`) and Java `tree-sitter` language/import inventory (`ingestion/code/inventory.py`).
- Implemented pure static `SpringBootAdapter` backed by `tree-sitter-java` (`ingestion/code/adapters/spring_boot.py`), extracting `@RestController`/`@RequestMapping`/`@*Mapping` routes, `@PreAuthorize`/`@Secured`/`@PermitAll`/`SecurityFilterChain` auth facts, JPA/JDBC/Spring datasource stores, and `RestTemplate`/`WebClient`/`@FeignClient` outbound calls.
- Implemented generic-tier extraction (`ingestion/code/generic_extract.py`) covering OpenAPI 2.0/3.x, JSON/text route dumps, Kubernetes `Ingress` / `HTTPRoute` / Nginx gateway configs, and Dockerfile / Compose container ports.
- Implemented code-vs-spec cross-source comparator (`ingestion/code/cross_source.py`) and wired generic extraction + candidate `api.spec_mismatch` facts and open `GateItemORM` items into `ingestion/code/assembler.py` and `ingestion/code/stage.py`.
- Added Step 10 unit and PostgreSQL integration tests (`tests/unit/test_FR_C_5_C_6_java_generic_and_cross_source.py`, `tests/integration/test_FR_C_5_C_6_spring_openapi_gate_pipeline.py`).

### Step 9 — Inventory and adapter interface with Python adapters (`FR-C-3`, `FR-C-5`, `FR-C-8`)
- Added `tree-sitter` (`0.27.0`, `MIT`) and `tree-sitter-python` (`0.25.0`, `MIT`) to `backend/pyproject.toml`, `backend/requirements.lock`, and `THIRD_PARTY.md`.
- Implemented immutable `FileTree` snapshot abstraction (`ingestion/code/file_tree.py`), pure ingestion DTOs (`ingestion/code/models.py`), manifest/lockfile extractors for `pyproject.toml`, `requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `package.json`, and `package-lock.json` (`ingestion/code/manifests.py`), and `tree-sitter`-backed language/framework inventory (`ingestion/code/inventory.py`).
- Implemented `FrameworkAdapter` protocol (`detect`, `entry_points`, `auth_facts`, `data_layer`, `outbound_calls`) and pure static Python adapters for FastAPI, Flask, and Django/DRF (`ingestion/code/adapters/`, `ingestion/code/python_ast.py`).
- Implemented canonical model assembler (`ingestion/code/assembler.py`) persisting `system`/`component`/`trust_boundary`/`app.http_endpoint`/`datastore`/`queue`/`external_system`/`dependency` nodes, edges, provenance-validated facts (`unknown` with `searched[]` when absent), and adapter coverage reports, wired to `inventory` and `adapters` stages in `ingestion/code/stage.py` and `workers/tasks.py`.
- Added Step 9 unit and PostgreSQL integration tests (`tests/unit/test_FR_C_3_C_5_C_8_inventory_and_python_adapters.py`, `tests/integration/test_FR_C_3_C_5_C_8_inventory_adapters_pipeline.py`).

### Step 8 — Acquire and sandbox (`FR-C-1`, `FR-C-2`, `FR-C-4`)
- Expanded `IngestLimits` (`max_binary_blob_bytes`, `max_zip_compression_ratio`, `allowed_local_roots`, `workspace_root`) and added `SandboxSettings` (`non_root_uid`, `non_root_gid`, `read_only_root_fs`, resource limits, `network_mode`, `disable_git_hooks`) in `defaults.yaml` and `core/common/config.py`.
- Implemented safe code acquisition and limits modules under `ingestion/code/`: `limits.py` (`AcquisitionLimits`, relative-path/traversal validation, active `.git/hooks` detection, binary detection), `sandbox.py` (`WorkerSandboxProfile`, `sandboxed_git_env`, profile validation), `acquire.py` (`acquire_git` with allowlist + SSRF IP blocklist + askpass/SSH key env + shallow `--depth 1` commit pinning, `acquire_zip` with streaming zip-bomb/ratio/symlink/traversal/hook/binary checks, `acquire_local_path` with `allowed_local_roots` containment + pure-Python `.git/HEAD` resolution), and `stage.py` (`execute_acquire_stage`).
- Wired `stage_handler_factory` in `core/model/run_service.py` and `workers/tasks.py` so workers execute Step 8 acquisition on `"acquire"`.
- Hardened `deploy/docker-compose.yml` (`worker-ingest` non-root `10001:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `noexec` tmpfs, `mem_limit`, `cpus`, `pids_limit`, isolated networks) and `backend/Dockerfile` (`git`, `openssh-client`).
- Added Step 8 unit and PostgreSQL integration tests (`tests/unit/test_FR_C_1_C_2_C_4_acquire_and_sandbox.py`, `tests/integration/test_FR_C_1_C_2_C_4_acquire_stage_integration.py`) and logged `DEC-0022`.

### Step 7 — Orchestrator and workers (`NFR-6`, `FR-L-6`, `FR-L-8`)
- Added `redis` (`7.4.1`, `MIT`) runtime dependency and configurable `WorkerSettings` (`stage_soft_time_limit_seconds`, `stage_time_limit_seconds`, `stage_max_retries`, `retry_backoff_seconds`, SSE polling settings) in `defaults.yaml` and `AppSettings`.
- Added reversible migration `0004_run_idempotency` adding `runs.idempotency_key` with partial unique index and stage lookup indexes.
- Implemented `RunService` (`core/model/run_service.py`) with stateless Postgres state transitions (`created -> queued -> ingesting -> modeling -> awaiting_gate -> threat_generation -> verifying -> scoring -> completed`), `Idempotency-Key` deduplication, per-(run, stage, input_hash) atomic claim + crash resumption, token/cost budget enforcement preserving partial stage outputs (`budget_exceeded`), and `blocked_llm` degradation (`DEC-0019`).
- Configured Celery tasks and dispatchers (`workers/celery_app.py`, `workers/tasks.py`, `workers/dispatcher.py`) with late acks, `task_reject_on_worker_lost`, stage time limits, and backoff retries.
- Implemented all Section 4 REST & SSE endpoints (`api/schemas/runs.py`, `api/routers/runs.py`) wired into `AppRuntime` with RBAC, mandatory-input preflight validation (`FR-P-2`), and `@audited` mutation logging.
- Added Step 7 unit, OpenAPI contract, and PostgreSQL integration tests (`tests/unit/test_FR_L_6_NFR_6_run_orchestration.py`, `tests/integration/test_FR_L_6_NFR_6_runs_api_and_worker.py`).

### Step 6 — Projects, inputs, completeness (`FR-P-1` to `FR-P-6`, `FR-P-8`)
- Added content-addressed storage interface and standalone filesystem backend (`core/common/storage.py`) deduplicating blobs by `(tenant_id, sha256)` with path-traversal protection and safe unreferenced cleanup.
- Added configurable approach mandatory/recommended input policies (`defaults.yaml` -> `AppSettings.project_inputs`, `core/model/completeness_policy.py`) enforcing `max_business_rules: 20` and returning actionable missing-mandatory descriptors.
- Added reversible Alembic migration `0003_gap_questions` and `GapQuestionORM` with PostgreSQL `FORCE ROW LEVEL SECURITY`.
- Implemented `ProjectService` (`core/model/project_service.py`) and Section 3 REST endpoints (`/api/v1/projects`, `/members`, `/completeness`, `/inputs` multipart + repo JSON, `/business-rules`, `/questions/{qid}/answer`, `/assumptions/{aid}/confirm`) with `ETag`/`If-Match` (`412`), upload rate limiting (`429`), RBAC enforcement, and `@audited` mutation logging.
- Added Step 6 unit, OpenAPI contract, and PostgreSQL integration tests (`tests/unit/test_FR_P_projects_inputs_completeness.py`, `tests/integration/test_FR_P_projects_api.py`).

### Step F1 — Design system and application shell (`NFR-9`, `06-UI-DESIGN-SYSTEM.md`)
- Added CSS design tokens (`frontend/src/design/tokens.css`) and Tailwind v4 variable theme (`frontend/src/design/index.css`) with light/dark mode (`prefers-color-scheme` + `[data-theme]` toggle), reduced-motion support, `2px` accent focus rings, hatch pattern utilities, and self-hosted `@fontsource/ibm-plex-sans` + `@fontsource/jetbrains-mono`.
- Implemented core UI design system components under `frontend/src/components/`: `AppShell`, `NavRail`, `TopBar`, `PageHeader`, `Tabs`, `SplitPane`, `InspectorPanel`, `CommandPalette` (`Ctrl+K`), virtualized keyboard-navigable `DataTable` (`@tanstack/react-virtual`), `ProvenanceGlyph`, `ConfidenceMeter`, `UnknownPattern`, `EvidenceChip`, `SeverityBadge`/`StateBadge`/`VerificationBadge`/`TierBadge`, `Banner`, `ToastRegion`, `Dialog`/`ConfirmDialog`, `EmptyState`, `Skeleton`, `ErrorState`, `PermissionDeniedState`, and accessible form controls.
- Implemented dev-only `/design` showcase route (`DesignShowcasePage`) demonstrating all components, provenance combinations, 5,000 virtualized rows, and required states (`loading`, `empty`, `error`, `permission_denied`).
- Implemented CSRF-aware Step 2 auth client (`frontend/src/api/auth.ts`) and `LoginScreen` (email/password, optional TOTP field, `401`/`429`/`403` state mapping, sign out).
- Added Vitest + Testing Library + `axe-core` tests (`DesignSystem.test.tsx`, `LoginScreen.test.tsx`) and Playwright keyboard flow test (`e2e/smoke.spec.ts`).

### Step 5 — Evaluation harness skeleton (`FR-H-1`, `FR-H-2`)
- Implemented `eval/schemas.py` and `eval/thresholds.py` with configurable metric gates and regression tolerances (`eval/thresholds.yaml`) aligned to `docs/spec/12-TEST-EVAL.md` section 2.
- Implemented `eval/metrics/calculators.py` computing all 18 evaluation metrics (`entry_point_recall`, `entry_point_precision`, `auth_fact_accuracy`, `unsupported_absence_rate`, `evidence_validity_rate`, `threat_recall`, `threat_precision`, `hallucinated_reference_rate`, `stability`, `reviewer_acceptance_rate`, `cost_per_run_usd_per_10kloc`, `cache_hit_rate`, `incremental_efficiency`, `time_to_baseline_seconds`, `wrongly_downgraded_exploitable_findings`, `vc_mapping_accuracy`, `vc_dedupe_accuracy`, and `graph_vs_slices_recall_delta`).
- Implemented `eval/compare.py` (run-over-run delta and regression detection), `eval/report.py` (`metrics.json` and `report.md`), `eval/runner.py` (`run` and `compare` CLI plus static AST extractor), `eval/baselines/plain_llm.py`, and upgraded `eval/smoke.py` (`ci/eval-smoke`).
- Added the synthetic mini app `eval/synthetic/mini_payments/` and gold model/threats fixtures `eval/gold/mini_payments/`, plus Step 5 tests in `backend/tests/unit/test_FR_H_evaluation_harness.py`.

### Step 4 — Canonical model service (`FR-M-1`, `FR-M-2`, `FR-M-3`, `FR-M-5`, `FR-P-5`)
- Added canonical stable-key helpers (`core/model/keys.py`), deterministic SHA-256 content hashing and unknown-value detection (`core/model/hashing.py`), and Pydantic domain models with provenance-envelope validation (`core/model/entities.py`).
- Added model structural and semantic consistency validator (`core/model/validator.py`: orphan edges, entry points missing authentication facts, datastores outside trust zones, orphan nodes).
- Added evidence-driven 9-layer completeness calculator (`core/model/completeness.py`) configured via `AppSettings.model` (`defaults.yaml`, never driven by LLM confidence).
- Implemented `ModelService` (`core/model/service.py`) enforcing version immutability after confirmation, human-locked fact protection and cross-version carry-forward via stable keys, deferred trigger-safe evidence replacement, and persisted completeness snapshots.
- Implemented `GraphQueryService` (`core/model/graph_queries.py`) with cycle-safe PostgreSQL `WITH RECURSIVE` CTE queries for reachability, simple paths, path existence, and trust-boundary crossings with tenant/RLS scoping.
- Added `hypothesis`-backed property and unit tests (`tests/unit/test_FR_M_canonical_model.py`) plus PostgreSQL integration tests (`tests/integration/test_FR_M_model_service_and_graph_queries.py`).

### Step 3 — LLM gateway (`FR-L-1` to `FR-L-4`, `FR-L-7`, `FR-L-9`)
- Implemented `core/llm/redaction.py` (`detect-secrets` plugins + regex secret/PII redaction with placeholder mapping and counts-only tracking).
- Implemented `core/llm/prompts.py` (`PromptRegistry`, shared `SP-0` preamble, nonce-delimited `<data>` wrapping with closing-tag neutralization, and `max_input_tokens` truncation) plus initial versioned prompt bundles (`P-EXTRACT-SLICE`, `P-VERIFY-THREAT`, `P-DIAGRAM-VISION`).
- Implemented `core/llm/validator.py` (JSON Schema validation, forged evidence-ID and out-of-range line quote rejection, absent-without-`searched` check, and configurable confidence caps: `0.8` LLM, `0.5` vision).
- Implemented `core/llm/providers.py` (`LiteLLMProvider` supporting cloud and OpenAI-compatible servers, plus `RecordedFixtureProvider`) and `core/llm/gateway.py` (tool-less enforcement, bounded validation retries -> `unknown` fallback, `llm_calls` persistence, and metadata-only logging).
- Added adversarial prompt-injection fixtures (`tests/fixtures/injection/`) and unit + PostgreSQL integration tests.

### Step 2 — Auth, users, roles, audit (`FR-A-1`, `FR-A-3`, `FR-A-4`, `FR-A-5`, `FR-S-3`)
- Added Argon2id password hashing, AES-256-GCM encrypted TOTP secrets (`pyotp`), HMAC-SHA256 `HttpOnly`/`SameSite=lax`/`Secure` cookie sessions with double-submit `X-CSRF-Token` validation and logout revocation, SHA-256 hashed Bearer API tokens, and configurable fixed-window login rate limiting (`429`).
- Added RBAC FastAPI dependencies (`require_roles`, `AdminPrincipal`, `CurrentPrincipal`), `@audited` mutating endpoint decorator writing redacted `audit_log` records, and centralized `08-API-SPEC.md` JSON error handlers with `X-Request-Id`.
- Added API routers for `/api/v1/auth/{login,logout}`, `/api/v1/me`, `/api/v1/users`, `/api/v1/tokens`, and `/api/v1/{health,ready,version}`.
- Added reversible migration `0002_auth_and_lookup_rls` and unit + PostgreSQL integration tests covering role matrix, CSRF, TOTP, tokens, audit log coverage, and rate limiting.

### Step 1 — Database schema, migrations, tenancy (`FR-A-6`, `FR-M-1`, `NFR-14`)
- Added RFC 9562 UUIDv7 generator, typed domain exceptions, SQLAlchemy 2 session/RLS transaction helpers (`tmp_runtime` + `app.tenant_id`), and programmatic Alembic core/vuln migration helpers.
- Implemented canonical model enums, provenance validation (`evidence-required-unless-unknown`, `searched[]` required for `false`/`unknown`), SQLAlchemy ORM models, and aggregate repositories (`Tenant`, `User`, `Project`, `Run`, `ModelVersion`, `Threat`, `Platform`, `LLMCall`, `KB`, and isolated `Vuln`).
- Added reversible Alembic migrations (`0001_core_schema`, gated `0001_vuln_schema`), PostgreSQL `FORCE ROW LEVEL SECURITY` policies, `CHECK` constraints, deferred provenance constraint triggers, and `deploy/postgres/init.sql`.
- Added unit and `testcontainers` PostgreSQL integration tests verifying migrations/rollbacks, feature-gated `vuln_*` creation, cross-tenant RLS isolation across every repository, and SQL/repository provenance constraints.

### Step 0 — Repository scaffold and tooling (`NFR-12`, `NFR-13`)
- Relocated specification package into `docs/spec/` with `AGENTS.md` at repository root.
- Added root governance and tracking files (`README.md`, `DECISIONS.md`, `CHANGELOG.md`, `THIRD_PARTY.md`, `PROGRESS.md`).
- Scaffolded `backend/` (`pyproject.toml`, `config/defaults.yaml`, `src/tmp/*` packages per `02-ARCHITECTURE.md`, minimal FastAPI `/api/v1/health` and Celery app, `import-linter` boundary contracts, `ruff`, `mypy --strict` on `tmp.core.*`, `bandit`, `pip-audit`, `pytest`).
- Scaffolded `frontend/` (Vite + React + strict TypeScript + ESLint + Vitest + Testing Library + Playwright skeleton).
- Added `deploy/docker-compose.yml` (`api`, `worker`, `postgres`, `redis`, `web` hello-world setup), `deploy/Caddyfile`, `eval/` layout + Step 0 smoke check, and `ci/` runners (`lint`, `typecheck`, `test`, `boundaries`, `eval-smoke`, `all`).


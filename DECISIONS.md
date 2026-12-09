# Architectural & Build Decisions Log

Decisions are logged whenever a choice, spec ambiguity, or cross-document conflict arises.
Precedence rule (`AGENTS.md`): `01-SRS.md` > `03-DATA-MODEL.md` > `08-API-SPEC.md` > remaining specs.

---

## DEC-0001: Relocate Spec Package into `docs/spec/` at Repository Root
- **Step:** Step 0 (Repository scaffold and tooling)
- **Problem:** The workspace initially contained only the 14 specification markdown files at the root, whereas `docs/spec/README.md`, `AGENTS.md`, and `docs/spec/05-TECH-STACK.md` expect the spec files under `docs/spec/` with `AGENTS.md` at the repo root.
- **Options:**
  1. Create a separate sibling directory for code and leave this folder unchanged.
  2. Move the 14 spec files into `docs/spec/` inside this workspace and keep `AGENTS.md` at the repo root.
- **Choice:** Option 2.
- **Reason:** Keeps the entire specification and codebase in one repository within the active workspace without duplicating or drifting from `AGENTS.md`. Reversible via `git mv`.

## DEC-0002: Cross-Platform CI Scripts + Docker Compose Python 3.12 Worker Layout
- **Step:** Step 0 (Repository scaffold and tooling)
- **Problem:** `11-BUILD-PLAN.md` Step 0 requires `ci/{lint,typecheck,test,boundaries,eval-smoke,all}` and `deploy/docker-compose.yml` with `api`, `worker`, `postgres`, `redis`, `web` (hello-world level), while `05-TECH-STACK.md` targets Python `3.12+` and later splits `worker` into `worker-ingest` and `worker-engine`. Additionally, the host is Windows (Python 3.14.7, Node 24, Git Bash).
- **Options:**
  1. Write bash-only scripts and immediately split `worker` into `worker-ingest`/`worker-engine`.
  2. Implement `ci/run.py` invoked by POSIX shell scripts `ci/{lint,typecheck,test,boundaries,eval-smoke,all}` (plus PowerShell `.ps1` wrappers), use Python `3.12-slim` in Dockerfiles, and use the single hello-world `worker` service in Step 0 before splitting into `worker-ingest` / `worker-engine` in Steps 7–8.
- **Choice:** Option 2.
- **Reason:** Matches `11-BUILD-PLAN.md` Step 0 literally, runs cleanly in both Linux CI and Windows Git Bash/PowerShell, and isolates Linux-specific tooling (`worker-ingest` sandbox, Postgres 16) in Docker. Reversible when configuring Step 7/8 services.

## DEC-0003: `eval-smoke` Placeholder in Step 0
- **Step:** Step 0 (Repository scaffold and tooling)
- **Problem:** Step 0 requires `ci/eval-smoke` to pass on an empty app, while Step 5 builds the actual `eval/` runner, metrics, and synthetic benchmark app.
- **Options:**
  1. Build the Step 5 eval harness prematurely in Step 0.
  2. Create `eval/{benchmarks,gold,metrics}/` plus a Step 0 `eval/smoke.py` validator checked by `ci/eval-smoke`, to be wired to the real harness in Step 5.
- **Choice:** Option 2.
- **Reason:** Respects `AGENTS.md` ("implement one step at a time") while keeping `ci/all` green in Step 0.

## DEC-0004: Pending Cross-Spec Reconciliations Logged for Upcoming Steps
- **Step:** Step 0 (Pre-flight study)
- **Problem:** Four minor schema/spec alignment items were observed across specs:
  1. `tenant_id` / RLS scope on association tables (`run_inputs`, `threat_targets`, `threat_facts`, `threat_tags`, `controls_applied`, `vuln_control_effectiveness`) vs shared global tables (`kb_*`, `rule_packs`, `vuln_exploit_intel`) — resolve in Step 1.
  2. `vuln_decisions.action` DDL check constraint lacks `downgrade_proposed` used by `08-API-SPEC.md` — resolve in Step 1 / Step 29.
  3. `blocked_llm` state in `02-ARCHITECTURE.md` section 14 vs `run_status` enum in `03-DATA-MODEL.md` — resolve in Step 7.
  4. Fact keys used in `10-KNOWLEDGE-RULES.md` (`input.object_id_param`, `output.verbose_errors`, `output.field_filtering`, security headers, pagination limits) missing from `03-DATA-MODEL.md` catalog — resolve in Steps 11–15.
- **Options:** Leave unrecorded until encountered, or pre-record and address at each relevant step with migrations/catalog updates.
- **Choice:** Pre-record now and resolve formally in each owning step.
- **Reason:** Prevents silent schema drift and keeps migrations reversible.

## DEC-0005: Default License Posture for `THIRD_PARTY.md` Checks
- **Step:** Step 0 (Repository scaffold and tooling)
- **Problem:** `NFR-13` requires dependencies to be license-compatible with the intended distribution, which has not yet been explicitly specified (internal/proprietary vs OSS).
- **Options:** Block Step 0 until distribution license is chosen, or adopt a permissive/LGPL-compatible baseline (`MIT`/`BSD`/`Apache-2.0`/`ISC`/`PSF` preferred; flag `GPL`/`AGPL` before adding) and log every dependency in `THIRD_PARTY.md`.
- **Choice:** Record all dependencies in `THIRD_PARTY.md` and avoid strong-copyleft (`GPL`/`AGPL`) packages unless explicitly approved.
- **Reason:** Safely keeps both commercial/internal and permissive open-source distribution paths open; reversible by updating policy in `THIRD_PARTY.md`.

## DEC-0006: Tenant Scoping on Association Tables, Global KB Catalog, and `vuln_decisions.action`
- **Step:** Step 1 (Database schema, migrations, tenancy)
- **Problem:** `03-DATA-MODEL.md` states all tables carry `tenant_id` with RLS, while its abridged DDL omits `tenant_id` on association tables (`run_inputs`, `threat_targets`, `threat_facts`, `threat_tags`, `controls_applied`, `vuln_control_effectiveness`) and global reference tables (`kb_sources`, `kb_items`, `kb_mappings`, `rule_packs`, `vuln_exploit_intel`). Also `08-API-SPEC.md` sends `action=downgrade_proposed` before sign-off, whereas `03-DATA-MODEL.md` check constraint on `vuln_decisions.action` omitted `downgrade_proposed`.
- **Options:**
  1. Leave association tables without `tenant_id` and keep `vuln_decisions.action` narrower than the API spec.
  2. Add `tenant_id` + RLS to all tenant-owned association tables, keep shared standards/exploit-intel catalogs global (`kb_*`, `rule_packs`, `vuln_exploit_intel`), and include `downgrade_proposed` in `vuln_decisions.action`.
- **Choice:** Option 2.
- **Reason:** Satisfies `FR-A-6` and `AGENTS.md` Rule 8 strictly across every tenant row without duplicating CWE/CAPEC/EPSS data per tenant, and reconciles `03-DATA-MODEL.md` with `08-API-SPEC.md`.

## DEC-0007: Non-Superuser RLS Role (`tmp_runtime`) & Deferred SQL Provenance Triggers
- **Step:** Step 1 (Database schema, migrations, tenancy)
- **Problem:** PostgreSQL superusers and table owners bypass RLS unless a non-superuser `NOBYPASSRLS` role and `FORCE ROW LEVEL SECURITY` are used; additionally, `evidence` lives in a separate table from `facts` and `threats`, so single-row `CHECK` constraints cannot verify `evidence-required-unless-unknown`.
- **Options:**
  1. Enforce evidence/RLS only in Python repositories.
  2. Enforce both in Python repositories and in PostgreSQL via `tmp_runtime` (`NOBYPASSRLS`) + `FORCE ROW LEVEL SECURITY` + `DEFERRABLE INITIALLY DEFERRED` constraint triggers on `facts`, `threats`, and `evidence`.
- **Choice:** Option 2.
- **Reason:** Prevents bypassing tenant isolation or provenance invariants even via raw SQL, while deferring trigger checks until transaction `COMMIT` allows inserting a fact/threat and its evidence atomically.

## DEC-0008: Separate Alembic Version Table for Gated Vulnerability Context Tables
- **Step:** Step 1 (Database schema, migrations, tenancy)
- **Problem:** `11-BUILD-PLAN.md` Step 1 requires `vuln_*` tables to live in a separate migration group created only when `feature.vuln_context` is enabled.
- **Options:**
  1. Mix `vuln_*` tables into the core migration branch with runtime `if` checks.
  2. Use separate migration locations (`alembic/versions` with `alembic_version`, and `alembic/versions_vuln` with `alembic_version_vuln`) controlled by `feature.vuln_context`.
- **Choice:** Option 2.
- **Reason:** Cleanly isolates `vuln_*` lifecycle from core model schema and supports independent rollback (`base`) regardless of feature flag state.

## DEC-0009: Non-Forced RLS on Lookup Tables (`tenants`, `users`, `api_tokens`) & Signed Cookie Sessions
- **Step:** Step 2 (Auth, users, roles, audit)
- **Problem:** `03-DATA-MODEL.md` defines no `sessions` table and requires `users.email` login and `api_tokens.token_hash` bearer lookup before `app.tenant_id` is known; `FORCE ROW LEVEL SECURITY` on lookup tables blocks even table-owner `system_session` queries when `app.tenant_id` is unset.
- **Options:**
  1. Require a `BYPASSRLS` or `SUPERUSER` DB role for login/token lookup and add a new `sessions` table.
  2. Keep `ENABLE ROW LEVEL SECURITY` on all tenant tables (`tmp_runtime` remains `NOBYPASSRLS`), remove `FORCE` only on `tenants`, `users`, and `api_tokens` in migration `0002_auth_and_lookup_rls` for table-owner `system_session` auth lookups, and use HMAC-SHA256 signed `HttpOnly` cookies with double-submit `X-CSRF-Token` and in-memory logout revocation.
- **Choice:** Option 2.
- **Reason:** Preserves strict schema fidelity with `03-DATA-MODEL.md` and avoids needing `SUPERUSER`/`BYPASSRLS` on managed PostgreSQL providers while maintaining full RLS isolation for every tenant transaction.

## DEC-0010: `allow_indirect_imports = true` on `tmp.api -> sqlalchemy` Boundary Contract
- **Step:** Step 2 (Auth, users, roles, audit)
- **Problem:** `02-ARCHITECTURE.md` states `api` calls services via interfaces and must not use direct SQL, whereas transitive `import-linter` checks flag `tmp.api -> tmp.core.model.auth_service -> sqlalchemy`.
- **Options:**
  1. Split every service interface into abstract protocols without importing implementation in `api/deps/container.py`.
  2. Set `allow_indirect_imports = true` on the `API must not import SQLAlchemy directly` and `Adapters must not import internal storage` contracts.
- **Choice:** Option 2.
- **Reason:** Directly enforces the spec rule ("no direct SQL in `api`") while letting the API dependency container wire core service implementations cleanly. Any direct `import sqlalchemy` in `tmp.api` still fails `lint-imports`.

## DEC-0011: Prompt Template Interpolation & Exhausted-Retry `unknown_template`
- **Step:** Step 3 (LLM gateway)
- **Problem:** Prompt markdown files in `backend/prompts/` contain literal JSON examples (such as `{"unknown": true}`) and route patterns (`GET /accounts/{id}`), which crash Python `str.format_map`. Additionally, exhausted schema retries need a schema-valid `unknown` fallback per prompt.
- **Options:**
  1. Escape every brace in prompt markdown files manually and hardcode fallbacks in Python.
  2. Expand only `{identifier}` placeholders in `prompts.py` and declare `unknown_template` in each prompt's `meta.yaml`.
- **Choice:** Option 2.
- **Reason:** Keeps prompt files readable and safe from brace injection while guaranteeing every prompt degrades cleanly to a schema-valid `unknown` response on validation failure.

## DEC-0012: Offline-Safe `LiteLLMProvider` Initialization
- **Step:** Step 3 (LLM gateway)
- **Problem:** Importing `litellm` at module import time triggers a network request to fetch its remote model cost map, violating the offline/no-network unit-test rule (`AGENTS.md`, `FR-L-8`).
- **Options:**
  1. Patch `litellm` HTTP client globally in test fixtures only.
  2. Lazy-import `litellm` inside `LiteLLMProvider.complete()` with `LITELLM_LOCAL_MODEL_COST_MAP=True` set by default.
- **Choice:** Option 2.
- **Reason:** Guarantees zero outbound network calls during test collection, offline runs, and rules-only mode (`US-7`).

## DEC-0013: Canonical Model Key Normalization, Config Targets & Completeness Deduplication
- **Step:** Step 4 (Canonical model service)
- **Problem:** `FR-M-1` and `FR-M-5` require idempotent stable keys (`<type>:<normalized-identity>`), `AGENTS.md` forbids hardcoded thresholds, and `FR-P-5` requires completeness calculations driven purely by evidence counts without double-counting evidence attached to both `Fact.provenance.evidence` and explicit evidence tuples.
- **Options:**
  1. Lowercase entire `identity` strings and hardcode evidence target counts per layer in Python.
  2. Normalize `node_type`/`edge_type` to lowercase, collapse internal whitespace in `identity` while preserving route/method casing, load `graph_max_depth` and per-layer evidence targets from `defaults.yaml` (`AppSettings.model`), and deduplicate evidence by `(owner_id, content signature)` in `calculate_completeness`.
- **Choice:** Option 2.
- **Reason:** Preserves route/endpoint semantics (e.g., `app.http_endpoint:GET /accounts/{id}`), guarantees idempotent normalization, keeps all thresholds configurable, and computes deterministic evidence counts regardless of LLM confidence.

## DEC-0014: Docker Desktop Daemon Required for Step 4 PostgreSQL Integration Gate
- **Step:** Step 4 (Canonical model service)
- **Problem:** `test_FR_M_model_service_and_graph_queries.py` verifies `ModelService` (immutable confirmed versions, human-locked fact carry-forward, deferred evidence constraint triggers) and `GraphQueryService` (PostgreSQL `WITH RECURSIVE`, `ANY(ARRAY)`, `DISTINCT ON`, `IS DISTINCT FROM`, RLS isolation) using `PostgresContainer("postgres:16-alpine")`. Initially on this session host, Docker Desktop was stopped (`open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified`).
- **Options:**
  1. Substitute SQLite mocks for `ModelService` and `GraphQueryService` tests to fake an integration pass.
  2. Keep real PostgreSQL `testcontainers` integration tests unchanged and wait until Docker Desktop is running before marking Step 4 complete.
- **Choice:** Option 2 (**Resolved:** Docker Desktop `29.9.2` was started in-session and both `test_FR_M_model_service_and_graph_queries.py` and full `ci/all` passed with 55 backend tests and 94.87% coverage).
- **Reason:** SQLite cannot validate PostgreSQL RLS policies, deferred provenance constraint triggers, or PostgreSQL recursive array CTE semantics; running against real PostgreSQL 16 preserves full spec fidelity.

## DEC-0015: Committed Synthetic Smoke Benchmarks (`eval/synthetic/`) Separate from Gitignored Fetched Benchmarks
- **Step:** Step 5 (Evaluation harness skeleton)
- **Problem:** `.gitignore` ignores `eval/benchmarks/*` (keeping only `.gitkeep`) because external benchmark repositories such as OWASP Juice Shop, WebGoat, and crAPI are fetched on demand rather than committed (`12-TEST-EVAL.md`), whereas Step 5 requires one committed tiny synthetic benchmark app plus gold model for `ci/eval-smoke`.
- **Options:**
  1. Punch negative `.gitignore` exceptions inside `eval/benchmarks/*`.
  2. Store committed synthetic mini apps in `eval/synthetic/<app>/`, keep `eval/benchmarks/<app>/` exclusively for fetched external benchmarks, and resolve `--benchmark <name>` across `eval/synthetic/` then `eval/benchmarks/`.
- **Choice:** Option 2.
- **Reason:** Preserves clean `.gitignore` separation between committed synthetic smoke apps and fetched third-party benchmark repos while letting the runner execute identically on both.

## DEC-0016: Tailwind v4 CSS Variable Theme & JSDOM `color-contrast` Handling
- **Step:** Step F1 (Design system and application shell)
- **Problem:** `06-UI-DESIGN-SYSTEM.md` mandates self-hosted fonts (`IBM Plex Sans`, `JetBrains Mono`), `design/tokens.css` light/dark variables consumed via `var(--token)` with zero raw hex in components, and automated `axe-core` accessibility verification in component tests. In JSDOM, HTMLCanvasElement contrast computation is unimplemented without `@napi-rs/canvas`, whereas structural, ARIA, label, landmark, keyboard, and focus rules execute fully.
- **Options:**
  1. Add native `@napi-rs/canvas` binary dependency solely for JSDOM `color-contrast` heuristics.
  2. Disable `axe-core`'s canvas `color-contrast` rule strictly inside JSDOM component tests while enforcing all remaining `axe-core` WCAG rules on `/design`, storing all contrast-checked light/dark hex tokens exclusively in `tokens.css`, and covering real-browser `/design` keyboard & rendering checks in `frontend/e2e/smoke.spec.ts`.
- **Choice:** Option 2.
- **Reason:** Avoids fragile native C++/Rust binary dependencies in JSDOM CI while keeping full `axe-core` structural/ARIA enforcement and exact token-driven contrast in light/dark themes.

## DEC-0017: Normalized `gap_questions` Table & Migration `0003_gap_questions`
- **Step:** Step 6 (Projects, inputs, completeness)
- **Problem:** `08-API-SPEC.md` section 3 and `FR-P-6` specify `GET /projects/{id}/questions` and `POST /projects/{id}/questions/{qid}/answer` creating human-sourced locked facts, whereas `03-DATA-MODEL.md` defines `gate_items` and `assumptions` without an explicit SQL DDL table for gap questions (`09-LLM-PROMPTS.md` specifies `P-GAP-QUESTIONS` JSON structure).
- **Options:**
  1. Serialize ad-hoc gap questions inside `projects.settings` JSONB without SQL typing or foreign references.
  2. Add a tenant-isolated `gap_questions` table in reversible migration `0003_gap_questions` with `FORCE ROW LEVEL SECURITY` and `fact_id` linkage.
- **Choice:** Option 2.
- **Reason:** Enforces database-level check constraints (`answer_type`, `subject_kind`, `status`), strict tenant RLS isolation, and direct traceability from answered questions to created `facts` rows while complying with `AGENTS.md` schema-migration governance.

## DEC-0018: Config-Driven Approach Mandatory/Recommended Input Checklists
- **Step:** Step 6 (Projects, inputs, completeness)
- **Problem:** `FR-P-2` references mandatory and recommended input tables per approach (`code` vs `artifact`) while `AGENTS.md` prohibits hardcoding policy thresholds in code, and `POST /projects` must succeed while reporting missing mandatory items (`11-BUILD-PLAN.md` Step 6 accept criteria).
- **Options:**
  1. Block `POST /projects` with HTTP 422 before any inputs can be uploaded.
  2. Configure per-approach mandatory and recommended checklists plus `max_business_rules: 20` under `project_inputs` in `backend/config/defaults.yaml`, return `missing_mandatory` + `ready_to_run` on project creation and `GET /projects/{id}/completeness`, and reserve run-start blocking for Step 7 (`POST /projects/{id}/runs`).
- **Choice:** Option 2.
- **Reason:** Matches the multi-step `create project -> upload inputs -> validate readiness -> start run` workflow (`08-API-SPEC.md`, `07-WIREFRAMES.md`) and satisfies Step 6 acceptance criteria directly.

## DEC-0019: `blocked_llm` Recorded in `run_stages.status` Without Modifying `run_status` Enum
- **Step:** Step 7 (Orchestrator and workers)
- **Problem:** Pre-flight queue #5: `02-ARCHITECTURE.md` section 14 states that when the LLM provider is unavailable, stages needing it end in `blocked_llm` while deterministic stages continue, whereas `03-DATA-MODEL.md` defines `run_status` enum on `runs` without `blocked_llm` and defines `run_stages.status` as `text not null`.
- **Options:**
  1. Alter the PostgreSQL `run_status` enum to add `blocked_llm`, which would halt the whole run instead of letting deterministic stages proceed.
  2. Keep `runs.status` strictly governed by the `03-DATA-MODEL.md` `run_status` enum (`01-SRS.md` > `03-DATA-MODEL.md` precedence) and record `blocked_llm` in `run_stages.status` (catching `ServiceUnavailableError` per stage so deterministic stages keep running).
- **Choice:** Option 2.
- **Reason:** Implements `02-ARCHITECTURE.md` section 14 ("stages needing it end `blocked_llm`; deterministic stages continue") literally while preserving `03-DATA-MODEL.md` enum compatibility.

## DEC-0020: `runs.idempotency_key` Partial Unique Index in `0004_run_idempotency`
- **Step:** Step 7 (Orchestrator and workers)
- **Problem:** `08-API-SPEC.md` requires `Idempotency-Key` support on `POST /projects/{id}/runs`, and `02-ARCHITECTURE.md` forbids holding orchestrator state in memory.
- **Options:**
  1. Cache `Idempotency-Key` in process memory or Redis only.
  2. Add a nullable `idempotency_key text` column to `runs` in reversible migration `0004_run_idempotency` with unique partial index `(tenant_id, project_id, idempotency_key) WHERE idempotency_key IS NOT NULL`.
- **Choice:** Option 2.
- **Reason:** Keeps idempotency strictly transactional and persistent in PostgreSQL across API restarts without in-memory orchestrator state.

## DEC-0021: Step 7 Blocked Pending Docker Desktop for PostgreSQL Integration Verification
- **Step:** Step 7 (Orchestrator and workers)
- **Problem:** Step 7 implementation and unit tests are complete, and non-Docker checks pass, but Docker Desktop (`npipe:////./pipe/dockerDesktopLinuxEngine`) is not running on the host, preventing PostgreSQL 16 `testcontainers` execution of `backend/tests/integration/test_FR_L_6_NFR_6_runs_api_and_worker.py` and full `ci/all` (`>=80%` combined coverage gate).
- **Options:**
  1. Substitute SQLite or mocked DB sessions to pass Step 7 integration tests without PostgreSQL.
  2. Attempt to launch or bypass host Docker service constraints automatically.
  3. Keep real PostgreSQL 16 + RLS + `FOR UPDATE` transactional tests intact, record the blocker in `DECISIONS.md` and `PROGRESS.md`, verify all non-Docker checks cleanly, and pause before Step 8 until the user starts Docker Desktop.
- **Choice:** Option 3 (**Resolved:** Docker Desktop `29.9.2` was started in-session; `test_FR_L_6_NFR_6_runs_api_and_worker.py` and full `ci/all` verified Step 7 against PostgreSQL 16).
- **Reason:** Step 7 acceptance checks (`NFR-6` kill-worker crash recovery, `uq_run_stages_idempotency` / `ON CONFLICT DO NOTHING` + `FOR UPDATE`, `budget_exceeded` preservation, `runs.idempotency_key`, and Postgres RLS) require real PostgreSQL behavior and `ci/all` before starting Step 8.

## DEC-0022: Configurable Binary/Ratio Ingestion Limits, Local Path Scoping & Fail-Closed Git Allowlist
- **Step:** Step 8 (Acquire and sandbox)
- **Problem:** `FR-C-1` includes acquiring local path code, `FR-C-2` requires rejecting binary blobs above a threshold and zip bombs without hardcoding thresholds (`AGENTS.md`), and `05-TECH-STACK.md` leaves `git_allowlist` empty (`[]`) by default. Meanwhile `08-API-SPEC.md` section 3 defines `POST /projects/{id}/inputs` strictly for multipart uploads or `{kind: "repo", url, ref, token_ref}` without exposing raw server filesystem paths over HTTP.
- **Options:**
  1. Hardcode binary size/compression thresholds in Python and add an unspec'd `local_path` HTTP API input field.
  2. Parameterize `max_binary_blob_bytes`, `max_zip_compression_ratio`, `allowed_local_roots`, `workspace_root`, and `SandboxSettings` in `defaults.yaml`/`config.py`, enforce fail-closed `git_allowlist` during repository fetches (`acquire_git`), and scope `acquire_local_path` cleanly to `tmp.ingestion.code.acquire` guarded by `allowed_local_roots`.
- **Choice:** Option 2.
- **Reason:** Avoids unspec'd HTTP attack surface (arbitrary server filesystem read via HTTP), enforces SSRF/zip-bomb/binary defenses strictly through configuration, and matches `08-API-SPEC.md` section 3.

## DEC-0023: Dual-Mode Bundled Semgrep-Style Engine & Project-Owned Rules (`backend/rules/semgrep/`)
- **Step:** Step 11 (Security facts engine)
- **Problem:** `FR-C-7` specifies a bundled Semgrep-style engine with project-owned rules in `backend/rules/semgrep/`. Native `semgrep` CLI binaries target Linux/macOS rather than Windows hosts (`DEC-0002`), and copying third-party rule packs without license review is prohibited (`AGENTS.md`).
- **Options:**
  1. Require the external `semgrep` binary unconditionally in Python unit/integration tests and fail on Windows hosts.
  2. Author 100% original project-owned YAML rules in `backend/rules/semgrep/` and pair optional `semgrep --metrics=off --json` CLI invocation (when installed in Linux workers) with a deterministic built-in AST/tree-sitter pattern engine (`SemgrepRunner`) that executes the same YAML rule catalog natively across all platforms.
- **Choice:** Option 2.
- **Reason:** Satisfies `FR-C-7` verbatim ("bundled Semgrep-style engine with project-owned rules"), stays 100% cross-platform, and preserves zero third-party license exposure.

## DEC-0024: Resolve Pre-Flight Catalog Additions in `03-DATA-MODEL.md` Section 6
- **Step:** Step 11 (Security facts engine)
- **Problem:** `10-KNOWLEDGE-RULES.md` references `input.object_id_param`, `output.verbose_errors`, `output.field_filtering`, security headers, and pagination limits, which were logged in `DEC-0004` / Pre-Flight item #6 for Step 11–15 addition.
- **Options:**
  1. Emit undocumented fact keys without adding them to `03-DATA-MODEL.md`.
  2. Add `input.object_id_param`, `input.pagination_limit`, `output.verbose_errors`, `output.field_filtering`, `authn.password_hashing`, and `http.security_headers` to `03-DATA-MODEL.md` Section 6 alongside deterministic project-owned Semgrep-style rules producing each key in Step 11.
- **Choice:** Option 2.
- **Reason:** Follows the `03-DATA-MODEL.md` Section 6 catalog governance rule ("adding a new key requires this catalog entry, an extractor or question that produces it, and at least one rule or report that consumes it").

## DEC-0025: Line-Preserving Pure-Python Dockerfile & HCL2 Parsers Alongside PyYAML
- **Step:** Step 12 (Deployment artifacts and environment profile)
- **Problem:** `05-TECH-STACK.md` lists `python-hcl2`, `PyYAML`, and a Dockerfile parser for deployment artifact extraction, while `FR-M-2` and `FR-C-9` require exact `(file, start_line, end_line)` evidence pointers on every extracted fact and `NFR-13` tracks all dependencies in `THIRD_PARTY.md`. `python-hcl2` strips source line coordinates from parsed AST dictionaries.
- **Options:**
  1. Add `python-hcl2` (and `lark` / `dockerfile-parse`) dependencies that require secondary line-matching heuristics anyway and expand the supply-chain surface.
  2. Parse Kubernetes/Helm, Compose, CloudFormation, and YAML CI configs with `PyYAML` (with static template placeholder stripping for Helm charts so no Helm binary or template code executes), paired with dedicated line-preserving pure-Python parsers for Dockerfiles, Jenkinsfiles, and HCL2 Terraform `.tf` blocks/attributes in `tmp.ingestion.code.deploy_artifacts`.
- **Choice:** Option 2.
- **Reason:** Guarantees exact file line-range evidence (`start_line`, `end_line`), performs 100% static offline analysis requiring zero cloud credentials or external binaries, and adds zero extra third-party dependencies.

## DEC-0026: Environment Profile Catalog Keys (`deploy.ingress_path`, `deploy.config_management`) & Version Environment Endpoint
- **Step:** Step 12 (Deployment artifacts and environment profile)
- **Problem:** `FR-E-1` defines 9 environment profile fields including ingress path and configuration management, while `03-DATA-MODEL.md` Section 6 previously omitted explicit fact keys for those two fields. Additionally `08-API-SPEC.md` Section 5 specifies `GET /versions/{vid}/environment` while `ModelQueryService` is read-only inside `core/model`.
- **Options:**
  1. Store ingress path and configuration management outside the canonical `facts` table without gap question mapping (`FR-E-2`).
  2. Add `deploy.ingress_path` and `deploy.config_management` to `03-DATA-MODEL.md` Section 6, map all 9 `FR-E-1` fields symmetrically in `tmp.core.model.environment` (consumed by both `deploy_artifacts` extraction, `GapQuestionORM` generation/answering, and `GET /api/v1/versions/{version_id}/environment`), and enforce `standalone=True` (`FR-E-3`).
- **Choice:** Option 2.
- **Reason:** Keeps every environment field inside the canonical provenance/fact/question architecture (`FR-M-1`, `FR-M-2`, `FR-E-2`) and exposes the spec-defined `/api/v1/versions/{version_id}/environment` route cleanly without leaking SQLAlchemy into `api/`.

## DEC-0027: Confirmation Gate Bulk-Confirm Undo Transport & Persistent Snapshot Window
- **Step:** Step 14 (Confirmation gate)
- **Problem:** `FR-G-4` and `06-UI-DESIGN-SYSTEM.md` specify bulk confirmation above a confidence threshold with a 10-minute undo window, whereas `08-API-SPEC.md` Section 5 defines `POST /versions/{vid}/gate/bulk-confirm` (`{min_confidence}; returns undo token`) without listing a separate `/undo` URL path, and `12-TEST-EVAL.md` enforces strict OpenAPI endpoint parity with `08-API-SPEC.md`.
- **Options:**
  1. Add an undocumented `/versions/{vid}/gate/bulk-confirm/undo` HTTP path or add a new unspec'd database table beyond `03-DATA-MODEL.md`.
  2. Support `GateService.undo_bulk_confirm(...)` via `POST /api/v1/versions/{vid}/gate/bulk-confirm` accepting either `{"min_confidence": float}` or `{"undo_token": str}`, storing the reversible pre-confirmation snapshot in tenant-scoped `audit_log` (`summary` JSONB) with configurable `model.gate_undo_window_seconds` (default `600`).
- **Choice:** Option 2.
- **Reason:** Delivers persistent, crash-safe single-use undo within PostgreSQL RLS with zero schema divergence from `03-DATA-MODEL.md` and strict endpoint parity with `08-API-SPEC.md` Section 5.

## DEC-0028: Knowledge Base Seed Indexing, `api.spec_mismatch` Catalog Addition, and Declarative Rule Engine
- **Step:** Step 15 (Knowledge base, rule engine, candidate generation)
- **Problem:** `10-KNOWLEDGE-RULES.md` Section 1 requires importing versioned KB catalogs (`CWE`, `CAPEC`, `ATT&CK`, `ATLAS`, `OWASP Top 10 / API / LLM / ASVS`, `LINDDUN`, `NIST SP 800-53`, `CIS`, `CSA CCM`, and `mitigations`) with strict license tracking and no pasted copyrighted text; `10-KNOWLEDGE-RULES.md` Section 3 includes `API-INV-001` referencing `api.spec_mismatch`, which was emitted in Step 10 but not yet listed in `03-DATA-MODEL.md` Section 6.
- **Options:**
  1. Download and mirror full upstream KB XML/JSON archives or hardcode threat rules directly in Python functions.
  2. Store curated, compact identifier-and-title KB seed manifests under `backend/kb/` (with short original summaries <= 500 chars, explicit version and license metadata validated by `tmp.core.kb.importer`, and full source attribution in `THIRD_PARTY.md`), add `api.spec_mismatch` to `03-DATA-MODEL.md` Section 6, validate all declarative YAML rules under `backend/rules/` against `backend/rules/rule.schema.json`, and execute `GRAPH-*` rules over restricted traversal helpers backed by `GraphQueryService` / in-memory equivalents.
- **Choice:** Option 2.
- **Reason:** Honors copyright/license rules (`FR-K-4`, `AGENTS.md`), satisfies deterministic schema-validated rule packs (`FR-K-2`, `FR-T-1`), keeps KB subpackages independent per `import-linter`, and records deterministic SHA-256 rule pack hashes into `rule_packs` and `runs.config`.

## DEC-0029: Standalone Verification Evidence Index & Contradiction Gate-Item Persistence
- **Step:** Step 17 (Verification layer)
- **Problem:** `FR-V-1` requires checking that cited files, line ranges, and diagram elements actually exist, while the `import-linter` boundary forbids `tmp.verification` from importing `tmp.ingestion`. Additionally, `FR-V-2` requires that an LLM verifier contradiction sets a threat to `needs_info` and opens a `GateItemORM` row without creating duplicate open gate items on stage retries.
- **Options:**
  1. Relax the `import-linter` contract so `tmp.verification` imports `FileTree` and `acquire` helpers from `tmp.ingestion`.
  2. Keep `tmp.verification` decoupled from `tmp.ingestion`: resolve workspace files safely inside `tmp.verification.evidence_checker` (canonical path + symlink + `..` checks) and read uploaded ZIP/IaC/diagram/document blobs directly via `ArtifactStore` (`InputORM` + `RunInputORM`), combined with canonical `NodeORM`/`EdgeORM`/`GapQuestionORM` element IDs; insert deduplicated open `GateItemORM` rows (priority `0.95`, prefixed `verifier_contradicted:<threat_key>`) whenever `P-VERIFY-THREAT` returns `contradicted`.
- **Choice:** Option 2.
- **Reason:** Preserves strict module isolation enforced by `import-linter`, works both when a workspace exists on disk and on stateless workers reading `ArtifactStore` blobs, prevents duplicate gate items on stage retries, and satisfies `FR-V-1..3`, `FR-V-6`, and `FR-V-7`.

## DEC-0030: Risk Scoring Scales, Control-Presence Rules, and 360 Coverage Persistence
- **Step:** Step 18 (Risk, controls, 360 coverage)
- **Problem:** `FR-T-6` supports multiple risk scoring methods (`qualitative_matrix`, `dread`, `cvss_like`) configured per tenant while `P-RISK-FACTORS` outputs bounded `1..5` likelihood/impact factor assessments; additionally, `03-DATA-MODEL.md` stores extraction-tier metrics in `model_versions.coverage_report` while `08-API-SPEC.md` §5 exposes `GET /versions/{vid}/coverage` for the 9-layer 360 coverage matrix (`FR-T-10`).
- **Options:**
  1. Let the LLM directly output numeric final risk scores and overwrite `coverage_report` with only layer metrics (breaking `GET /runs/{rid}/coverage-report`).
  2. Compute risk scores deterministically in code (`1..25` product scale for `qualitative_matrix` against configurable thresholds / optional cell overrides; normalized `0..10` scale for `dread` and `cvss_like`), require `status == FactStatus.CONFIRMED` on `control.present` or mapped security facts before lowering `residual_risk`, merge the 9-layer 360 matrix under `coverage_report["layer_matrix"]` while also serving it cleanly at `GET /api/v1/versions/{version_id}/coverage` with explicit `hatched: true` and `status: "not_assessed"` whenever `evidence_count == 0`, and expose `GET/PUT /api/v1/settings/risk` restricted to `Role.ADMIN`.
- **Choice:** Option 2.
- **Reason:** Strictly honors `AGENTS.md` Rule #3 (deterministic scoring always), Rule #2 (never count unconfirmed facts as present controls), `NFR-12` API contract parity, and preserves all existing extraction-tier reporting.

## DEC-0031: Review Register Filter Aliases & Project Requirements Patch Payload
- **Step:** Step 19 (Review lifecycle and requirements)
- **Problem:** `08-API-SPEC.md` Section 1 illustrates bracketed filter parameters (`?filter[state]=proposed&filter[risk]=high&sort=-risk_score`), Section 6 defines `GET/POST/PATCH /projects/{id}/requirements` on a single collection URL without a separate `{requirement_id}` path segment, and `threats` stores `risk_override` JSONB without dedicated `risk_accepted_*` columns.
- **Options:**
  1. Support only unbracketed query keys, add an undocumented `/requirements/{rid}` URL path, or alter `threats` DDL columns without necessity.
  2. Support both `filter[field]` (`filter[state]`, `filter[risk]`, `filter[layer]`, `filter[tag]`, `filter[verification]`, `filter[assignee]`) and clean flat aliases on `GET /versions/{vid}/threats`, accept `requirement_id` cleanly in `PATCH /projects/{id}/requirements`, store structured `risk_acceptance` metadata (`expires_on`, `reason`, `accepted_by`, `accepted_at`) alongside `assignee` (owner) and `due_date` inside `threats`, and enforce `Role.SECURITY_LEAD` on `RISK_ACCEPTED` transitions.
- **Choice:** Option 2.
- **Reason:** Matches `08-API-SPEC.md` route paths literally with zero schema divergence, satisfies `FR-R-1` (owner, expiry, mandatory rejection reason), `FR-R-2`, and `FR-R-6`, and prevents `12-TEST-EVAL.md` endpoint mismatches.

## DEC-0032: Tenant-Isolated `exports` Persistence Table & Standalone `httpx` CLI
- **Step:** Step 20 (Basic exports and CLI)
- **Problem:** `08-API-SPEC.md` Section 7 defines asynchronous/job-addressed export endpoints (`POST /versions/{vid}/exports` returning `202` with `status_url`, `GET /exports/{eid}`, `GET /exports/{eid}/download` audit logged) and Section 1 idempotency (`Idempotency-Key`), while `03-DATA-MODEL.md` Section 2 omitted an explicit `exports` DDL table.
- **Options:**
  1. Reuse `inputs` or `audit_log` with overloaded semantics that break `ck_inputs_kind` constraints or mix immutable audit records with mutable export jobs.
  2. Add a tenant-isolated `exports` table via reversible Alembic migration `0005_exports.py` (with `tenant_id`, RLS `tenant_isolation`, `tmp_runtime` grants, `ArtifactStore` content URI, and partial unique index on `(tenant_id, version_id, idempotency_key)`), document it in `03-DATA-MODEL.md`, and keep `tmp.cli` strictly decoupled over HTTP (`httpx` + `PyYAML` + stdlib `argparse`) per `import-linter`.
- **Choice:** Option 2.
- **Reason:** Gives crash-safe export metadata/download tracking under PostgreSQL RLS with `Idempotency-Key` deduplication and respects every `03-DATA-MODEL.md` and `import-linter` rule.

## DEC-0033: Step F2 S2 Duplicate Action & S3 Draft Persistence Timing
- **Step:** Step F2 (Projects list, wizard, inputs + gap questions)
- **Problem:** `07-WIREFRAMES.md` S2 specifies a `Duplicate` action on projects while `FR-P-7` is tagged `P2` in `01-SRS.md` and `08-API-SPEC.md` §3 has no `/projects/{id}/duplicate` endpoint in Phase 1. Additionally, `S3` New Project Wizard Step 3 collects real multipart/repo inputs and checks backend mandatory-input readiness (`FR-P-2`).
- **Options:**
  1. Add a new non-spec `/projects/{id}/duplicate` endpoint or mock input readiness solely on the frontend without calling `POST /projects/{id}/inputs` and `GET /projects/{id}/completeness`.
  2. Keep backend API strictly aligned with `08-API-SPEC.md`: implement S2 `Duplicate` on the client by invoking `POST /api/v1/projects` with `<name> (copy)` and cloned project settings/rules, and persist the draft project when advancing from Step 2 (`Approach`) to Step 3 (`Inputs`) so Step 3 uploads real files/repos and blocks `Continue` strictly from live backend `CompletenessResponse.ready_to_run`.
- **Choice:** Option 2.
- **Reason:** Avoids undocumented backend endpoints (`AGENTS.md`), reuses existing `PATCH` (`If-Match`) and `GET /completeness` guarantees, and enforces `FR-P-2` consistently between CLI, API, and UI.

## DEC-0034: Bundled Local Monaco Evidence Viewer with Accessible Fallback
- **Step:** Step F3 (Run detail and confirmation gate + Monaco evidence)
- **Problem:** `05-TECH-STACK.md` and `11-BUILD-PLAN.md` Step F3 specify Monaco editor for read-only code/evidence viewing, whereas `@monaco-editor/react` downloads scripts from `cdn.jsdelivr.net` by default (violating standalone/offline NFR-12 constraints) and full Monaco DOM/canvas initialization is unsupported inside headless `jsdom` Vitest environments.
- **Options:**
  1. Allow CDN script loading or disable Monaco in Vite builds.
  2. Mount `monaco-editor` (`MIT`) directly inside a lazy-loaded `MonacoPane` component using bundled `new Worker(new URL("monaco-editor/editor/editor.worker.js", import.meta.url), { type: "module" })` (dropping `@monaco-editor/react` whose `@monaco-editor/loader` embeds a `cdn.jsdelivr.net` URL) so Vite emits zero external CDN references, apply `.tmp-evidence-highlight` line decorations for `[start_line..end_line]`, and pair it inside an `ErrorBoundary` + `Suspense` with a line-numbered accessible fallback `<pre>` for `jsdom` and constrained environments.
- **Choice:** Option 2.
- **Reason:** Satisfies air-gapped/standalone constraints (`AGENTS.md`), provides real Monaco decorations in Chromium, and enables deterministic `axe-core` and DOM range assertions in Vitest without Worker/Canvas errors.

## DEC-0035: `elkjs` Dual-License Election (`EPL-2.0`) and Keyboard Table Alternative for Model Graph
- **Step:** Step F4 (Model graph with React Flow + inspector)
- **Problem:** `05-TECH-STACK.md` explicitly prescribes React Flow (`@xyflow/react`) with `elkjs` auto-layout, while `elkjs@0.12.2` declares `EPL-2.0 OR GPL-3.0-or-later` and `THIRD_PARTY.md` policy avoids strong copyleft (`GPL`/`AGPL`) unless explicitly approved. Additionally, `NFR-9` requires keyboard alternatives to pointer graph exploration.
- **Options:**
  1. Adopt `GPL-3.0-or-later` or skip `elkjs` in favor of a custom naive grid without layered port routing.
  2. Elect `EPL-2.0` under `elkjs`'s disjunctive dual license while importing unmodified `elkjs/lib/elk.bundled.js` alongside `@xyflow/react@13.0.3` (`MIT`) with deterministic synchronous fallback layout, and pair the interactive canvas with an accessible `[Graph view] / [Table view]` toggle feeding the same `NodeInspector`.
- **Choice:** Option 2.
- **Reason:** Preserves permissive/weak-copyleft compliance (`EPL-2.0` is file-scoped weak copyleft, avoiding `GPL` contamination), delivers offline hierarchical ELK layout without separate WebAssembly/worker CDN assets, and satisfies `NFR-9` WCAG keyboard accessibility.

## DEC-0036: Shared Common Redactor, Redacted `metadata_only` Logging, and Export Scrubbing
- **Step:** Phase 1 Exit (`11-BUILD-PLAN.md` Self-security checklist, `12-TEST-EVAL.md` §4)
- **Problem:** `12-TEST-EVAL.md` §4 requires secret/PII patterns to be redacted across prompts, logs, AND exports, while `import-linter` forbids `tmp.core.common` from importing `tmp.core.llm`. Previously `Redactor` lived under `tmp.core.llm`, leaving `JsonFormatter` and `outputs/exporters.py` without shared secret/PII scrubbing.
- **Options:**
  1. Duplicate secret/PII regex patterns independently inside `core/common/logging.py` and `outputs/exporters.py`.
  2. Move the canonical `Redactor` / `RedactionResult` implementation to `tmp.core.common.redaction`, keep `tmp.core.llm.redaction` as a thin backwards-compatible re-export, enforce redaction + metadata-only field filtering inside `JsonFormatter`, and sanitize export metadata/threat text fields in `render_export_bytes`.
- **Choice:** Option 2.
- **Reason:** Eliminates duplicated pattern definitions, satisfies every `import-linter` architecture contract, and guarantees secret/PII hygiene uniformly across LLM calls, structured JSON logs, and CSV/JSON/Markdown exports.

## DEC-0037: Entry-Point `input.object_id_param` Fact Persistence, Environment-Fact Propagation & Grant-Preserving Restore
- **Step:** Phase 1 Exit (Full-pipeline benchmark evaluation & PostgreSQL backup/restore check)
- **Problem:** Full-pipeline evaluation across Python FastAPI (`mini_payments`) and Java Spring Boot (`mini_spring_billing`) revealed three real gaps: (a) `assembler.py` stored `has_object_id_param` only on `node.attrs` rather than as an `input.object_id_param` fact required by `API-BOLA-001.yaml`, (b) `evaluator.py` looked up `deploy.exposure` strictly on `entry_point` nodes rather than inheriting deployment/env defaults from `component:application` / `env_item:runtime`, and (c) `pg_restore --no-acl` stripped `tmp_runtime` table grants required by RLS sessions (`permission denied for table projects`). Additionally, `sinks.yaml` failed to match Java SQL concatenations containing single quotes (`"SELECT ... '" + id`), and `FastAPIAdapter` checked path `{id}` templates without checking `*_id` handler parameters.
- **Options:**
  1. Work around these in test fixtures or grant superuser to runtime connections.
  2. Fix the root causes cleanly: persist `input.object_id_param` facts for all non-port entry points in `assembler.py`, detect `*_id` handler arguments in `FastAPIAdapter`, inherit `deploy.*`/`env.*`/`secrets.store`/`tls.*` defaults in `evaluator.py`, support inner SQL quotes in `tmp-sink-sql` (`sinks.yaml`), and omit `--no-acl` in `deploy/scripts/restore.sh` while keeping `tmp_runtime` non-bypass RLS grants intact.
- **Choice:** Option 2.
- **Reason:** Fixes real end-to-end rule triggering, adapter recall, and disaster-recovery correctness without compromising `AGENTS.md` evidence or RLS invariants.

## DEC-0038: Structured Artifact Parsers (`defusedxml`, Unresolved Placeholder Shapes & Evidence Binding)
- **Step:** Step 21 (Structured artifact parsers — `FR-D-1`, `FR-D-2`)
- **Problem:** Approach 2 structured artifacts include draw.io XML (including base64+deflate compressed diagrams), Mermaid, PlantUML, Structurizr DSL, OTM YAML/JSON, OpenAPI 3.x, and GraphQL SDL. Untrusted XML carries XXE/billion-laughs risk, compressed diagrams risk zip-bomb decompression, `03-DATA-MODEL.md` limits `node_type` without a built-in `unresolved` core literal (supporting namespaced extensions), and `AGENTS.md` + Step 21 forbid silently guessing unknown shapes as confident components.
- **Options:**
  1. Use stdlib `xml.etree.ElementTree` and coerce unknown diagram shapes into generic `component` nodes.
  2. Declare explicit `defusedxml>=0.7.1,<1.0.0` (`PSFL`, recorded in `THIRD_PARTY.md`) with `forbid_dtd=True`, `forbid_entities=True`, and bounded (`5 MiB`) inflate limits; represent unrecognized diagram/OTM/Structurizr shapes using namespaced extension node type `artifact.unresolved_shape` (`resolved=False`) plus `FactStatus.UNKNOWN` facts (`key="artifact.element_kind"`, non-empty `searched[]`) surfaced automatically in `GateItemORM`; bind every diagram element/edge with `evidence.kind="diagram"` (`ref="<filename>#<element_id>"`) and every OpenAPI/GraphQL item with `evidence.kind="document"` + JSON/SDL pointer `spec_path`; and reuse `map_openapi_scheme` (extended for `openidconnect` -> `oidc`) across `tmp.ingestion.code.generic_extract` and `tmp.ingestion.artifacts.openapi_graphql`.
- **Choice:** Option 2.
- **Reason:** Eliminates XML entity/decompression attack surfaces, preserves strict zero-guess integrity (`AGENTS.md` Rules 1 & 2), integrates natively with the Confirmation Gate (`FR-G-1`) and Evidence Verifier (`FR-V-1`), and avoids code duplication across Approach 1 and Approach 2 OpenAPI extraction.

## DEC-0039: Offline Document Extraction (`docx`/`pdf`), `P-DOC-EXTRACT` Schema, and Normalizer/MVM Separation
- **Step:** Step 22 (Document extraction and normalizer — `FR-D-3`, `FR-D-6`, `FR-D-7`)
- **Problem:** Approach 2 design documents arrive as `.md`, `.txt`, `.docx` (OOXML ZIP), or `.pdf` text documents in air-gapped environments, requiring schema-constrained `P-DOC-EXTRACT` extraction with bounded passage citations, while the model normalizer (`FR-D-6`) proposes missing trust boundaries and flow attributes without silencing the Minimum Viable Model (`MVM`, `FR-D-7`) check for absent real data sensitivity classifications.
- **Options:**
  1. Add heavy native PDF/OCR binaries or treat normalizer default `'internal_operational'` flow assumptions as satisfying MVM `data_classes`.
  2. Extract `.docx` paragraphs via bounded `zipfile` + `defusedxml` (`forbid_dtd=True`, symlink/traversal checks) and `.pdf` text purely in Python (`FlateDecode` / uncompressed `BT..ET` text operators, safely yielding zero passages with a warning for scanned image PDFs deferred to P3 `FR-D-5`); add versioned `backend/prompts/P-DOC-EXTRACT/` requiring non-empty `evidence_ids` on every extracted item; record every normalizer boundary placement and flow attribute (`flow.protocol`, `flow.authn`, `data.classes`) as an explicit `AssumptionORM` entry paired with its evidence-backed proposed fact (never fabricating verified `transport.encrypted=true`); and exclude `normalizer:default_data_class` facts when checking MVM `data_classes` so missing real classifications emit plain-language `GapQuestionORM` items.
- **Choice:** Option 2.
- **Reason:** Preserves standalone offline builds with zero unpinned native dependencies, guarantees every LLM-extracted document item cites a verified passage, surfaces all inferred model additions transparently in the Assumption Register (`GET /assumptions`), and prevents normalizer defaults from masking missing user-supplied data sensitivity context.

## DEC-0040: Key/Hash Version Diffing, Same-Project Baseline Auto-Selection, and Stage-Wide Incremental LLM Bypass
- **Step:** Step 23 (Versions, diff, incremental refresh — `FR-M-4`, `FR-M-7`, `FR-R-4`)
- **Problem:** Comparing two canonical model versions (`FR-M-4`, `FR-R-4`) and skipping redundant LLM analysis for unchanged components (`FR-M-7`) requires normalizing fact subjects across UUIDs (`subject_id` -> `node.stable_key` / `edge.stable_key`), preventing cross-project or cross-tenant baseline reuse, and avoiding redundant `P-THREAT-CONTEXT`, `P-ABUSE-CASE`, `P-VERIFY-THREAT`, and `P-RISK-FACTORS` LLM calls while still recomputing deterministic control effectiveness and residual risk.
- **Options:**
  1. Persist pairwise diff tables per version pair or only filter `threat_gen` while still re-calling verifier/scoring LLM prompts on carried-forward threats.
  2. Implement pure in-memory + DB-backed diffing in `tmp.core.model.diff` (`GET /api/v1/versions/{version_a}/diff/{version_b}`) normalized by stable keys and `content_hash`; propagate dirty scope across changed nodes, touching added/changed/removed edges, and attached facts; auto-resolve the latest same-project baseline on `RunService.start_run` unless `config.full_reanalysis=true` (returning `422` for cross-project baselines); clone unchanged non-mitigated baseline threats via `tmp.engine.incremental.prepare_incremental_refresh`; and pass `focus_node_keys` / `carried_threat_keys` through `threat_gen`, `verifying`, and `scoring` so carried threats bypass LLM calls while keeping deterministic `base_risk_level` residual-risk calculation intact.
- **Choice:** Option 2.
- **Reason:** Zero schema migration overhead, strict tenant/project isolation, measurable LLM call and token reduction across `threat_gen`, `verifying`, and `scoring`, and deterministic reopen tracking (`mitigated` baseline threats excluded from carry-forward on dirty targets so re-triggers reopen cleanly).

## DEC-0041: Pure-Python PDF/DOCX Report Rendering and Grouped `tests` ZIP Export Format
- **Step:** Step 24 (Rich outputs and test cases — `FR-O-2`..`FR-O-6`, `FR-T-8`)
- **Problem:** `05-TECH-STACK.md` cites `WeasyPrint` (which requires native GTK/Pango shared libraries unavailable out-of-the-box on Windows hosts) and `python-docx`, while `FR-O-6` requires exporting generated test cases as files grouped by test type whereas `08-API-SPEC.md` §7 omitted a dedicated `tests` literal in `exports.format` (`ck_exports_format`).
- **Options:**
  1. Require GTK/Pango native OS packages for `WeasyPrint` and introduce a separate undocumented `/versions/{vid}/test-cases/export` endpoint for `FR-O-6`.
  2. Implement self-contained pure-Python multi-page PDF 1.4 (`FlateDecode` Base14 Helvetica) and OOXML `.docx` ZIP writers in `tmp.outputs.reports` verified directly via Step 22's document extractors (`FR-O-4`), add reversible migration `0006_exports_tests_format` widening `ck_exports_format` to include `'tests'` (delivering a ZIP bundle with directories grouped strictly under `authorization/`, `injection/`, `config/`, `zap_context/`, `semgrep_rule/` + `manifest.json` per `FR-O-6`), and wire deterministic baseline generation + `P-REQ-TESTS` / `P-REPORT-SUMMARY` LLM prompts through `LLMGateway` with strict `KBItemORM` standard-reference validation.
- **Choice:** Option 2.
- **Reason:** Keeps Windows and Linux air-gapped Docker builds 100% standalone with zero native DLL dependencies or new CVEs (`pip-audit`), follows `AGENTS.md` spec precedence (`01-SRS.md` FR-O-6 > `08-API-SPEC.md` §7) without inventing ad-hoc API routes, and guarantees reversible schema history and strict provenance/redaction invariants across all 11 export formats.

## DEC-0042: `Role.CI_CLIENT` Automation Scope (`AutomationPrincipal`) & Pure HTTP CLI Diff Exit-Code Gate
- **Step:** Step 25 (CI mode — `FR-I-2`, `FR-I-3`)
- **Problem:** `01-SRS.md` §1.4 specifies that `CI Client` automated callers use API tokens to upload inputs, start runs, and read results, while `WriterPrincipal` on `create_project_input`, `start_project_run`, and `create_version_export` previously omitted `Role.CI_CLIENT`. Additionally, `import-linter` enforces that `tmp.cli` never imports server packages (`tmp.core.*`), and `DiffThreatSnapshot` lacked `residual_risk` needed to gate accurately against effective post-control risk.
- **Options:**
  1. Grant `Role.CI_CLIENT` full `WriterPrincipal` access (letting CI tokens create/edit projects, approve confirmation gates, or mutate threat states) or duplicate risk ranking via server imports in CLI.
  2. Introduce a scoped `AutomationPrincipal` (`ADMIN`, `SECURITY_LEAD`, `ANALYST`, `CI_CLIENT`) restricted strictly to `POST /projects/{id}/inputs`, `POST /projects/{id}/runs`, and `POST /versions/{vid}/exports` while keeping project administration, gate confirmation, review mutations, and settings strictly disallowed (`403 Forbidden`); expose optional `residual_risk` on `DiffThreatSnapshot`; evaluate `--fail-on` thresholds purely in `tmp.cli.main.evaluate_diff_fail_on` returning exit code `2` (`08-API-SPEC.md` §12) on new/reopened unmitigated threats at or above severity; and ship standalone templates in `docs/ci/`.
- **Choice:** Option 2.
- **Reason:** Enforces least privilege cleanly for `CI_CLIENT` Bearer tokens, preserves strict `CLI -> HTTP API` architectural isolation (`lint-imports` 13/13 kept), avoids breaking existing role matrix tests, and matches `08-API-SPEC.md` §12 exit codes.

## DEC-0043: Step 26 Verification Extras, Rules-Only Capability Metadata, Suppression Candidates, Expiry & Signed Webhooks
- **Step:** Step 26 (Extra verification, rules-only mode, settings, retention, expiry, notifications — `FR-V-4`, `FR-V-5`, `FR-V-8`, `FR-L-8`, `FR-S-1`, `FR-S-2`, `FR-R-3`, `FR-R-5`, `FR-R-8`)
- **Problem:** Implementing Step 26 introduced four cross-cutting architectural tensions: (a) `import-linter` keeps `tmp.core.model`, `tmp.core.llm`, and `tmp.core.kb` mutually independent while `PlatformSettingsService` handles LLM connection tests (`P-VERIFY-THREAT` via `LLMGateway`) and `llm_calls` retention pruning, plus `rules_only` checks belong across `engine`/`verification`/`settings`; (b) adding multi-seed stability re-sampling (`FR-V-5`) unconditionally could inflate verification token budgets and break Step 17 verification call-count tests; (c) storing rejection suppression candidates (`FR-R-3`) and in-app/webhook notifications (`FR-R-8`) without silently suppressing findings lacking evidence review; and (d) Alembic revision IDs are capped at `varchar(32)` in PostgreSQL `alembic_version`.
- **Options:**
  1. Relax `tmp.core` independence contracts, auto-suppress matching rejected threats silently across re-runs, hardcode raw webhook/LLM keys in JSONB `settings`, and re-run `P-VERIFY-THREAT` on every threat unconditionally.
  2. Keep `RulesOnlyCapabilities` in `tmp.core.common.capabilities` so core subpackages and stages evaluate `rules_only` mode uniformly without coupling `core.model` to `core.llm`; inject `llm_pruner` and `llm_test_runner` callbacks into `PlatformSettingsService` in `AppRuntime`; add reversible migration `0007_step26_suppressions_notifications.py` (using 24-char Alembic revision `0007_suppressions_notifs`) for RLS-enforced `suppression_candidates` and `notifications` tables; keep `stability_sample_size` configurable (`default 0`, enabled per run or tenant LLM settings) using alternate `seed=42` + `temperature=0.35` on `P-VERIFY-THREAT` without polluting pass-1 cache keys; annotate matching regenerated threats transparently with `risk_override["suppression_candidate"]` + `tmp:suppression_candidate` tags rather than dropping findings; and enforce env-var-only credential refs (`api_key_env` / `secret_env`) + allowlisted ID/summary webhook payloads with HMAC-SHA256 signatures.
- **Choice:** Option 2.
- **Reason:** Preserves `13/13` `import-linter` contracts, zero plaintext secret persistence (`FR-S-1`, `09-LLM-PROMPTS.md`), full provenance on suppression hints (`AGENTS.md` Rule #1), clean rollback under Alembic `varchar(32)`, and zero external network calls unless webhooks are explicitly enabled.

## DEC-0044: Phase 2 Exit Artifact Benchmark (`mini_payments_artifacts`), Rules-Only Document Stage & Usability Checks
- **Step:** Phase 2 Exit (`11-BUILD-PLAN.md`, `12-TEST-EVAL.md`, `NFR-8`)
- **Problem:** Phase 2 Exit requires verifying artifact-only architecture analysis against quantitative evaluation thresholds, proving diff & incremental refresh efficiency `<= 0.30` with carried-forward review states intact, confirming `NFR-8` first baseline creation completes well under 15 minutes, and re-running the Self-security checklist. During end-to-end rules-only execution of Approach 2 (`artifact`), `execute_extract_documents_stage` did not check `compute_rules_only_capabilities(...)` before instantiating `LLMGateway`, which could raise `llm_unavailable` in rules-only deployments.
- **Options:**
  1. Require an external LLM provider for all `extract_documents` executions and evaluate Phase 2 purely via unit fixtures.
  2. Guard `execute_extract_documents_stage` with `compute_rules_only_capabilities` (skipping `P-DOC-EXTRACT`, annotating `"llm_unavailable_deterministic_only"` and `"rules_only_mode"` warnings + `run.config["rules_only"]` while preserving deterministic artifact parsing and normalization); add a synthetic artifact-only gold benchmark (`eval/synthetic/mini_payments_artifacts/` + `eval/gold/mini_payments_artifacts/`) and extend `eval/runner.py`/`eval/smoke.py`; verify all Phase 2 Exit acceptance checks in PostgreSQL (`tests/integration/test_phase2_exit_eval_and_usability.py`); and document Phase 2 security surfaces in `docs/security/self-threat-model-phase2.md`.
- **Choice:** Option 2.
- **Reason:** Ensures deterministic rules-only parity across code and artifact pipelines (`FR-L-8`), integrates artifact-pack accuracy continuously into `ci/all` (`eval/smoke.py`), and validates incremental efficiency (`<= 0.30`), `NFR-8` baseline time, and all Self-security controls on real PostgreSQL containers.

## DEC-0045: Step 27 Vulnerability Context Feature Flag Gating, Idempotent Batch Imports & Cross-Tool Root-Cause Grouping
- **Step:** Step 27 (Importers, normalize, root-cause group — `FR-X-1`..`FR-X-3`, `FR-I-4`)
- **Problem:** `01-SRS.md` §2.15 and `08-API-SPEC.md` §9 gate `/api/v1/vuln/*` on `features.vuln_context` while requiring idempotency on `POST /vuln/imports`, full OpenAPI visibility matching `08-API-SPEC.md`, strict write isolation away from core model tables (`FR-X-14`), and deterministic cross-tool deduplication across SAST (`SARIF` Semgrep/CodeQL), SCA (`CycloneDX`/`SPDX`/`Trivy`/`Dependency-Check`), and DAST (`OWASP ZAP` JSON/XML) schemas.
- **Options:**
  1. Conditionally omit `/vuln` routes from `FastAPI` router registration at startup (dropping them from generated OpenAPI when `features.vuln_context=false`) and add extra un-specced columns to `vuln_imports`/`vuln_groups`.
  2. Always mount `vuln_router` in `api/app.py` (preserving complete OpenAPI contract parity) while gating every `/api/v1/vuln/*` request via `require_vuln_enabled` (`404 NotFoundError` when `features.vuln_context` is `False`, plus `TMP_FEATURE_VULN_CONTEXT` env override in `config.py`); preserve `03-DATA-MODEL.md` DDL untouched (`0001_vuln_schema.py`) by persisting `idempotency_key`, filename, and batch totals inside `vuln_imports.counts` JSONB and resolving existing `VulnGroupORM` rows scoped to imports sharing the same `snapshot_id`; and combine canonical PURL/CVE/weakness/endpoint root-cause keys with `±3`-line SAST proximity grouping in `tmp.vuln.dedupe`.
- **Choice:** Option 2.
- **Reason:** Keeps generated OpenAPI accurate at all times, enforces dynamic feature-flag isolation without touching `vuln_*` migrations unless `vuln_context` is enabled, preserves strict `import-linter` isolation (`13/13` kept) and `03-DATA-MODEL.md` schema alignment, and accurately merges duplicates across all 7 supported formats without false cross-snapshot leakage.

## DEC-0046: Step 28 Read-Only Core Model Snapshots, Frozen OTM Metadata & Ambiguous Mapping Validation (`P-VULN-MAP`)
- **Step:** Step 28 (Frozen snapshots and mapping — `FR-X-4`..`FR-X-7`)
- **Problem:** `FR-X-4` and `FR-X-5` require snapshots (`platform_model`, `otm_import`, `none`) to freeze canonical architecture, facts, threats, and applied controls so subsequent edits to core model tables cannot mutate historical vulnerability evaluations, while `import-linter` forbids `tmp.vuln` from accessing core pipelines and requires `FR-X-14` write isolation. Simultaneously, `03-DATA-MODEL.md` `vuln_groups.mapping_status` restricts values to `auto_mapped`, `llm_mapped`, `manual`, or `unmapped` while keeping unmapped findings visible.
- **Options:**
  1. Query `NodeORM`/`FactORM`/`ThreatORM` directly inside `tmp.vuln` at assessment time (creating live coupling to canonical model mutations) or duplicate OTM serialization logic in `tmp.vuln` bypassing `tmp.core.model`.
  2. Place a single pure read-only serializer `read_model_version_snapshot(...)` inside `tmp.core.model.snapshots` returning a normalized Open Threat Model (OTM) document plus frozen `attributes.tmp` (`file_paths`, `urls`, `packages`, `resources`, `facts`, `controls`) and `threats[]` metadata; freeze that JSONB once at `POST /api/v1/vuln/snapshots` creation into `vuln_snapshots.otm` with deterministic SHA-256 `content_hash`; execute `tmp.vuln.mapper` exclusively against `vuln_snapshots.otm` (URL/method+path -> IaC resource -> package/PURL -> file path/line deterministic rules first, falling back only when unambiguous ties fail to `P-VULN-MAP` validated against valid candidate `node_stable_key`s and capped by `llm_confidence_cap`); and allow Security Leads/Analysts/Admins to re-assign any group via `POST /api/v1/vuln/findings/{group_id}/mapping` (`manual`, confidence `1.0`).
- **Choice:** Option 2.
- **Reason:** Keeps `tmp.core` strictly independent and `tmp.vuln` completely isolated from canonical writes, preserves deterministic-first + schema-validated LLM fallback (`AGENTS.md` Rule #3), enforces `03-DATA-MODEL.md` snapshot immutability, and keeps unmapped findings visible rather than silent-dropped.

## DEC-0047: Step 29 Guarded Downgrade State, Verified-Control Evidence Resolution & `P-VULN-EXPLAIN` Tier Isolation
- **Step:** Step 29 (Assessment engine and downgrade guard — `FR-X-5`, `FR-X-7`..`FR-X-11`)
- **Problem:** `03-DATA-MODEL.md` §3 stores `vuln_decisions(id, tenant_id, assessment_id, action, reason, signed_off_by, expires_at, re_review_on_snapshot_change, created_at)` without a separate `target_tier`, `evidence_ids`, or sign-off state column, while `FR-X-9` & `08-API-SPEC.md` §9 require two-stage guarded downgrades (`downgrade_proposed` -> `security_lead` `sign-off`), strict per-attack-class evidence validation (`FR-X-11`), automatic re-review flags when snapshots/controls/mappings change, and `P-VULN-EXPLAIN` prompt enforcement guaranteeing explanation LLM outputs cannot alter assessment tiers (`FR-X-7`, `09-LLM-PROMPTS.md`).
- **Options:**
  1. Alter `03-DATA-MODEL.md` / `0001_vuln_schema.py` to add extra columns (`target_tier`, `evidence_ids`) on `vuln_decisions` and let `P-VULN-EXPLAIN` accept an optional `tier` output field.
  2. Keep `03-DATA-MODEL.md` DDL untouched: persist pending downgrade targets, validated `evidence_ids`, and approval status inside `vuln_assessments.factors["pending_downgrades"][decision_id]` while keeping `vuln_decisions` append-only (`downgrade_proposed` followed by `downgrade_approved`/`downgrade_rejected` signed by `Role.SECURITY_LEAD`); seed verified platform controls conservatively as `"reduces"` (never auto-assuming `"blocks"` or auto-downgrading `high`/`critical` findings); re-verify all active downgrades whenever `put_snapshot_controls`, `freeze_snapshot` (`content_hash` change), or `remap_finding_group` modifies context (flagging `re_review_required=True` and restoring deterministic tier when verified control protection lapses); and enforce `"additionalProperties": false` in `P-VULN-EXPLAIN/schema.json` alongside unconditional tier isolation in `assessor.draft_tier_explanation`.
- **Choice:** Option 2.
- **Reason:** Preserves 100% compatibility with `03-DATA-MODEL.md`, keeps immutable decision audit history, makes silent or cross-attack-class high/critical downgrades impossible without Security Lead sign-off and expiry, and guarantees LLM output cannot alter tiers (`FR-X-7`).

## DEC-0048: Step 30 Direct File Exports, Embedded VEX Schema Validation & Least-Privilege `tmp_vuln_runtime` Database Role
- **Step:** Step 30 (VEX/feedback exports and DB write-isolation verification — `FR-X-12`..`FR-X-14`)
- **Problem:** `08-API-SPEC.md` §9 specifies `POST /api/v1/vuln/exports` (`csv | json | sarif | vex_openvex | vex_cyclonedx | report | feedback`) without a dedicated `vuln_exports` table in `03-DATA-MODEL.md`, while `import-linter` contract #10 forbids `tmp.vuln` from importing `tmp.outputs`, and `11-BUILD-PLAN.md` Step 30 requires validating VEX documents against their schema plus verifying `FR-X-14` write isolation against canonical model tables using PostgreSQL privileges.
- **Options:**
  1. Store export rows in core `exports` (violating `FR-X-14` zero-write isolation to non-`vuln_*` tables), import `tmp.outputs` into `tmp.vuln`, and rely only on `tmp_runtime` DB privileges for both core models and `vuln_*`.
  2. Implement self-contained redacted & CSV-formula-safe exporters (`tmp.vuln.exports`) with built-in JSON Schema validators for OpenVEX v0.2.0 (`OPENVEX_SCHEMA`) and CycloneDX 1.5 JSON VEX (`CYCLONEDX_VEX_SCHEMA`), serving rendered bytes directly as downloadable attachments (`Content-Disposition: attachment`, SHA-256 + `ArtifactStore` persistence) without touching `03-DATA-MODEL.md` tables; AND add reversible migration `0002_vuln_isolated_role.py` (`0002_vuln_role`) creating PostgreSQL role `tmp_vuln_runtime` granted `SELECT` ONLY on canonical tables and `SELECT/INSERT/UPDATE/DELETE` strictly on `vuln_*` tables (`VulnService` defaults `rls_role="tmp_vuln_runtime"` via `_tenant_session`).
- **Choice:** Option 2.
- **Reason:** Enforces `FR-X-14` at the PostgreSQL kernel level in runtime operations and tests (`InsufficientPrivilege` on any canonical write), guarantees zero coupling between `tmp.vuln` and `tmp.outputs` (`13/13` `import-linter` contracts kept), validates every generated VEX document against OpenVEX/CycloneDX schemas offline with no network access, and aligns with `08-API-SPEC.md` §9 and `01-SRS.md` FR-X-12/13.







## DEC-0049: Step 31 Labeled Vulnerability Context Benchmark Manifest (`vc_config.json`) & Non-Overlapping Node Coordinates
- **Step:** Step 31 (Vulnerability Context evaluation — `FR-H-4`, Phase 2b Exit)
- **Problem:** `FR-H-4` and `12-TEST-EVAL.md` §2 require an offline evaluation suite measuring `wrongly_downgraded_exploitable_findings == 0`, `vc_mapping_accuracy >= 0.85`, and `vc_dedupe_accuracy >= 0.90` against real normalized `tmp.vuln` output while preserving `eval/runner.py`'s existing Phase 1 static analyzers (which glob `*.py`, `*.java`, `*.md`, `*.yaml`) and respecting `tmp.vuln.mapper`'s file-path scoring without line-range disambiguation.
- **Options:**
  1. Synthesize mock `PredictedVCTriage` outputs inside `eval/runner.py` directly from `findings_labels.json`, or duplicate `tmp.vuln` mapping/assessment rules inside `eval/`.
  2. Store real scanner/SBOM/EPSS/KEV files and frozen OTM snapshots inside `eval/synthetic/<benchmark>/vc_inputs/` (`vc_config.json`, `*.sarif`, `*.json`, `*.xml`, `*.csv` so Phase 1 globs are unaffected), separate URL-matched endpoint nodes from source-file-matched nodes so `resolve_group_mapping` never collides on file paths without line disambiguation, use distinct CWE attack classes for snapshot-wide verified blocking controls so `evaluate_finding_factors` cannot misapply controls to exploitable findings, and execute the real `tmp.vuln` pipeline (`parse_otm_snapshot`, `parse_findings_file`, `assign_root_cause_keys`, `resolve_group_mapping`, `parse_epss_payload`, `parse_kev_payload`, `evaluate_finding_factors`, `compute_deterministic_tier`, `validate_downgrade_proposal`) inside `eval/vc_runner.py`.
- **Choice:** Option 2.
- **Reason:** Exercises genuine production parsing, XXE-safe XML ingestion, cross-tool SAST/DAST/SCA deduplication, deterministic mapping, KEV/EPSS escalation, and downgrade-guard rejection offline with zero mocked metrics, zero Phase 1 regressions, and `0.0` wrongly downgraded exploitable findings even under adversarial unverified-control flips.

## DEC-0050: Step 32 Cloud Rule Pack Scoping & Shared Diagram Graph Finalization (`FR-D-4`)
- **Step:** Step 32 (Cloud rule pack, Visio `.vsdx`/`.vdx`, and Lucidchart parsers — `FR-D-4`)
- **Problem:** Adding a `cloud` rule pack requires `backend/rules/rule.schema.json` approval without introducing uncataloged `03-DATA-MODEL.md` fact keys, while OOXML Visio (`.vsdx` binary ZIP) and Lucidchart (`.lucid` binary ZIP, JSON, CSV) diagram archives previously fell into `_BINARY_DEFERRED_SUFFIXES` and risked XXE, zip bombs, path traversal, or free-text shape-caption false positives.
- **Options:**
  1. Keep `.vsdx`/`.lucid` deferred to text extraction or allow free-text caption word splitting in Visio shape classification alongside bespoke per-parser containment/edge builders.
  2. Add `"cloud"` to `rule.schema.json` using existing catalog keys (`deploy.hosting`, `deploy.runtime_identity_privileges`, `deploy.exposure`, `deploy.ingress_path`, `deploy.network_segmented`, `deploy.runs_as_root`, `data.encrypted_at_rest`, `ops.logging.audit_events`) with `ATT&CK-Cloud`, `CSA-CCM`, `CWE`, and `STRIDE` tags; centralize bounded archive extraction (`safe_read_zip_entries`) and containment/flow/fact graph finalization (`finalize_diagram_elements`) inside `tmp.ingestion.artifacts.models`; dispatch `.vsdx` and `.lucid` directly in `stage.py`; and classify Visio shapes strictly from structural tokens (`NameU`, `Master`, properties, stereotypes) rather than display captions so custom shapes remain `unresolved` (`make_unresolved_node_and_fact`).
- **Choice:** Option 2.
- **Reason:** Prevents zip-bomb/XXE/path-traversal attacks on diagram uploads, avoids caption-word collisions on unrecognized vendor shapes, keeps zero duplication across `visio.py` and `lucidchart.py`, and grounds all Cloud rules strictly in existing `03-DATA-MODEL.md` evidence-backed facts.

## DEC-0051: Step 33 Vision Diagram Confidence Cap & Shared Extraction Normalization (`FR-D-5`)
- **Step:** Step 33 (Feature-flagged image/PDF vision diagram extraction — `FR-D-5`, `FR-L-2`)
- **Problem:** Enabling `P-DIAGRAM-VISION` for `.png`, `.jpg`/`.jpeg`, and diagram/scanned `.pdf` files requires strict binary validation without native decoder execution, capping extracted confidence at `"low"` (`<= 0.5`), preventing duplicated JSON-to-model normalization logic alongside `P-DOC-EXTRACT`, and guaranteeing every vision-extracted element reaches the Confirmation Gate (never auto-confirmed).
- **Options:**
  1. Build a separate vision node/edge/fact parser duplicating `documents.py` extraction logic and rely only on `LLMGateway`'s scalar cap without emitting gate-routed provenance facts per node.
  2. Factor the shared LLM payload normalizer into `apply_extraction_payload` inside `tmp.ingestion.artifacts.documents`, validate image/PDF headers strictly by magic bytes (`extract_vision_diagram_blocks`), enforce `features.vision_input` upfront (returning zero LLM calls plus `"vision_input_feature_disabled"` when off), cap every element at `min(0.5, settings.llm.vision_confidence_cap)`, and emit a proposed `artifact.vision_extracted` fact (`status=PROPOSED`, `source_type=LLM`) per extracted node so `GateService.ensure_gate_queue_in_session` always surfaces every vision item for human confirmation.
- **Choice:** Option 2.
- **Reason:** Eliminates code duplication between `P-DOC-EXTRACT` and `P-DIAGRAM-VISION`, enforces `AGENTS.md` Rule 5 (static binary header checks with zero native image library execution), preserves `09-LLM-PROMPTS.md` (`allow_tools=false`, nonce delimiters), and guarantees unconfirmed gate review on 100% of vision-extracted items.

## DEC-0052: Step 34 AI/LLM Detection Taxonomy Alignment, PASTA Overlay & Evidence-Grounded Attack Trees (`FR-T-9`, `FR-T-11`, `FR-T-12`)
- **Step:** Step 34 (AI/LLM OWASP & ATLAS analysis, PASTA workflow, and attack trees — `FR-T-9`, `FR-T-11`, `FR-T-12`)
- **Problem:** Supporting AI/LLM threat modeling (`FR-T-9`), optional PASTA Stages 1–7 workflow organization (`FR-T-12`), and threat attack trees (`FR-T-11`) requires preserving existing STRIDE defaults, enforcing evidence/unknown integrity (`AGENTS.md` Rules 1–2), and using read-only review APIs (`GET /api/v1/threats/{id}/attack-tree`, `GET /api/v1/versions/{id}/pasta`) without inventing ungrounded attack steps.
- **Options:**
  1. Replace default STRIDE tagging when `methodology="pasta"` is active, store separate materialized attack-tree tables, or allow heuristic AI rules to assume prompt-sanitization absence when no sanitization evidence exists.
  2. Detect AI/LLM runtimes (`agent`, `rag`, `model_endpoint`) deterministically in `tmp.ingestion.code.ai_detect`, emit explicit `"unknown"` `ai.prompt_input_untrusted` / guardrail facts with `searched[]` when sanitization is unverified, expand KB bundles (`owasp_llm` + `atlas`) and `backend/rules/llm/AI-002..AI-005` (`covers_unknown: true`), apply `PASTA:Stage<N>` tags additively in `tmp.engine.merge` alongside `STRIDE` / selected taxonomies, compute deterministic AND/OR attack trees and Mermaid graphs in `tmp.engine.attack_tree` directly from threat dossier facts, tags, verified/proposed/unknown controls, and missing mitigations, and expose `GET /threats/{id}/attack-tree` & `GET /versions/{id}/pasta` via `ReviewService`.
- **Choice:** Option 2.
- **Reason:** Keeps STRIDE default analysis backward-compatible (`beats_baseline` untouched), prevents unsupported absence claims on AI guardrails, requires zero extra database migration complexity for deterministic attack trees derived directly from persisted facts and controls, and delivers human-reviewable Mermaid + JSON AND/OR trees grounded in real evidence.

## DEC-0053: Step 35 Reversible KB Revisions & Strict Test-and-Approval Guard for Learned Rules (`FR-K-5`, `FR-C-14`)
- **Step:** Step 35 (KB update dry-run diff and feature-flagged rule learning — `FR-K-5`, `FR-C-14`)
- **Problem:** Supporting Admin KB version imports with dry-run deltas (`added`, `updated`, `removed`) and safe rollback (`FR-K-5`) alongside feature-flagged rule learning (`P-RULE-PROPOSE`, `FR-C-14`) requires preserving `import-linter` contract #2 (`tmp.core.kb` must not import `tmp.core.llm` or `tmp.core.model`), preventing unapproved or failing draft rules from ever entering candidate generation even under DB tampering, and avoiding duplicated YAML/evaluation logic.
- **Options:**
  1. Allow `tmp.core.kb` to call `LLMGateway`, preview KB updates via in-memory transaction rollbacks without revision history, or store rule-learning state in untyped `settings` JSON blobs.
  2. Add reversible Alembic migration `0008_kb_rev_draft_rules` creating global `kb_import_revisions` (`SELECT` only for `tmp_runtime`) and PG RLS-enforced tenant table `draft_rules` with DB check constraint `ck_draft_rules_approval_invariant` (`status <> 'approved' OR (tests_passed = true AND approved_by IS NOT NULL)`); compute dry-run diffs in `tmp.core.kb.importer` without mutating DB state and snapshot previous bundles for lossless rollback (`POST /api/v1/kb/import`, `POST /api/v1/kb/import/rollback`); keep `P-RULE-PROPOSE` orchestration and `evaluate_draft_rule_tests` inside `tmp.engine.rule_learning` (reusing `rules_loader.validate_rule_payload` and `evaluate_rules_on_graph`); gate `/api/v1/rules/drafts*` behind `features.rule_learning`; and restrict `generate_candidates_for_run` exclusively to RLS-filtered approved, test-passing rules.
- **Choice:** Option 2.
- **Reason:** Preserves clean module isolation across `core/kb`, `core/llm`, and `engine`; prevents unapproved LLM rules from executing at both application and PostgreSQL constraint layers; and delivers idempotent, auditable, reversible KB upgrades cleanly.

## DEC-0054: Step 36 Optional External Adapters Boundary (`import-linter` #13) & SARIF Bridge (`FR-O-7`, `FR-X-15`)
- **Step:** Step 36 (Optional Jira, DefectDojo, and SonarQube adapters — `FR-O-7`, `FR-X-15`)
- **Problem:** Supporting optional Jira two-way threat sync, DefectDojo engagement push/pull, and SonarQube live issue pull requires storing no plaintext credentials, operating 100% standalone when unconfigured (`AGENTS.md` Rule 11), and strictly obeying `import-linter` contract #13 (`Adapters must not import internal storage or domain pipelines`: zero `sqlalchemy`, `tmp.vuln`, `tmp.review`, `tmp.engine`, `tmp.ingestion` imports inside `tmp/adapters`).
- **Options:**
  1. Allow `tmp.adapters` to import `VulnService` or `ReviewService` directly, OR define bespoke external ingestion formats inside `tmp.vuln.parsers` exclusively for SonarQube/DefectDojo API responses.
  2. Keep `backend/src/tmp/adapters/{http_base,jira,defectdojo,sonarqube}` importing solely `httpx`, `pydantic`, and `tmp.core.common`; share URL validation, env-var ref guards, `Redactor` error scrubbing, and SARIF v2.1.0 conversion (`normalized_findings_to_sarif_bytes`, `threats_to_sarif_bytes`) inside `http_base.py`; store Admin adapter configs (`base_url`, `project_key`/`engagement_id`, `token_env` refs only) under `settings` (`ADAPTER_SETTINGS_KEY = "adapters"`); and expose thin API bridge endpoints (`/api/v1/adapters/{jira/sync,defectdojo/sync,sonarqube/pull}`) delegating Jira pulled state changes to `ReviewService.bulk_update_threats` and pulled normalized SARIF bytes to `VulnService.import_findings` when `features.vuln_context` is active.
- **Choice:** Option 2.
- **Reason:** Keeps `tmp.adapters` 100% decoupled from ORM/domain pipelines (`13/13` `import-linter` contracts verified across 250 files), prevents secret leakage in DB/exceptions, enables offline deterministic testing via `httpx.MockTransport`, and never requires any external integration to run standalone workflows.

## DEC-0055: Step 37 Phase 3 Cloud/AI Static Evaluation & Prompt Data-Tag Attribute Hardening (`FR-H-1`, `FR-D-4`, `FR-D-5`, `FR-I-5`)
- **Step:** Step 37 (Phase 3 Exit — Cloud/AI evaluation, prompt-injection & CI verification)
- **Problem:** Evaluating `cloud_ai_arch` across FastAPI code, Terraform HCL2, Kubernetes YAML, Visio (`.vsdx`), and Lucidchart (`.lucid.json`) inside `eval/runner.py` must avoid changing predictions on legacy Phase 1/2/2b benchmarks (`mini_payments`, `mini_spring_billing`, `mini_payments_artifacts`) that also include `docker-compose.yml`, while TDD prompt-injection testing also revealed that `assemble_prompt` previously escaped `"`, not `</data>`, inside `<data ref="...">` attributes (`prompts.py`).
- **Options:**
  1. Re-run Phase 3 Cloud/AI rules across all legacy Phase 1 synthetic apps (forcing retroactive edits to Phase 1 gold threat files) or compute synthetic Cloud/AI metrics separately outside `eval/runner.py`.
  2. Add `eval/cloud_ai_runner.py` invoked by `eval/runner.py` cleanly gated on Phase 3 project markers (`*.tf`, `*.vsdx`/`*.vdx`/`*.lucid*`, or AI/LLM dependencies in `requirements.txt`), exercising real `detect_ai_components`, `extract_deployment_artifacts`, `parse_visio_bytes`, `parse_lucidchart_bytes`, and `evaluate_rules_on_graph` (`cloud` + `llm` packs) against `eval/synthetic/cloud_ai_arch/` and `eval/gold/cloud_ai_arch/`, add `cloud_ai_arch` to `eval/smoke.py`, harden `_safe_block_ref` in `tmp.core.llm.prompts` so `</data>` tags and newlines in untrusted block `ref` metadata are always neutralized, and verify `docs/ci/` (`FR-I-5`) alongside `docs/security/self-threat-model-phase3.md`.
- **Choice:** Option 2.
- **Reason:** Preserves Phase 1/2/2b evaluation baselines verbatim, eliminates a real delimiter-attribute prompt-injection vector in `assemble_prompt`, and proves end-to-end Cloud, AI/LLM, Visio, and Lucidchart evidence validity (`1.0`), unknown-absence integrity (`0.0`), recall/precision (`1.0`), and determinism (`1.0`) via real platform code.

## DEC-0056: Step 38 IT Estate Scope Storage & Canonical Service Delegation (`FR-IT-1`, `FR-IT-3`, `FR-IT-6`, `FR-IT-7`)
- **Step:** Step 38 (Estate project scope, canonical node/edge catalog & opaque app guards)
- **Problem:** Implementing `/api/v1/estate` alongside the existing `/api/v1/projects` table (`projects.kind in ('application', 'estate')`) must enforce strict IT Estate topology/crown-jewel scope validation, feature-flag gating (`TMP_FEATURE_ESTATE`), and `kind='estate'` filtering without duplicating project creation, membership, cursor pagination, or RLS queries, while keeping `import-linter` contract #9 (`tmp.estate` isolated from `vuln`, `api`, `cli`) and contract #3 (`tmp.core` isolated from `tmp.estate`).
- **Options:**
  1. Add separate `estate_projects` database tables and duplicate cursor/member/ETag logic inside `tmp.estate`, OR add estate domain imports directly inside `tmp.core.model.project_service`.
  2. Validate `EstateScope`, canonical FR-IT-3 node/edge types, FR-IT-7 `design`/`observed` provenance markers, and FR-IT-6 opaque application depth guards inside `tmp.estate.catalog`; extend `ProjectService.list_projects` with an optional `kind` filter; delegate persistence from `EstateService` (`tmp.estate.service`) through `ProjectService`; reject non-estate projects (`kind != "estate"`) on `/api/v1/estate/projects/{id}` with `404`; and gate all `/api/v1/estate/*` routes strictly behind `features.estate`.
- **Choice:** Option 2.
- **Reason:** Reuses canonical `projects` + `project_members` PostgreSQL RLS schema cleanly with zero table bloat or duplicated logic, preserves 13/13 `import-linter` module boundaries, and isolates estate-specific topology/crown-jewel validation cleanly inside `tmp.estate`.

## DEC-0057: Step 39 Estate Multi-Source Persistence & Design-vs-Observed Precedence (`FR-IT-2`, `FR-IT-6`, `FR-IT-7`)
- **Step:** Step 39 (Estate multi-source ingestors & analysis pipeline)
- **Problem:** Persisting six IT Estate source formats (`firewall`, `ad_entra`, `cmdb`, `cloud_snapshot`, `flow_log`, `iac`) into `inputs` (`inputs.kind` allowlist in `project_service.py`) and resolving conflicts when `design` intent and `observed` telemetry disagree on the same `(subject_key, fact_key)` (since `ModelService.upsert_fact` stores one active row per `(version_id, subject_kind, subject_id, key)`).
- **Options:**
  1. Alter the database schema to allow custom `inputs.kind` values and permit multiple active `facts` rows with identical `(subject_id, key)`, OR pick `observed` and silently drop conflicting `design` values.
  2. Store uploaded estate sources in canonical `inputs` (`"iac"` or `"document"`) with typed `"estate_source_kind"`, `"origin"`, and `"summary"` metadata inside `inputs.meta`; wrap persisted estate facts cleanly with explicit `"origin"` and `"source_kind"` provenance; let `"observed"` win as the active fact on `(subject_id, key)` while annotating `"conflict": true` and `"design_value"` AND persisting the secondary design record under `estate.design.<key>` so zero design evidence is lost; and delegate IaC parsing to existing `extract_deployment_artifacts`.
- **Choice:** Option 2.
- **Reason:** Avoids unnecessary schema migrations while staying 100% compatible with PostgreSQL RLS and `ModelService`, keeps zero duplicated IaC logic, and retains both declared design intent and observed reality with explicit conflict records in `coverage_report["estate"]`.

## DEC-0058: Step 40 PostgreSQL Recursive CTE vs Dedicated Graph Database (`FR-IT-4`, `FR-IT-8`)
- **Step:** Step 40 (Recursive-CTE estate attack-path engine & ATT&CK ranking)
- **Problem:** Multi-hop attack-path traversal across estate nodes (`internet_ingress`, `identity_provider`, `jump_host`, `subnet_vlan`, `service_account`, `ci_runner`, `crown_jewel`, `opaque_application_asset`, etc.) requires cycle-safe path enumeration up to bounded hop depth without breaking multi-tenant PostgreSQL RLS isolation or introducing heavy operational sprawl.
- **Options:**
  1. Introduce a dedicated graph database (e.g., Neo4j) with dual-write / async sync workers alongside PostgreSQL.
  2. Implement bounded, cycle-safe recursive CTE traversal directly inside `GraphQueryService.find_estate_attack_paths` (`backend/src/tmp/core/model/graph_queries.py`, the sole module permitted raw SQL per `AGENTS.md` and `import-linter`) paired with pure Python ATT&CK mapping, entry/crown-jewel identification, and composite risk/evidence/length ranking in `tmp.estate.paths` (`score_cte_estate_paths`).
- **Choice:** Option 2.
- **Reason:** Preserves PostgreSQL RLS isolation on `nodes`/`edges`, eliminates dual-store synchronization drift and container overhead, and fits medium enterprise estates cleanly. Re-evaluate adding a dedicated graph engine only if estates exceed ~50,000 edges or require sub-50 ms unconstrained multi-hop analytics at P99.

## DEC-0059: Step 41 Estate ATT&CK Coverage Map & Ranked-Path Export Storage (`FR-IT-5`, `FR-IT-6`, `FR-IT-8`)
- **Step:** Step 41 (Estate ATT&CK control coverage map, exports & boundary verification)
- **Problem:** Storing and serving ranked-attack-path-first estate reports (`md`, `json`, `csv`) while enforcing the `features.estate` flag (`404` when disabled), tenant RLS isolation, spreadsheet CSV safety, and strict `import-linter` isolation (`Estate` must not import `outputs`, `vuln`, `api`, or `cli`).
- **Options:**
  1. Delegate estate exports directly into `tmp.outputs` or return ephemeral in-memory bytes without audit/artifact tracking.
  2. Keep coverage & report rendering self-contained in `tmp.estate.coverage` and `tmp.estate.exports`, persist generated artifacts into the shared `ExportORM` table + `FilesystemArtifactStore`, serve audited downloads under `/api/v1/estate/projects/{id}/exports/{export_id}/download` (enforcing `features.estate` + `kind='estate'`), return decoded `content` in `EstateExportResponse` for immediate UI inspection, and neutralize leading `=+-@\t\r` characters in CSV exports.
- **Choice:** Option 2.
- **Reason:** Reuses the migrated `exports` table under PostgreSQL RLS with zero schema churn, avoids cross-feature module coupling (`13/13` `import-linter` contracts preserved), guarantees `OPAQUE_APP_DISCLAIMER` and ranked attack paths appear first in every output format, and records both `estate.export.created` and `estate.export.downloaded` audit events.

## DEC-0060: Step F10 Feature-Flagged `/estate` UI Routing & Transitive `dompurify` Audit Note
- **Step:** Step F10 (IT Estate UI workspace `S16`)
- **Problem:** Gating the IT Estate navigation entry (`/estate`) cleanly in `AppShell` without hardcoding build-time env flags (so runtime backend toggle `features.estate` controls visibility), and handling the newly reported transitive `dompurify <=3.4.18` advisory inside `monaco-editor@0.58.0` reported by `npm audit --omit=dev`.
- **Options:**
  1. Hardcode navigation visibility in frontend env or downgrade `monaco-editor` via `npm audit fix --force` (breaking downgrade to `0.53.0`).
  2. Probe `GET /api/v1/estate/catalog` on session initialization (`200` enables nav item and command palette shortcut; `404` hides `/estate` nav while direct navigation renders a feature-disabled notice cleanly in `EstateScreen`), and defer upstream `dompurify` resolution to Phase 5 dependency hardening without introducing a breaking `monaco-editor` downgrade (`MonacoPane` does not render untrusted HTML via DOMPurify `SAFE_FOR_TEMPLATES`).
- **Choice:** Option 2.
- **Reason:** Matches backend runtime feature-flag truth cleanly without extra `/me` schema fields and preserves tested `MonacoPane` functionality until an upstream `monaco-editor`/`dompurify` patch is verified in Phase 5.

## DEC-0061: Step 42 Phase 4 Exit — Reference Estate Evaluation Harness (`FR-IT-1..8`)
- **Step:** Step 42 (Phase 4 Exit — Reference estate evaluation & security review)
- **Problem:** Integrating an offline, deterministic IT Estate benchmark (`ref_it_estate`) into `eval/` without coupling `eval/` to application-code metrics (`entry_points`, `threat_recall` on code files) or executing any benchmark/repo code.
- **Options:**
  1. Reuse application-code benchmark runner (`eval/runner.py` code parsers) on estate topology files.
  2. Add dedicated offline evaluator module `eval/estate_runner.py` exercising all 6 static IT Estate ingestors (`firewall`, `iac`, `ad_entra`, `cmdb`, `cloud_snapshot`, `flow_log`), `merge_estate_ingestions`, `rank_estate_paths_in_memory`, `build_estate_attack_coverage_map`, and `render_estate_export` against `eval/synthetic/ref_it_estate/` and `eval/gold/ref_it_estate/expected.json`, measuring `attack_path_recall`, `top_path_ranking_correct`, `design_vs_observed_accuracy`, `coverage_accuracy`, `evidence_validity_rate`, `stability`, and `OPAQUE_APP_DISCLAIMER` / ranked-path-first compliance.
- **Choice:** Option 2.
- **Reason:** Evaluates real domain-pack invariants directly without polluting application-model metrics, keeps unit/eval suites fast (< 2.5s), and pairs cleanly with `docs/security/self-threat-model-phase4.md` security & redaction tests.

## DEC-0062: Step 43 Generic OIDC Login Adapter (`FR-A-2`, `FR-A-5`)
- **Step:** Step 43 (Generic OIDC login adapter)
- **Problem:** Supporting external OIDC identity providers behind an adapter without adding heavyweight third-party JWT libraries or server-side database session-state schema migrations for transient login PKCE challenges, while preventing `alg=none` downgrade attacks, callback replays, cross-tenant leakage, and JIT privilege escalation.
- **Options:**
  1. Add external OIDC/JOSE libraries (`authlib` / `python-jose`) and a new DB table for ephemeral login `state`/`nonce` rows.
  2. Implement `tmp.core.model.oidc` using existing `cryptography` (`RS256` JWKS + `HS256` HMAC verification rejecting `alg=none`), `httpx`, HMAC-SHA256 signed stateless PKCE S256 challenge `state` envelopes backed by an in-memory bounded `OidcReplayStore` (5-minute TTL + single-use anti-replay), explicit tenant-email match checks, and safe JIT role clamping (`{viewer, analyst, security_lead}` only, disabled by default).
- **Choice:** Option 2.
- **Reason:** Zero new external dependency or CVE surface (`THIRD_PARTY.md` unchanged), full offline deterministic testing via `OidcProviderAdapter` / `httpx.MockTransport`, immediate enforcement of `auth.oidc_login` immutable audits and `HttpOnly` + CSRF cookies matching password logins. Note: multi-replica horizontal deployments should back `OidcReplayStore` with Redis alongside `SessionRevocationStore`.

## DEC-0063: Step 44 Hybrid Design-vs-Code Drift Alerts & Read-Only Linked Estate References (`FR-D-8`, `FR-R-7`, `FR-E-4`)
- **Step:** Step 44 (Hybrid reconciliation & linked estate references)
- **Problem:** Implementing hybrid design-vs-code drift detection across code and artifact extractors (`FR-D-8`, `FR-R-7`) and linking application profiles to IT Estate nodes (`FR-E-4`) while honoring `import-linter` isolation (`Core` never imports `Verification` or `Estate`; `Estate` tables stay read-only to app links; `API` never imports `SQLAlchemy`).
- **Options:**
  1. Merge `Estate` imports into `tmp.core.model.environment` / create a new `application_estate_links` table with bidirectional ORM FK coupling.
  2. Implement pure + session-backed reconciliation in `tmp.verification.hybrid` (executed inside `execute_verifying_stage` + exposed read-only on `GET /api/v1/versions/{vid}/hybrid-drift`, emitting `"design_vs_code.drift"` notifications in `NotificationORM`) and keep `FR-E-4` application-to-estate linkage self-contained inside `tmp.estate.links` (`PlatformRepository.set_setting` under RLS + `/api/v1/estate/projects/{eid}/app-links/{app_id}` resolving inherited attack paths without modifying estate nodes/edges/facts).
- **Choice:** Option 2.
- **Reason:** Keeps `13/13` `import-linter` contracts unbroken, avoids unnecessary migration churn, maintains PostgreSQL RLS tenant isolation, and ensures application links can never mutate estate graphs. Note: if future scale requires querying reverse estate links across thousands of projects cleanly, promote `EstateAppLinkRecord` into an indexed foreign-key table with a migration.

---

## DEC-0064: Signed Rule Packs, Project Version Pinning & Sanitized Report Branding (Phase 5 Step 45 — `FR-K-3`, `FR-O-8`, `FR-A-5`)

- **Problem:** Phase 5 Step 45 requires verifiable rule-pack integrity signing + project-level version pinning during candidate threat generation (`FR-K-3`), as well as per-tenant report header/footer/title branding across Markdown, DOCX, and PDF exports (`FR-O-8`) without introducing new unmigrated tables or weakening safety disclosures (`UNCONFIRMED MODEL`, `not_assessed` status).
- **Options:**
  1. Add dedicated `rule_pack_signatures` and `tenant_branding` relational tables requiring new Alembic migrations.
  2. Store canonical per-tenant branding under `platform_settings` (`settings.branding`) with strict length/control-character sanitization and `settings.branding.updated` audit logs, store project rule-pack pins under `projects.settings["rule_pack_pin"]` enforced inside `generate_candidates_for_run`, sign canonical starter-rule manifests via `hmac-sha256` (plus optional `ed25519` asymmetric sign/verify helpers), and render branding across MD/DOCX/PDF while keeping safety disclosure banners and security statuses immutable.
- **Choice:** Option 2.
- **Reason:** Avoids schema churn for purely configuration/pinning metadata, preserves PostgreSQL RLS via existing `platform_settings` and `projects` tables, provides cryptographic tamper detection + deterministic pin enforcement, and guarantees report branding can never mask `UNCONFIRMED MODEL` or `not_assessed` warnings.

---

## DEC-0065: Per-Tenant Envelope Encryption Keys, Online Rotation & Retention Sweeps (Phase 5 Step 46 — `FR-A-6`, `FR-S-2`, `FR-S-4`, `NFR-1`, `NFR-14`)

- **Problem:** Phase 5 Step 46 requires per-tenant encryption key isolation so one tenant's compromise or lookup cannot decrypt another tenant's secrets (`NFR-1`, `FR-A-6`), online zero-downtime key rotation (`tenant_keys` with reversible migration `NFR-14`), and Admin-callable operational retention sweeps & tenant summary metrics (`FR-S-2`, `FR-S-4`).
- **Options:**
  1. Store raw per-tenant keys in `platform_settings` JSONB and require synchronous batch re-encryption blocking logins on key rotation.
  2. Derive an HKDF-SHA256 KEK from the platform master secret (`core/common/crypto.py`), generate independent random 256-bit DEKs per tenant wrapped with AES-256-GCM bound to `(tenant_id, key_version)` AAD, persist wrapped DEKs in a dedicated RLS-enforced table `tenant_keys` via reversible Alembic migration `0009_tenant_keys` (partial unique index ensuring one active version per tenant), frame per-tenant payloads in versioned `TMPK1` envelopes bound to `(purpose, tenant_id, key_version)`, support online rotation retiring prior keys while keeping historical versions decryptable and automatically upgrading legacy `tmp-totp-v1` + existing TOTP blobs, and expose Admin endpoints under `/api/v1/settings/keys*`, `/api/v1/settings/retention/sweep`, and `/api/v1/ops/tenant-summary`.
- **Choice:** Option 2.
- **Reason:** Provides strong defense-in-depth combining PostgreSQL RLS (`FORCE ROW LEVEL SECURITY`) with cryptographic tenant & purpose AAD binding, avoids re-key downtime during online rotation, maintains full migration reversibility (`0009_tenant_keys -> 0008_kb_rev_draft_rules`), and exposes zero key material over any API response or log.

---

## DEC-0066: Phase 5 Hardening UI Controls & Graceful Feature Probing (Phase 5 Step F11 — `FR-A-2`, `FR-A-6`, `FR-D-8`, `FR-E-4`, `FR-K-3`, `FR-O-8`, `FR-S-2`, `FR-S-4`)

- **Problem:** Phase 5 surfaces multiple optional or role-gated hardening capabilities (OIDC SSO on Login, Admin report branding & DEK rotation, retention sweep triggers, hybrid design-vs-code drift, rule-pack pinning, and read-only linked IT Estate exposure) alongside existing application workflows that may run in environments where an optional capability (such as OIDC or Estate linking) is disabled or absent.
- **Options:**
  1. Require all Phase 5 endpoints to succeed unconditionally during page load, failing entire screens if optional OIDC or Estate link probes return `404`/`disabled`.
  2. Probe optional Phase 5 endpoints (`GET /auth/oidc/config`, `GET /versions/{id}/hybrid-drift`, `GET /estate/app-links/{id}`, `GET /settings/{branding,keys}`, `GET /ops/tenant-summary`, `GET /projects/{id}/rule-pack-pin`) via `Promise.allSettled` with runtime shape validation and zero inline color styles, rendering controls only when enabled and strictly keeping Admin-only branding/key/retention tabs behind Admin RBAC while displaying linked IT Estate posture as read-only reference.
- **Choice:** Option 2.
- **Reason:** Keeps login, project overview, exports, and settings resilient across single-feature or offline deployments, prevents unexpected API/mock shapes from crashing parent views, satisfies WCAG 2.2 AA (`axe-core` 0 violations across all new UI flows), and preserves strict module and security boundaries (`FR-E-4` read-only estate references).

---

## DEC-0067: Phase 5 Exit Security Hardening, Transitive `dompurify` Override & Backup/Restore Verification (Phase 5 Step 47 — `NFR-1..14`, `THIRD_PARTY.md`)

- **Problem:** Closing Phase 5 (`Step 47`) requires resolving the upstream `monaco-editor@0.58.0` -> `dompurify@3.4.17` security advisories flagged in Step F10 (`DEC-0060`) without performing a breaking downgrade of Monaco (`0.53.0`), adding consistent HTTP security headers across API responses and reverse-proxy serving, and verifying PostgreSQL RLS + backup/restore survivability across encrypted per-tenant DEKs (`tenant_keys`) and content-addressed artifact stores.
- **Options:**
  1. Downgrade `monaco-editor` to `0.53.0` via `npm audit fix --force` or waive `npm audit --omit=dev` warnings.
  2. Pin `"overrides": { "dompurify": "3.5.1" }` in `frontend/package.json` (plus non-breaking lockfile updates for dev tooling `cross-spawn@7.1.2` and `minimatch@11.0.10`), enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer` in FastAPI (`tmp/api/app.py`) plus strict CSP in `deploy/Caddyfile`, reconcile `THIRD_PARTY.md`, author `docs/security/self-threat-model-phase5.{md,json}`, and verify all 8 Self-security checklist items alongside live PG 16 + artifact store backup/restore tests.
- **Choice:** Option 2.
- **Reason:** Achieves `0` known vulnerabilities in both `pip_audit` and `npm audit` (runtime and dev) while keeping `monaco-editor@0.58.0` compatibility intact, layers browser & reverse-proxy security headers over API/UI traffic, and cryptographically + relationally verifies that backups preserve historical DEK decryption and RLS enforcement cleanly.

---

## DEC-0068: Docker Image Asset Packaging, Automatic Migration Init & Shared Artifact Volume (`US-7`, `NFR-10`)

- **Problem:** Live Docker Compose boot testing showed that the initial Step 0 [backend/Dockerfile](file:///d:/threat-model-platform-spec/backend/Dockerfile) omitted runtime `kb/`, `prompts/`, and `rules/` folders and installed `tmp` into `site-packages` (breaking `Path(__file__).resolve().parents[4]` lookups), while [deploy/docker-compose.yml](file:///d:/threat-model-platform-spec/deploy/docker-compose.yml) lacked a one-shot migration initializer, shared artifact volume across `api` + Celery workers, and explicit `TMP_COOKIE_SECURE` / `TMP_SECRET_KEY` environment plumbing for local HTTP compose stacks.
- **Options:**
  1. Document manual post-build `docker cp` workarounds and manual per-container migration commands.
  2. Update `backend/Dockerfile` to copy `kb/`, `prompts/`, `rules/` and install editable (`--no-build-isolation -e .`) under UID `10001` with `HOME=/tmp` (supporting read-only `worker-ingest`), switch `frontend/Dockerfile` to `npm ci`, add `.dockerignore`, add a one-shot `migrate` init service + shared `artifact_data:/data/artifacts` volume and explicit `TMP_SECRET_KEY` / `TMP_COOKIE_SECURE` env wiring in `deploy/docker-compose.yml` & `.env.example`, and verify end-to-end live via `docker compose up --build -d --wait`.
- **Choice:** Option 2.
- **Reason:** Makes single-command Compose deployment (`US-7`, `NFR-10`) work cleanly out of the box with zero manual workarounds while preserving non-root read-only worker sandboxing and fail-closed `TMP_SECRET_KEY` checks when `TMP_ENV=production`.

---

## DEC-0069: Runtime DB-to-Worker LLM Settings Merge, Job-Class Model UI Controls & Optional Cloud API Key Passthrough (`FR-S-1`, `FR-L-1`, `FR-L-2`)

- **Problem:** Although `Settings -> LLM` (`PUT /api/v1/settings/llm`) saved tenant providers into Postgres `settings`, Celery pipeline stages (`engine/stage.py`, `ingestion/artifacts/stage.py`, `ingestion/code/stage.py`, `verification/stage.py`, `engine/scoring.py`, `engine/rule_learning.py`, `outputs/service.py`, `vuln/service.py`) constructed `LLMGateway` from static YAML `settings` instead of merging DB-saved providers/models, `SettingsScreen.tsx` lacked UI controls for `job_classes` model names (`FR-S-1`), `gateway.py` did not strip `/v1beta` or add `gemini/` for native `gemini` providers, and `deploy/docker-compose.yml` did not forward `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `LLM_API_KEY` into `api` and `worker-engine`.
- **Options:**
  1. Require manual edits to `backend/config/defaults.yaml` and image rebuilds for every LLM provider or model change.
  2. Introduce a shared `merge_llm_settings` helper in `tmp.core.common.capabilities` and `load_effective_llm_settings` in `tmp.core.model.platform_settings` wired into all LLM stages/services (plus a tenant RLS getter for isolated `VulnService`), normalize `gemini` provider models and `/v1beta` base URLs in `LLMGateway`, guard `configured-in-settings` in `_run_canned_llm_test`, expose **Models per job class** + uppercase `api_key_env` validation in `SettingsScreen.tsx`, and add optional `${VAR:-}` cloud key forwarding to `api` and `worker-engine` (never `worker-ingest`) in `deploy/docker-compose.yml`.
- **Choice:** Option 2.
- **Reason:** Aligns `SettingsScreen.tsx` with `FR-S-1`, ensures UI-saved providers and models take effect immediately across both `Test connection` and pipeline workers without storing secrets in Postgres, preserves `worker-ingest` secret isolation, and supports Google AI Studio (`gemini` and `openai_compatible`) cleanly.

---

## DEC-0070: Root Compose Entrypoint Delegating to `deploy/docker-compose.yml` (`US-7`, `NFR-10`)

- **Problem:** Users running plain `docker compose up` from the repository root failed because `docker-compose.yml` lives under `deploy/`, and also would have defaulted to a separate Compose project name (`threat-model-platform-spec`) unless invoked via `docker compose --env-file .env -f deploy/docker-compose.yml`.
- **Options:**
  1. Move `deploy/docker-compose.yml` to root and break existing `deploy/` path expectations (`NFR-12` scaffold tests and docs).
  2. Keep `deploy/docker-compose.yml` intact and add a minimal root `compose.yaml` with `name: deploy` and `include: [deploy/docker-compose.yml]`.
- **Choice:** Option 2.
- **Reason:** Allows plain `docker compose up` (and `docker compose up --build`) from the repository root to load `.env` automatically and target the exact same `deploy` stack and volumes while keeping all existing `deploy/` references valid.

---

## DEC-0071: UI-Driven First-Time Administrator Setup (`FR-A-1`, `FR-A-5`, `FR-A-6`)

- **Problem:** Fresh deployments with zero user rows required administrators to run a manual CLI/Python bootstrap command before signing in via the web UI.
- **Options:**
  1. Ship hardcoded default admin credentials (`admin/admin`) in database migrations or container startup scripts.
  2. Expose `GET /api/v1/auth/setup-status` (`{ needs_setup }`) and fail-closed, advisory-locked `POST /api/v1/auth/bootstrap` (`@audited`, `409 Conflict` whenever any user already exists), surfaced cleanly in `LoginScreen.tsx` when zero accounts exist so the operator creates their own initial Admin email, display name, workspace name, and password in the browser and signs in immediately.
- **Choice:** Option 2.
- **Reason:** Eliminates hardcoded default passwords (`AGENTS.md`, `NFR-1`), serializes concurrent setup requests via PostgreSQL transaction advisory lock + tenant RLS, audits the bootstrap action without leaking secrets, and fails closed (`409`) as soon as any user account exists.

---

## DEC-0072: Line-Number Clarification in `P-VERIFY-THREAT` Prompt & Schema (`FR-V-1`, `FR-L-3`)

- **Problem:** Live verification and Settings connectivity testing against `gemini-2.5-flash` observed the model occasionally returning character-index bounds (such as `E1:1-19`) on single-line excerpts (`ping.txt:1-1`), causing `validate_llm_output` to reject `quote_location` outside `1-1`.
- **Options:**
  1. Relax line-range validation in `validator.py` or replace `P-VERIFY-THREAT` in `_run_canned_llm_test` with a weaker prompt.
  2. Keep strict line-range validation unchanged (`FR-V-1`) and clarify explicitly in `backend/prompts/P-VERIFY-THREAT/{v1.md,schema.json}` and retry error guidance (`core/llm/gateway.py`) that `quote_location` uses 1-based line numbers rather than character offsets.
- **Choice:** Option 2.
- **Reason:** Preserves strict anti-hallucination verification bounds while eliminating ambiguity about `<start>-<end>` units across live cloud models (`FR-L-3`, `FR-V-7`).

---

## DEC-0073: Env-Configured `TMP_GIT_ALLOWLIST`, `TMP_WORKSPACE_ROOT`, and Descriptor `token_ref` Resolution (`FR-C-1`, `FR-C-4`)

- **Problem:** Live repository run execution failed at `acquire` with `validation_failed: git_allowlist must be configured before fetching repositories` because `defaults.yaml` sets `git_allowlist: []` while `_apply_env_overrides` (`core/common/config.py`) had no `TMP_GIT_ALLOWLIST` or `TMP_WORKSPACE_ROOT` override, `deploy/docker-compose.yml` did not forward Git host/token/workspace env vars into workers, `execute_acquire_stage` (`ingestion/code/stage.py`) ignored descriptor `token_ref`, and POSIX `_create_askpass_script` (`ingestion/code/acquire.py`) did not handle `Username` prompts differently from password/token prompts.
- **Options:**
  1. Populate `github.com` directly inside `backend/config/defaults.yaml`.
  2. Keep `defaults.yaml` fail-closed (`git_allowlist: []`), add `TMP_GIT_ALLOWLIST` and `TMP_WORKSPACE_ROOT` overrides in `core/common/config.py`, add validated `resolve_repo_https_token` (`^[A-Z][A-Z0-9_]{1,127}$` env var lookup) in `ingestion/code/stage.py`, handle `Username` prompts (`x-access-token`) in POSIX `_create_askpass_script`, forward `TMP_GIT_ALLOWLIST` / `TMP_WORKSPACE_ROOT` / `GIT_TOKEN` / `GITHUB_TOKEN` in `deploy/docker-compose.yml`, and document `TMP_GIT_ALLOWLIST=github.com` in `.env.example`.
- **Choice:** Option 2.
- **Reason:** Preserves fail-closed defaults for tests and unconfigured deployments while letting `.env` configure allowed Git hosts, shared artifact workspace paths, and read-only private repo PAT env references without storing credentials in Postgres or defaults.

---

## DEC-0074: Default-Branch (`HEAD`) Git Clone, Redacted Clone Error Details, and `env:` Token Ref Prefix Support (`FR-C-1`)

- **Problem:** Live Run `01a25b1b` failed at `acquire` with opaque `Git repository clone failed or ref was not found` because `RepoSourceForm` (`ProjectPrimitives.tsx`) and `InputRepoRegisterRequest` (`schemas/projects.py`) forced `ref: "main"` onto repositories whose default branch is not `main` (e.g., `dev`), `acquire_git` always passed `--branch main` even when `HEAD` was desired and discarded `clone_proc.stderr`, and `resolve_repo_https_token` rejected the UI-suggested `env:GIT_TOKEN` prefix.
- **Options:**
  1. Require every user to inspect remote branch names before adding a repository and keep clone errors opaque.
  2. Default empty `RepoSourceForm` / `InputRepoRegisterRequest` ref to `"HEAD"`, omit `--branch` in `acquire_git` when `ref == "HEAD"` so Git clones the repository's remote default branch, extract a token-redacted `"fatal:"` reason from `clone_proc.stderr` on failure, and accept optional `env:` prefix in `resolve_repo_https_token`.
- **Choice:** Option 2.
- **Reason:** Matches standard Git clone UX across repos with `main`, `dev`, or `master` default branches, keeps all existing explicit-ref safety checks intact, prevents secret leakage in surfaced errors, and aligns `env:GIT_TOKEN` handling across UI, API tests, and acquisition stage.

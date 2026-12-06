# 11. Step-by-Step Build Plan

Build in this order. One step at a time, tests first, each step leaves the repository green (lint, types, tests, boundary checks). Backend steps are `B`, frontend steps are `F`. Every step lists the requirement IDs it implements, the work, and acceptance checks that become automated tests named with the IDs.

Principles for the order: foundation first, then the thinnest end-to-end slice (repo in, verified register out), then breadth. Do not build platform extras (adapters, multi-tenant operations) before the slice works. The Vulnerability Context module starts only after P2.

## Phase 0: Foundation

### Step 0 (B): Repository scaffold and tooling
Req: NFR-12, NFR-13.
- Create layout from `05-TECH-STACK.md`; copy `docs/spec/`; create `DECISIONS.md`, `CHANGELOG.md`, `THIRD_PARTY.md`.
- Backend: pyproject, ruff, mypy, pytest, import-linter contracts from the module table in `02-ARCHITECTURE.md`, bandit, pip-audit.
- Frontend: Vite React TypeScript strict, eslint, vitest, playwright skeleton.
- `deploy/docker-compose.yml` with `api`, `worker`, `postgres`, `redis`, `web` (hello-world level).
- `ci/` scripts: `lint`, `typecheck`, `test`, `boundaries`, `eval-smoke`.
Accept: `ci/all` passes on an empty app; a deliberate illegal import (for example `engine` importing `vuln`) fails the boundary check.

### Step 1 (B): Database schema, migrations, tenancy
Req: FR-A-6, FR-M-1, NFR-14.
- Alembic migrations for all tables in `03-DATA-MODEL.md` sections 2 and 4 (vuln tables in a separate migration group, created only when `feature.vuln_context` is enabled).
- Row-level security policies; request-scoped `app.tenant_id` setting; a `tenant` test fixture.
- SQLAlchemy models mirror DDL; repository layer per aggregate.
Accept: migrations apply and roll back; a test proves tenant A cannot read tenant B rows through any repository; constraint tests for evidence-required-unless-unknown.

### Step 2 (B): Auth, users, roles, audit
Req: FR-A-1, FR-A-3, FR-A-5, FR-S-3.
- Local accounts (argon2), session cookies with CSRF protection, optional TOTP, API tokens (hash only stored), role checks as FastAPI dependencies.
- Audit writer used by all mutating endpoints (decorator).
- `/health`, `/ready`, `/version`.
Accept: role matrix test for every endpoint class; audit record written for each mutation; login rate limiting works.

### Step 3 (B): LLM gateway
Req: FR-L-1 to FR-L-4, FR-L-7, FR-L-9.
- Provider abstraction (cloud and OpenAI-compatible), job classes, per-call accounting to `llm_calls`.
- Redaction (secrets, PII patterns) with placeholder mapping; schema-constrained calls with validation, bounded retries; nonce-delimited data blocks; evidence-id validation; confidence caps by source type.
- Prompt registry loader (`backend/prompts/<ID>/v<N>.md`, `schema.json`, `meta.yaml`); recorded-fixture mode for tests.
Accept: unit tests with fake provider cover redaction, retry, schema failure to `unknown`, injection fixtures (`09-LLM-PROMPTS.md` section 3), forged evidence ids rejected, cap applied.

### Step 4 (B): Canonical model service
Req: FR-M-1, FR-M-2, FR-M-3, FR-M-5.
- Domain classes for nodes, edges, facts, evidence; provenance envelope validation; stable keys; content hashes.
- Version creation (immutable), fact upsert with lock rule for human-sourced facts, consistency validator, graph query module (reachability, boundary crossing, path existence using recursive CTEs).
- Completeness calculator (per layer from evidence counts).
Accept: property tests for stable keys and hashing; validator rejects orphan edges, entry points without an authentication fact; unknown values serialize round-trip; recursive path query test on a fixture graph.

### Step 5 (B): Evaluation harness skeleton
Req: FR-H-1, FR-H-2.
- `eval/` with runner, metric functions (see `12-TEST-EVAL.md`), fixtures format for gold models, report output (JSON and Markdown), comparison to previous run.
- Add one tiny synthetic benchmark app and gold model.
Accept: `ci/eval-smoke` runs on the synthetic app and produces metrics; thresholds file exists and is enforced.

### Step F1 (F): Design system and application shell
Req: NFR-9, `06-UI-DESIGN-SYSTEM.md`.
- Tokens (`tokens.css`, light and dark), Tailwind theme, fonts self-hosted.
- Components: shell, rail, top bar, tabs, split pane, inspector, data table (virtualized), badges, provenance glyph, confidence meter, unknown pattern, evidence chip, dialogs, toasts, banners, empty, skeleton, form controls, command palette.
- `/design` dev route showing every component and state.
- Login screen and auth flow against Step 2.
Accept: axe passes on `/design`; keyboard navigation test of table and command palette; visual states exist for loading, empty, error, permission denied.

## Phase 1: Application MVP (codebase approach)

### Step 6 (B): Projects, inputs, completeness
Req: FR-P-1 to FR-P-6, FR-P-8.
- Project CRUD, members, business rules (max 20), input registry (content-addressed storage interface, filesystem backend), mandatory-input validation, completeness endpoint, assumptions and questions endpoints.
Accept: creating a code project without a repo input returns the list of missing mandatory items; inputs stored once per hash; API matches `08-API-SPEC.md` sections 3.

### Step 7 (B): Orchestrator and workers
Req: NFR-6, FR-L-6, run endpoints.
- Run state machine, stage records, Celery tasks per stage with timeouts and retries, idempotency by (run, stage, input hash), SSE progress events, budget enforcement, cancel and retry-stage.
Accept: kill-worker test resumes from the last completed stage; budget exceeded stops the run with `budget_exceeded` and keeps partial results; duplicate stage execution produces no duplicate rows.

### Step 8 (B): Acquire and sandbox
Req: FR-C-1, FR-C-2, FR-C-4.
- Git clone (token or SSH key, allowlist, shallow, pinned commit), zip and local path acquire, safe extraction, limits (size, files, depth), symlink and traversal rejection, hook neutralization.
- Sandboxed worker profile (non-root, read-only root filesystem, resource limits, network restricted).
Accept: tests with zip bomb, traversal, symlink escape, oversized repo fixtures are rejected; no repo file is ever executed (test asserts no subprocess runs inside the repo directory).

### Step 9 (B): Inventory and adapter interface with Python adapters
Req: FR-C-3, FR-C-5, FR-C-8.
- Language and framework detection, manifest and lockfile parsing, adapter interface (`detect`, `entry_points`, `auth_facts`, `data_layer`, `outbound_calls`), adapters for FastAPI, Flask, Django.
- Emit nodes, edges and facts with provenance and file and line evidence.
Accept: fixtures for each framework yield expected entry points and auth facts; every emitted fact has resolvable evidence; adapters are pure functions of the file tree.

### Step 10 (B): Java adapter, generic extraction, OpenAPI
Req: FR-C-5, FR-C-6.
- Spring Boot adapter; generic extraction from OpenAPI files, route dumps, ingress and gateway configuration, container ports; cross-source comparison hook (code vs spec).
Accept: Spring fixture passes; repo with only an OpenAPI file yields endpoints marked generic-tier; mismatch between spec and code produces a candidate fact for the gate.

### Step 11 (B): Security facts engine
Req: FR-C-7, FR-C-13.
- Bundled Semgrep engine runner with project-owned rules (`backend/rules/semgrep/`); map rule outputs to catalog fact keys; secret scanning (values never stored; location and type only).
Accept: positive and negative tests per rule; `input.reaches_sink` and authz facts appear for fixtures; secrets in fixtures are detected and redacted from all outputs and logs.

### Step 12 (B): Deployment artifacts and environment profile
Req: FR-C-9, FR-E-1 to FR-E-3.
- Parsers for Dockerfile, Compose, Kubernetes and Helm output, Terraform, CloudFormation, CI config; map to `env_item` nodes and `deploy.*`, `secrets.*`, `build.*` facts.
- Environment profile assembler with per-field provenance and questionnaire gaps.
Accept: fixture repos produce profile fields with evidence; missing fields become gap questions; no cloud credentials required.

### Step 13 (B): Gap fill, coverage report, gap questions
Req: FR-C-10, FR-C-11, FR-C-12, FR-P-6.
- Slice selection for unresolved facts; `P-EXTRACT-SLICE` and `P-GAP-QUESTIONS` integration; verified-absence records; coverage report per tier.
Accept: LLM stub tests prove schema validation and evidence-id validation; absent values without `searched` are rejected; coverage report percentages sum correctly.

### Step 14 (B): Confirmation gate
Req: FR-G-1 to FR-G-5.
- Priority scoring, queue generation, resolve actions, locking, bulk confirm with undo, approve and skip flow with the unconfirmed label propagated to the run config.
Accept: ordering test on fixture; locked facts survive a re-run unchanged; skipped gate sets `unconfirmed_model` on all threats.

### Step 15 (B): Knowledge base, rule engine, candidate generation
Req: FR-K-1, FR-K-2, FR-K-4, FR-T-1.
- KB import scripts (codes and titles only, license recorded), mappings, rule loader with schema validation, rule evaluator (selectors, conditions, unknown handling), graph-query rules, starter pack from `10-KNOWLEDGE-RULES.md`.
Accept: every starter rule has passing test cases including unknown handling; candidates carry tags and mitigation refs; rule pack hash recorded in `runs.config`.

### Step 16 (B): Threat reasoning and merge
Req: FR-T-2 to FR-T-5.
- Slicer per component and boundary; `P-THREAT-CONTEXT`, `P-ABUSE-CASE` integration; canonical threat key and merge; methodology and taxonomy selection.
Accept: stub-LLM tests: threats without fact or evidence references are rejected; duplicate candidates merge with unioned tags; deterministic-only mode (no LLM) still yields rule-based threats.

### Step 17 (B): Verification layer
Req: FR-V-1 to FR-V-3, FR-V-6, FR-V-7.
- Evidence resolution (files and lines exist), `P-VERIFY-THREAT`, verified, plausible, needs-info assignment, confidence propagation by minimum, sanitizers for free text, `contradicted` handling that creates gate items.
Accept: a threat citing a nonexistent line is blocked; confidence never exceeds the minimum of supporting facts; injection fixture does not change outcomes.

### Step 18 (B): Risk, controls, coverage
Req: FR-T-6, FR-T-7, FR-T-10.
- Risk matrix settings, `P-RISK-FACTORS`, deterministic scoring, overrides recorded, mitigation library import, control presence and residual risk, 360 coverage matrix with "not assessed".
Accept: same factors always give the same score; override requires reason; coverage shows hatched/not-assessed layers when no evidence.

### Step 19 (B): Review lifecycle and requirements
Req: FR-R-1, FR-R-2, FR-R-6.
- Threat state machine with required reasons, comments, assignment, bulk actions, requirement tracking.
Accept: illegal transitions rejected; rejection requires a reason; audit entries written.

### Step 20 (B): Basic exports and CLI
Req: FR-O-1, FR-O-9, FR-I-1.
- CSV, JSON, Markdown register export with embedded version, run id, completeness, confidence summary, unconfirmed label; `tmp` CLI (login, project create, input add, run start, wait, export).
Accept: CLI end-to-end against a test server; exports contain required headers.

### Steps F2 to F6 (F): Phase 1 screens
Req: FR-P, FR-G, FR-T, FR-R, FR-O (UI).
- F2: Projects list, new-project wizard, inputs screen with gap questions (S2, S3, S5).
- F3: Run detail and gate (S6, S7) with evidence viewer (Monaco).
- F4: Model graph (S8) with React Flow, trust-boundary groups, inspector.
- F5: Threat register and inspector (S9) with bulk actions and keyboard review.
- F6: Overview, coverage, reports and exports (S4, S10, S12).
Accept: Playwright e2e of the whole slice (create project, add repo, start run, resolve gate, review threats, export); axe passes; all state variants implemented.

### Phase 1 exit checks
- Evaluation harness on the benchmark apps meets thresholds in `12-TEST-EVAL.md` (entry point recall, evidence validity 100 percent, stability, no unsupported "absent" facts).
- Beats a plain "LLM reads the repo" baseline on precision and stability (baseline script included in `eval/`).
- Security checklist for the platform (section "Self-security" below) passes.

## Phase 2: Artifacts, environment, diffs, outputs

### Step 21 (B): Structured artifact parsers
Req: FR-D-1, FR-D-2. Parsers for draw.io XML, Mermaid, PlantUML, Structurizr, OTM, OpenAPI and GraphQL into the canonical model with evidence of diagram element ids.
Accept: fixtures round-trip; unknown shape types become `unresolved`, not guessed.

### Step 22 (B): Document extraction and normalizer
Req: FR-D-3, FR-D-6, FR-D-7. Document text extraction, `P-DOC-EXTRACT`, normalizer proposing boundaries and flow attributes as assumptions, minimum-viable-model check and gap questions.
Accept: every extracted item has an evidence passage; inferred items appear in the assumption register.

### Step 23 (B): Versions, diff, incremental refresh
Req: FR-M-4, FR-M-7, FR-R-4. Diff by stable key and hash, incremental re-analysis of changed nodes, baseline selection.
Accept: unchanged nodes are not re-sent to the LLM (token counter test); diff output matches fixture expectations.

### Step 24 (B): Rich outputs and test cases
Req: FR-O-2 to FR-O-6, FR-T-8. OTM import and export, DFD (Mermaid, SVG, draw.io), reports (PDF, DOCX, Markdown), SARIF, `P-REQ-TESTS`.
Accept: OTM round-trip preserves provenance in `attributes.tmp`; report states unconfirmed and not-assessed items.

### Step 25 (B): CI mode
Req: FR-I-2, FR-I-3. `tmp diff --fail-on`, remote server use with tokens, CI snippets.
Accept: exit code nonzero on new unmitigated high threats versus baseline.

### Step 26 (B): Extra verification and settings
Req: FR-V-4, FR-V-5, FR-V-8, FR-L-8, FR-S-1, FR-S-2, FR-R-3, FR-R-5, FR-R-8. Cross-source checks, stability sampling, contradiction detection, rules-only mode, settings and retention, risk acceptance with expiry, notifications.
Accept: rules-only run completes and states unavailable capabilities; expiry creates a review task.

### Step F7 (F): Phase 2 screens
Versions and diff (S11), settings (S14), audit (S15), reports (S12 complete), banners for rules-only and budget states.

### Phase 2 exit checks
Artifact-only benchmark model reaches thresholds; diff and incremental tests pass; first-baseline-under-15-minutes usability check (NFR-8).

## Phase 2b: Vulnerability Context (separate module)

Build under `backend/src/tmp/vuln/` with its own migration group, router prefix and feature flag. No writes to model tables; import-linter contract enforces it.

### Step 27 (B): Importers, normalize, group
Req: FR-X-1 to FR-X-3, FR-I-4. SARIF, CycloneDX/SPDX, Trivy, Dependency-Check, ZAP parsers; normalized Finding; fingerprinting; root-cause grouping.
Accept: sample files from each tool parse; duplicates across tools group; malformed files rejected with clear errors.

### Step 28 (B): Snapshots and mapping
Req: FR-X-4 to FR-X-6, FR-X-7 (mapping part). Snapshot freezing (platform model, OTM import, none), mapping rules (file and line, URL, package, resource), `P-VULN-MAP` for ambiguity, manual remap, unmapped handling.
Accept: snapshot is immutable and independent of later model edits; unmapped findings remain visible.

### Step 29 (B): Assessment engine and downgrade guard
Req: FR-X-5, FR-X-8 to FR-X-11. Deterministic factor evaluation, tier rules, exploit-intel import, control effectiveness per attack class, guard service, decisions and sign-off, `P-VULN-EXPLAIN` (cannot alter tier).
Accept: downgrade of high or critical is impossible without verified controls, reason, sign-off and expiry; changing the snapshot triggers re-review; upgrades automatic; tier unchanged by explanation output.

### Step 30 (B): Exports and API completion
Req: FR-X-12, FR-X-13, FR-X-14. VEX (OpenVEX, CycloneDX VEX), CSV, JSON, SARIF with context properties, management report, model feedback report as a file.
Accept: VEX validates against its schema; module never writes to model tables (test using database privileges).

### Step F8 (F): Vulnerability Context screens
S13a to S13c, downgrade proposal and sign-off dialogs, banners (`no-architectural-context`, `stale-snapshot`).

### Step 31 (B): Vulnerability Context evaluation
Req: FR-H-4. Labeled findings on benchmark apps, metrics: exploitable findings wrongly downgraded (target zero on the labeled set), mapping accuracy, dedupe accuracy.
Phase exit: wrongly-downgraded count is zero on the labeled set, otherwise the phase is not complete.

## Phase 3: Cloud pack and extras

Expand Phase 3 from the outline into seven sequential steps plus an exit gate. All optional external integrations live strictly under `backend/src/tmp/adapters/` and never block standalone workflows (`AGENTS.md` Rule 11).

### Step 32 (B): Cloud rule pack, Visio (.vsdx/.vdx) and Lucidchart parsers
Req: FR-D-4, Cloud pack. Schema-valid `cloud` rule pack (`backend/rules/cloud/` using MITRE ATT&CK Cloud `attack_cloud` tags, CWE, and STRIDE mappings with `.test.yaml` cases covering wildcard IAM, public cloud storage, unencrypted transit, and exposed admin control planes); XXE/zip-bomb-safe Visio (`.vsdx` ZIP XML package and `.vdx` XML) and Lucidchart (JSON / `.lucid` archive / CSV) parsers integrated into `parse_artifacts` (`ArtifactParseResult`) with evidence refs and explicit `unresolved` flagging for unknown shapes.
Accept: valid `.vsdx`, `.vdx`, and Lucidchart fixtures parse deterministically with evidence refs; XXE and zip-bomb payloads rejected cleanly; cloud rules pass schema + unit test suites and load via `rules_loader`.

### Step 33 (B): Feature-flagged image/PDF vision diagram extraction
Req: FR-D-5, FR-L-2. Wire `P-DIAGRAM-VISION` prompt stage gated on `features.vision_input` (`TMP_FEATURE_VISION_INPUT`); process diagram images (`.png`, `.jpg`, `.jpeg`) and PDF diagram sheets through `LLMGateway` vision job class with nonce-delimited data blocks, strict confidence cap at `"low"` / `0.5` (`settings.llm.vision_confidence_cap`), explicit evidence refs, and mandatory routing of every extracted node/flow/fact to the confirmation gate (never auto-confirmed).
Accept: feature flag off cleanly defers/skips vision calls with explicit capability warning; feature flag on routes every vision-extracted item to confirmation gate with confidence <= 0.5; offline recorded fixtures and prompt-injection checks pass.

### Step 34 (B): AI/LLM OWASP & ATLAS analysis, PASTA workflow and attack trees
Req: FR-T-9, FR-T-11, FR-T-12. Detect AI/LLM components (`ai.component.type`, `ai.prompt_input_untrusted`, RAG/agentic edges) and expand `llm` rule pack + KB mappings for OWASP LLM Top 10 and MITRE ATLAS tags (`FR-T-9`); implement optional `pasta` methodology workflow organizing stages and stage mappings across PASTA Steps 1–7 (`FR-T-12`); implement grounded AND/OR attack tree derivation and `GET /api/v1/threats/{tid}/attack-tree` endpoint (`FR-T-11`) citing threat facts, missing controls, and mitigations without fabricated paths.
Accept: AI/LLM fixtures emit OWASP-LLM and ATLAS-tagged threats; PASTA methodology executes and labels staged analysis without breaking STRIDE default; attack tree endpoint produces deterministic valid trees backed by real threat facts and controls.

### Step 35 (B): KB update dry-run diff and feature-flagged rule learning
Req: FR-K-5, FR-C-14. Implement Admin KB version update endpoint with mandatory dry-run diff preview (`added`, `updated`, `removed` items and mappings, reversible apply, audited, non-admin 403) (`FR-K-5`); add `P-RULE-PROPOSE` prompt, schema validation, and PostgreSQL RLS-enforced `draft_rules` migration for feature-flagged rule learning (`features.rule_learning`, `FR-C-14`) ensuring LLM-proposed YAML rules remain `draft` only, execute positive/negative snippet tests, and activate only after tests pass and a human Admin/Security Lead approves.
Accept: KB dry-run returns exact delta without mutating DB before explicit apply; unapproved or failing draft rules never emit candidate threats; `P-RULE-PROPOSE` injection fixtures and PG RLS tests pass.

### Step 36 (B): Optional Jira, DefectDojo and SonarQube adapters
Req: FR-O-7, FR-X-15. Implement optional HTTP-client integrations strictly inside `backend/src/tmp/adapters/{jira,defectdojo,sonarqube}/` using env-var credential refs and public API contracts (zero direct ORM/pipeline imports per `import-linter` contract #13): Jira issue push and two-way status sync, DefectDojo engagement push/pull, and SonarQube live issue pull into normalized Vulnerability Context findings.
Accept: offline HTTP transport tests verify Jira push + two-way status reconciliation, DefectDojo push/pull, and SonarQube normalized pull; standalone platform runs with zero configured adapters; `lint-imports` contract #13 passes.

### Step F9 (F): Phase 3 UI workflows
Req: FR-D-4, FR-D-5, FR-T-9, FR-T-11, FR-T-12, FR-K-5, FR-C-14. Extend Inputs (`S3`) to accept Visio/Lucidchart uploads and display feature-flagged vision extraction badges & low-confidence gate warnings; add Threat Attack Tree viewer (`S9`), PASTA staged progress view (`S4`/`S6`), Admin KB dry-run diff & Rule Learning draft approval queue (`S14`), and optional Adapters status configuration without breaking standalone workflows.
Accept: Vitest + `axe-core` tests cover loading/empty/error/permission-denied states across all new views; `eslint` and `tsc -b` pass with 0 errors.

### Step 37 (B): Phase 3 Exit — Cloud/AI evaluation, prompt-injection & CI verification
Req: FR-H-1, FR-D-4, FR-D-5, FR-T-9, FR-C-14. Add synthetic cloud + AI/LLM + Visio/Lucidchart evaluation benchmark (`eval/synthetic/cloud_ai_arch/`, `eval/gold/cloud_ai_arch/`), run full prompt-injection suite across `P-DIAGRAM-VISION` and `P-RULE-PROPOSE`, verify `./ci/all`, and document Phase 3 trust boundaries in `docs/security/self-threat-model-phase3.md`.
Accept: cloud/AI benchmark passes all evaluation thresholds (`evidence_validity_rate`, `threat_recall`, `unsupported_absence_rate`); Phase 3 exit checks pass `./ci/all`.

## Phase 4: IT estate

Feature-flagged enterprise IT Estate threat modeling (`features.estate`, `tmp/estate/`, `/api/v1/estate`, `S16`). Application nodes inside an estate stay opaque (`FR-IT-6`) and never import from `tmp.vuln` (`import-linter` contract #9).

### Step 38 (B): Estate project scope, canonical node/edge catalog & opaque app guards
Req: FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7. Add estate domain config/feature gating (`TMP_FEATURE_ESTATE`, `404` when disabled) and project scope schema (`sites`, `networks`, `accounts`, `environment_type`, `crown_jewels`, `data_classes`); define canonical estate node types (`server`, `workstation`, `subnet`, `firewall`, `identity_provider`, `privileged_account`, `cloud_account`, `cluster`, `saas_tenant`, opaque `application_asset`) and edge types (`reachability`, `permission_trust`, `admin_access`, `data_flow`) plus design-vs-observed fact provenance tracking and mandatory no-application-depth disclaimer helpers.
Accept: unit and PG API tests verify `/api/v1/estate/projects` (`404` when flag off), crown-jewel scope validation, estate node/edge normalization, design-vs-observed markers, and opaque-app disclaimer enforcement.

### Step 39 (B): Estate multi-source ingestors & analysis pipeline
Req: FR-IT-2, FR-IT-7, FR-IT-6. Implement offline static ingestors in `tmp.estate.ingestors` for firewall/routing CSV/JSON, AD/Entra identity exports, CMDB/asset inventory CSV, read-only cloud snapshots JSON, flow log summaries, and IaC design files; preserve file/record evidence, flag design-vs-observed conflicts, keep application assets opaque, and wire `/api/v1/estate/projects/{id}/sources` + `/runs` to persist versioned estate graphs under PostgreSQL RLS.
Accept: all 6 ingestor classes extract evidence-backed nodes/edges/facts deterministically; design-vs-observed conflicts and opaque app warnings persist cleanly through PG RLS tests.

### Step 40 (B): Recursive-CTE attack-path engine & ATT&CK ranking
Req: FR-IT-4, FR-IT-8. Implement PostgreSQL recursive-CTE graph traversal across `reachability`, `permission_trust`, `admin_access`, and `data_flow` edges in `tmp.estate.paths`, ranking paths by crown-jewel proximity, privilege gained, hop count, and verified blocking controls, and tagging hops with MITRE ATT&CK Enterprise/Cloud techniques; evaluate recursive SQL vs dedicated graph DB tradeoffs in `DECISIONS.md` and expose `GET /api/v1/estate/projects/{id}/paths`, `/graph`, and `/threats`.
Accept: SQL recursive CTE prevents cycles, enforces tenant/version RLS isolation, ranks high-privilege crown-jewel paths first, and returns grounded ATT&CK + evidence chains per hop.

### Step 41 (B): Estate ATT&CK control coverage map, exports & boundary verification
Req: FR-IT-5, FR-IT-6, FR-IT-8. Implement ATT&CK technique vs. control coverage matrix (`covered`, `partial`, `gap`, `unknown` with `searched[]`) in `tmp.estate.coverage` and ranked-path-first Markdown/JSON/CSV exporters carrying mandatory opaque-application notices; expose `GET /api/v1/estate/projects/{id}/coverage-map` and `POST /api/v1/estate/projects/{id}/exports`.
Accept: unverified controls report `unknown` cleanly with `searched[]`; exports always contain ranked attack paths and opaque-app disclaimers; `lint-imports` contract #9 passes.

### Step F10 (F): IT Estate UI workspace (`S16`)
Req: FR-IT-1..FR-IT-8, S16. Wire feature-flagged `/estate` nav item (hidden when flag off) and `S16` workspace tabs (`Overview`, `Sources`, `Graph`, `Attack paths`, `Coverage map`, `Reports`) using design-system components with design-vs-observed badges, opaque-app notice banner, ranked attack-path explorer, ATT&CK coverage heatmap, and loading/empty/error/permission-denied/disabled states.
Accept: Vitest + `axe-core` tests verify all 6 tabs and RBAC/disabled states with zero serious/critical violations; `eslint` and strict `tsc -b` pass with 0 errors.

### Step 42 (B): Phase 4 Exit — Reference estate evaluation & security review
Req: FR-IT-1..FR-IT-8, FR-H-1. Create reference synthetic enterprise estate (`eval/synthetic/ref_it_estate/`, `eval/gold/ref_it_estate/`), evaluate attack-path recall, crown-jewel ranking accuracy, design-vs-observed detection, and opaque-app disclaimer compliance inside `eval/`, document recursive-CTE vs graph-DB evaluation + Phase 4 trust boundaries in `docs/security/self-threat-model-phase4.md`, and pass `./ci/all`.
Accept: reference estate benchmark meets all precision/recall/ranking/evidence gates (`evidence_validity_rate == 1.0`, zero hallucinated hops); `./ci/all` passes cleanly.

## Phase 5: Hardening
Each step adds strict TDD tests (`failing -> implement -> >=80% coverage -> ./ci/all`), reversible migrations where schema changes occur, and `DECISIONS.md` / `CHANGELOG.md` entries.

### Step 43 (B): Generic OIDC Login Adapter (`FR-A-2`, `FR-A-5`)
- Do: Implement `OidcSettings` configuration, stateless/signed PKCE + `state` + `nonce` challenge store, generic OIDC adapter interface & JWT/ID-token claims verifier (`tmp.core.model.oidc`), `AuthService.authenticate_oidc(...)` linking or JIT-provisioning active tenant users, `GET /api/v1/auth/oidc/config`, `GET /api/v1/auth/oidc/authorize`, and `POST /api/v1/auth/oidc/callback` emitting session/CSRF cookies and immutable `auth.oidc_login` audit logs.
- Accept: Disabled by default (`404`/disabled flag when unconfigured); rejects expired/forged/nonce-mismatched/replayed callbacks and cross-tenant emails; inactive users denied; all new unit + PG RLS integration tests pass (`>=80%` coverage).

### Step 44 (B): Hybrid Design-vs-Code Reconciliation, Drift Alerts & Linked Estate References (`FR-D-8`, `FR-R-7`, `FR-E-4`)
- Do: Implement `tmp.verification.hybrid` reconciling code-derived vs artifact/design-derived model nodes, entry points, and facts on `hybrid` runs to emit `design_vs_code` drift findings and persistent `drift` notifications (`FR-R-7`); implement optional read-only linked IT Estate references (`FR-E-4`) inside `tmp.estate.links` (`POST/GET/DELETE /api/v1/estate/projects/{estate_id}/app-links`) surfacing inherited crown-jewel / exposure posture for linked application projects while respecting all `import-linter` contracts.
- Accept: Code-vs-design differences produce evidence-backed drift findings & notifications; application links surface inherited estate exposure/paths read-only without mutating estate tables and return `404` when `features.estate=false`.

### Step 45 (B): Signed Rule Packs, Version Pinning & Output Template Branding (`FR-K-3`, `FR-O-8`, `FR-A-5`)
- Do: Add HMAC/Ed25519 manifest signature generation & verification to `tmp.core.kb.rules_loader` (`sign_rule_pack_manifest`, `verify_rule_pack_manifest`) plus per-project pinned rule-pack hash/version enforcement (`FR-K-3`); add Admin output template branding settings (`GET/PUT /api/v1/settings/branding`, stored per tenant under RLS) rendered safely into Markdown/DOCX/PDF exports while keeping unconfirmed-model notices and evidence intact (`FR-O-8`).
- Accept: Tampered rule pack manifests fail verification (`ValidationError`) and block execution against mismatched pinned project hashes; branding headers/footers/titles sanitize markup cleanly and appear in MD/DOCX/PDF outputs.

### Step 46 (B): Multi-Tenant Encryption Keys, Envelope KMS & Tenant Ops (`FR-A-6`, `FR-S-2`, `FR-S-4`, `NFR-1`, `NFR-14`)
- Do: Add reversible migration adding `tenant_keys` & branding/OIDC/pinning schema support with strict PostgreSQL `FORCE ROW LEVEL SECURITY`; implement envelope encryption & key rotation (`tmp.core.common.crypto` + `TenantKeyService`) wrapping per-tenant DEKs under configured master KEK, encrypting TOTP/sensitive blobs per tenant key, and exposing Admin key rotation & multi-tenant health/retention-sweep operational endpoints (`POST /api/v1/settings/keys/rotate`, `POST /api/v1/settings/retention/sweep`).
- Accept: Encrypted ciphertext under Tenant A's DEK cannot decrypt under Tenant B's DEK; key rotation re-wraps or advances key version while remaining backward-readable for historical ciphertexts without downtime; RLS passes on every new table.

### Step F11 (F): Phase 5 Hardening UI Controls (`FR-A-2`, `FR-D-8`, `FR-E-4`, `FR-K-3`, `FR-O-8`)
- Do: Wire optional OIDC sign-in button in `LoginScreen` when OIDC is enabled, add Admin Output Branding & Tenant Key Rotation controls in `SettingsScreen`, surface Hybrid Design-vs-Code Drift & Rule Pack Pinning status in Project Overview / Reports, and pass `vitest` + `axe-core` + `eslint` + `tsc -b` + `vite build`.
- Accept: Zero `axe` violations across new/updated UI states (`loading`, `empty`, `error`, `permission-denied`); Viewer/Analyst blocked from Admin branding & key rotation actions.

### Step 47 (B): Phase 5 Exit — Complete Self-Security Checklist, Backup/Restore & Dependency Audit (`NFR-1..14`, `THIRD_PARTY.md`)
- Do: Execute & verify every item of the Self-Security Checklist (platform self-threat-model `docs/security/self-threat-model-phase5.md`, sandbox limits, prompt-injection sweep across all prompts, PII/secret redaction, RLS across every table, `metadata_only` log scrubbing, live PostgreSQL + artifact backup/restore round-trip verification test, `THIRD_PARTY.md` dependency/license reconciliation & audit resolution).
- Accept: All 8 Self-security checklist items verified with automated tests & artifacts, backup/restore script round-trip passes against PostgreSQL `testcontainers`, zero critical/high unresolved vulnerabilities, and `./ci/all` + `pip_audit` pass cleanly.

## Self-security checklist (run at end of Phases 1, 2, 5)
- [ ] Threat model of the platform itself produced with the platform and reviewed.
- [ ] Sandbox verified: no network except allowlist, no repo code execution, resource limits enforced.
- [ ] Injection fixtures pass for every prompt.
- [ ] Redaction verified on fixtures containing secrets and PII.
- [ ] Row-level security tests pass for every table.
- [ ] No source or prompt content in logs when `metadata_only` is set.
- [ ] Dependency and license audit recorded in `THIRD_PARTY.md`.
- [ ] Backups and restore tested.

## Reporting format for each step (builder output)
```
Step: <n> <title>
Requirements covered: <IDs>
Files changed: <list>
Tests added/run: <list and result>
Acceptance checks: <each check: pass/fail>
Decisions logged: <DECISIONS.md entries>
Open questions: <list>
```

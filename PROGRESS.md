# Build Progress Tracker — Threat Modeling Platform

> Authoritative build plan: [docs/spec/11-BUILD-PLAN.md](docs/spec/11-BUILD-PLAN.md).
> Rules: Implement **one step at a time**. Write tests first from acceptance checks. Never start Step `N+1` until Step `N` passes all Definition-of-Done gates.

## Status Summary

- **Completion:** **40 / 40 itemized steps (Phases 0–2b complete) + Phase 3 100% complete (Steps 32–37 & F9)** (Phases 4–5 ready for outline expansion and sequential execution).
- **Remote Repository:** Tracked on `origin/dev` (`https://github.com/meback507/Theat_modeling.git`).
- **Latest Verified Baseline:** **Step 37 (B) & Phase 3 Exit Complete** — `cloud_ai_arch` Cloud/AI/Visio/Lucidchart eval passes all thresholds (`1.0` recall/precision/evidence validity, `0.0` unsupported absence/hallucinations), `P-DIAGRAM-VISION`/`P-RULE-PROPOSE` prompt-injection hardened, `docs/ci/` snippets verified, and `docs/security/self-threat-model-phase3.md` written.

| Phase | Steps | Status | Notes |
|---|---|---|---|
| Phase 0 — Foundation | Step 0..5, F1 | Complete | All Phase 0 Definition-of-Done gates passed (`Steps 0..5, F1`) |
| Phase 1 — App MVP (Codebase) | Step 6..20, F2..F6 | Complete | **20 / 20 steps + Phase 1 Exit verified** (benchmarks, `plain_llm` comparison, Self-security checklist passed) |
| Phase 2 — Artifacts, Diffs, Outputs, CI | Step 21..26, F7 | Complete | **Steps 21–26 (B), F7 (F) & Phase 2 Exit verified** |
| Phase 2b — Vulnerability Context | Step 27..31, F8 | Complete | **Steps 27–31 (B), F8 (F) & Phase 2b Exit verified** (`0.0` wrongly downgraded, `1.0` mapping/dedupe accuracy) |
| Phase 3 — Cloud Pack & Extras | Step 32..37, F9 | Complete | **7 / 7 steps + Phase 3 Exit verified** (Cloud, Visio/Lucidchart, Vision, AI/LLM, PASTA, Attack Trees, KB Diff, Rule Learning, Adapters, `cloud_ai_arch` eval) |
| Phase 4 — IT Estate | Step 38..42, F10 | Complete | **Steps 38–42 (B) & F10 (F) done** — Phase 4 Exit gate passed |
| Phase 5 — Hardening | Step 43..47, F11 | Complete | **Steps 43–47 (B) & F11 (F) done** — Phase 5 Exit gate passed; **100% build plan complete** |

**Current Step:** **Project Complete** — All Phases `0..5`, `F1..F11`, and Phase Exit gates `1 / 2 / 2b / 3 / 4 / 5` complete and verified.

### Remaining Work Effort Estimate (Snapshot `2026-12-02`)

*(Engineering judgment ranges covering `AGENTS.md` DoD gates — TDD tests, >=80% coverage, strict typing, migrations, UI states/E2E, and eval tuning; phases 3–5 carry +-35% outline variance.)*

| Milestone | Remaining Scope | Solo Engineer (Hrs) | AI-Assisted + Review (Hrs) |
|---|---|---:|---:|
| **Phase 0 – Phase 2b (Detailed)** | **0 steps remaining (40/40 + all Exit gates complete)** | 0 | 0 |
| **Phases 3–5 (Outlines)** | Cloud/AI/Adapters, IT Estate, Hardening + pentest | 240 – 370 | 50 – 79 |
| **Grand Total (Remaining Phases 3–5)** | **Remaining expansion & hardening roadmap** | **240 – 370** | **50 – 79** |

### Resume Checklist for Next Session
1. Ensure **Docker Desktop** is running for PostgreSQL `testcontainers` integration tests (`& 'C:\Program Files\Git\bin\bash.exe' ci/all`).
2. Pull latest `origin/dev` (`git pull origin dev`) — HEAD has **Steps 0–47, F1–F11, and Phases 1 / 2 / 2b / 3 / 4 / 5 Exit gates complete**.
3. Run full regression & audit (`& 'C:\Program Files\Git\bin\bash.exe' ci/all`, `pip_audit`, `npm audit`) before release tagging.

---

## Pre-Flight & Cross-Spec Decisions Queue

Items spotted during initial spec study to log in `DECISIONS.md` at the appropriate step:

1. **Repo Location & `docs/spec/` Move (Step 0):** Move the 14 spec files into `docs/spec/` and keep `AGENTS.md` (plus `DECISIONS.md`, `CHANGELOG.md`, `THIRD_PARTY.md`, `PROGRESS.md`) at repo root.
2. **Runtime Strategy on Windows Host (Step 0):** Host has Python 3.14.7, Node v24.21.0, Git 2.53.0, and Docker Desktop 29.9.2 (running for PostgreSQL `testcontainers`). Target Python 3.12+ inside Docker containers for Linux sandbox/Semgrep/WeasyPrint parity (`DEC-0002`).
3. **`tenant_id` & RLS on Join vs Global Tables (Step 1):** Reconcile `03-DATA-MODEL.md` general rule ("all tables have `tenant_id`") with abridged DDL on association tables (`run_inputs`, `threat_targets`, `threat_facts`, `threat_tags`, `controls_applied`, `vuln_control_effectiveness`) vs shared catalog tables (`kb_*`, `rule_packs`, `vuln_exploit_intel`).
4. **`vuln_decisions.action` Constraint (Step 1 / Step 29):** Align `03-DATA-MODEL.md` check constraint with `08-API-SPEC.md` (`downgrade_proposed` before `security_lead` sign-off).
5. **`blocked_llm` Status (Step 7):** Reconcile `02-ARCHITECTURE.md` section 14 (`blocked_llm`) with `03-DATA-MODEL.md` `run_status` enum and `run_stages.status`.
6. **Fact Key Catalog Additions (Step 11 / Step 15):** Add `input.object_id_param`, `output.verbose_errors`, `output.field_filtering`, security headers, and pagination limits from `10-KNOWLEDGE-RULES.md` to `03-DATA-MODEL.md` catalog with extractors/questions.

---

## Master Step Checklist

Legend: `[ ]` Pending · `[~]` In Progress · `[x]` Done · `[!]` Blocked

### Phase 0: Foundation
- [x] **Step 0 (B):** Repository scaffold and tooling (`NFR-12`, `NFR-13`)
- [x] **Step 1 (B):** Database schema, migrations, tenancy (`FR-A-6`, `FR-M-1`, `NFR-14`)
- [x] **Step 2 (B):** Auth, users, roles, audit (`FR-A-1`, `FR-A-3`, `FR-A-5`, `FR-S-3`)
- [x] **Step 3 (B):** LLM gateway (`FR-L-1`..`FR-L-4`, `FR-L-7`, `FR-L-9`)
- [x] **Step 4 (B):** Canonical model service (`FR-M-1`..`FR-M-3`, `FR-M-5`)
- [x] **Step 5 (B):** Evaluation harness skeleton (`FR-H-1`, `FR-H-2`)
- [x] **Step F1 (F):** Design system and application shell (`NFR-9`, `06-UI-DESIGN-SYSTEM.md`)

### Phase 1: Application MVP (Codebase Approach)
- [x] **Step 6 (B):** Projects, inputs, completeness (`FR-P-1`..`FR-P-6`, `FR-P-8`)
- [x] **Step 7 (B):** Orchestrator and workers (`NFR-6`, `FR-L-6`)
- [x] **Step 8 (B):** Acquire and sandbox (`FR-C-1`, `FR-C-2`, `FR-C-4`)
- [x] **Step 9 (B):** Inventory and Python adapters: FastAPI, Flask, Django (`FR-C-3`, `FR-C-5`, `FR-C-8`)
- [x] **Step 10 (B):** Java Spring Boot adapter, generic extraction, OpenAPI (`FR-C-5`, `FR-C-6`)
- [x] **Step 11 (B):** Security facts engine (Semgrep rules) and secret scan (`FR-C-7`, `FR-C-13`)
- [x] **Step 12 (B):** Deployment artifacts and environment profile (`FR-C-9`, `FR-E-1`..`FR-E-3`)
- [x] **Step 13 (B):** Gap fill, coverage report, gap questions (`FR-C-10`..`FR-C-12`, `FR-P-6`)
- [x] **Step 14 (B):** Confirmation gate (`FR-G-1`..`FR-G-5`)
- [x] **Step 15 (B):** Knowledge base, rule engine, candidate generation (`FR-K-1`, `FR-K-2`, `FR-K-4`, `FR-T-1`)
- [x] **Step 16 (B):** Threat reasoning and merge (`FR-T-2`..`FR-T-5`)
- [x] **Step 17 (B):** Verification layer (`FR-V-1`..`FR-V-3`, `FR-V-6`, `FR-V-7`)
- [x] **Step 18 (B):** Risk, controls, 360 coverage (`FR-T-6`, `FR-T-7`, `FR-T-10`)
- [x] **Step 19 (B):** Review lifecycle and requirements (`FR-R-1`, `FR-R-2`, `FR-R-6`)
- [x] **Step 20 (B):** Basic exports and `tmp` CLI (`FR-O-1`, `FR-O-9`, `FR-I-1`)
- [x] **Step F2 (F):** Projects list, wizard, inputs + gap questions (`S2`, `S3`, `S5`)
- [x] **Step F3 (F):** Run detail and confirmation gate + Monaco evidence (`S6`, `S7`)
- [x] **Step F4 (F):** Model graph with React Flow + inspector (`S8`)
- [x] **Step F5 (F):** Threat register + keyboard review + inspector (`S9`)
- [x] **Step F6 (F):** Overview, coverage, reports & exports + P1 Playwright E2E (`S4`, `S10`, `S12`)
- [x] **Phase 1 Exit:** Eval thresholds + baseline beats `plain_llm.py` + Self-security checklist

### Phase 2: Artifacts, Environment, Diffs, Outputs, CI
- [x] **Step 21 (B):** Structured artifact parsers (`FR-D-1`, `FR-D-2`)
- [x] **Step 22 (B):** Document extraction and normalizer (`FR-D-3`, `FR-D-6`, `FR-D-7`)
- [x] **Step 23 (B):** Versions, diff, incremental refresh (`FR-M-4`, `FR-M-7`, `FR-R-4`)
- [x] **Step 24 (B):** Rich outputs (OTM, DFD, PDF/DOCX/MD, SARIF) and test cases (`FR-O-2`..`FR-O-6`, `FR-T-8`)
- [x] **Step 25 (B):** CI mode `tmp diff --fail-on` (`FR-I-2`, `FR-I-3`)
- [x] **Step 26 (B):** Extra verification, rules-only mode, settings, retention, expiry, notifications (`FR-V-4`, `FR-V-5`, `FR-V-8`, `FR-L-8`, `FR-S-1`, `FR-S-2`, `FR-R-3`, `FR-R-5`, `FR-R-8`)
- [x] **Step F7 (F):** Versions/diff, settings, audit, complete reports, banners (`S11`, `S12`, `S14`, `S15`)
- [x] **Phase 2 Exit:** Artifact benchmark + incremental efficiency <= 0.30 + NFR-8 usability + Self-security checklist

### Phase 2b: Vulnerability Context (Separate Module)
- [x] **Step 27 (B):** Importers, normalize, root-cause group (`FR-X-1`..`FR-X-3`, `FR-I-4`)
- [x] **Step 28 (B):** Frozen snapshots and mapping (`FR-X-4`..`FR-X-7`)
- [x] **Step 29 (B):** Assessment engine and downgrade guard (`FR-X-5`, `FR-X-8`..`FR-X-11`)
- [x] **Step 30 (B):** VEX/feedback exports and DB write-isolation verification (`FR-X-12`..`FR-X-14`)
- [x] **Step F8 (F):** Vulnerability Context screens & sign-off flows (`S13a`..`S13c`)
- [x] **Step 31 (B):** Vulnerability Context labeled evaluation — **0 wrongly downgraded** (`FR-H-4`)
- [x] **Phase 2b Exit:** VC evaluation metrics (`wrongly_downgraded == 0`, `mapping >= 0.85`, `dedupe >= 0.90`) & `self-threat-model-phase2b.md`

### Phase 3: Cloud Pack & Extras
- [x] **Step 32 (B):** Cloud rule pack, Visio (`.vsdx`/`.vdx`) & Lucidchart parsers (`FR-D-4`)
- [x] **Step 33 (B):** Feature-flagged vision diagram extraction (`P-DIAGRAM-VISION`, `FR-D-5`)
- [x] **Step 34 (B):** AI/LLM OWASP & ATLAS analysis, PASTA workflow & attack trees (`FR-T-9`, `FR-T-11`, `FR-T-12`)
- [x] **Step 35 (B):** KB update dry-run diff & feature-flagged rule learning (`FR-K-5`, `FR-C-14`)
- [x] **Step 36 (B):** Optional Jira, DefectDojo & SonarQube adapters (`tmp/adapters/`, `FR-O-7`, `FR-X-15`)
- [x] **Step F9 (F):** Phase 3 UI workflows (`S3`, `S9`, `S14` KB diff/rules/adapters, PASTA & attack tree)
- [x] **Step 37 (B):** Phase 3 Exit — Cloud/AI benchmark, prompt injection & CI verification

### Phase 4: IT Estate
- [x] **Step 38 (B):** Estate project scope, canonical node/edge catalog & opaque app guards (`FR-IT-1`, `FR-IT-3`, `FR-IT-6`, `FR-IT-7`)
- [x] **Step 39 (B):** Estate multi-source ingestors & analysis pipeline (`FR-IT-2`, `FR-IT-7`, `FR-IT-6`)
- [x] **Step 40 (B):** Recursive-CTE attack-path engine & ATT&CK ranking (`FR-IT-4`, `FR-IT-8`)
- [x] **Step 41 (B):** Estate ATT&CK control coverage map, exports & boundary verification (`FR-IT-5`, `FR-IT-6`, `FR-IT-8`)
- [x] **Step F10 (F):** IT Estate UI workspace (`S16`)
- [x] **Step 42 (B):** Phase 4 Exit — Reference estate evaluation & security review

### Phase 5: Hardening
- [x] **Step 43 (B):** Generic OIDC login adapter (`FR-A-2`, `FR-A-5`)
- [x] **Step 44 (B):** Hybrid design-vs-code reconciliation, drift alerts & linked estate references (`FR-D-8`, `FR-R-7`, `FR-E-4`)
- [x] **Step 45 (B):** Signed rule packs, version pinning & output template branding (`FR-K-3`, `FR-O-8`)
- [x] **Step 46 (B):** Multi-tenant per-tenant encryption keys & operational sweeps (`FR-A-6`, `FR-S-2`, `NFR-1`)
- [x] **Step F11 (F):** Phase 5 UI hardening controls (OIDC login, branding, key rotation, drift & pinning)
- [x] **Step 47 (B):** Phase 5 Exit — Complete Self-security checklist, backup/restore & dependency audit

---

## Step Completion Log

### Step 47 (B) — Phase 5 Exit: Security Checklist, Backup/Restore & Dependency Audit (`2026-12-07`)
- Upgraded `dompurify` (`3.5.1` override) + lockfile patch updates (`cross-spawn@7.1.2`, `minimatch@11.0.10`), added FastAPI & Caddy HTTP security headers (`nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP), and reconciled `THIRD_PARTY.md` with `0` CVEs in both `pip_audit` and `npm audit`.
- Authored `docs/security/self-threat-model-phase5.{md,json}` (8/8 Self-security checklist items verified) and added `test_phase5_exit_security.py` + `test_phase5_exit_backup_and_rls_pg.py` verifying forced RLS across every tenant table and end-to-end DB (`pg_dump`/`pg_restore`) + artifact store wipe/restore; recorded `DEC-0067`.

### Step F11 (F) — Phase 5 Hardening UI Controls (`2026-12-07`)
- Added OIDC SSO flow (`getOidcConfig`, `beginOidcAuthorize`, `exchangeOidcCallback`) in `LoginScreen.tsx`, Admin `Branding & keys` tab (`Phase5AdminPanels.tsx` + retention dry-run/execute sweep triggers in `SettingsScreen.tsx`), and `HybridDriftAndEstatePanels` + `ReportsBrandingAndPinPanel` (`Phase5ProjectPanels.tsx`) across `ProjectOverviewScreen` & `ReportsExportsScreen`.
- Added `frontend/src/features/phase5/Phase5Hardening.test.tsx`; passed `41/41` Vitest tests (`13/13` files, 0 `axe-core` violations), ESLint 0 errors, strict `tsc -b`, and Vite production bundle; recorded `DEC-0066`.

### Step 46 (B) — Multi-Tenant Per-Tenant Encryption Keys & Operational Sweeps (`2026-12-06`)
- Added `tmp.core.common.crypto` (HKDF-SHA256 KEK + AES-256-GCM DEK wrapping + `TMPK1` versioned per-tenant envelopes), reversible Alembic `0009_tenant_keys` with `FORCE ROW LEVEL SECURITY`, `TenantKeyORM`, and `TenantKeyService` with online key rotation + `AuthService` TOTP integration.
- Added Admin operational endpoints `GET /api/v1/settings/keys`, `POST /api/v1/settings/keys/rotate`, `POST /api/v1/settings/retention/sweep`, and `GET /api/v1/ops/tenant-summary`; recorded `DEC-0065`.

### Step 45 (B) — Signed Rule Packs, Version Pinning & Output Template Branding (`2026-12-06`)
- Added canonical starter rule-pack manifest signing (`hmac-sha256` & `ed25519` helpers) + verification (`sign_rule_pack_manifest`, `verify_rule_pack_manifest`, `assert_rule_pack_pin_matches`), `GET /api/v1/rules/packs/signature`, and project pin enforcement (`GET/PUT /api/v1/projects/{project_id}/rule-pack-pin` + `generate_candidates_for_run`).
- Added Admin-audited tenant report branding (`GET/PUT /api/v1/settings/branding`, `settings.branding.updated` audit log) and wired `ReportBranding` rendering across MD, DOCX, and PDF exports via `OutputsService` while preserving `UNCONFIRMED MODEL` and `not_assessed` safety disclosures; recorded `DEC-0064`.

### Step 44 (B) — Hybrid Reconciliation, Drift Alerts & Linked Estate References (`2026-12-06`)
- Created `tmp.verification.hybrid` and wired design-vs-code drift detection + `"design_vs_code.drift"` notifications into `verification/stage.py` and `GET /api/v1/versions/{vid}/hybrid-drift`.
- Created `tmp.estate.links` and `/api/v1/estate/projects/{eid}/app-links/{app_id}` + `/api/v1/estate/app-links/{app_id}` read-only attack-path inheritance endpoints; recorded `DEC-0063`.

### Step 43 (B) — Generic OIDC Login Adapter (`2026-12-06`)
- Added `OidcSettings` and `tmp.core.model.oidc` (PKCE S256 signed state/nonce challenges, `OidcReplayStore`, `RS256` JWKS + `HS256` ID-token verifier rejecting `alg=none`, `HttpxOidcAdapter`, safe JIT role clamping).
- Added `AuthService.{get_oidc_public_config,begin_oidc_login,authenticate_oidc}` and `/api/v1/auth/oidc/{config,authorize,callback}` issuing `HttpOnly` + CSRF cookies and immutable `auth.oidc_login` audit logs; recorded `DEC-0062`.

### Step 42 (B) — Phase 4 Exit: Reference Estate Evaluation & Security Review (`2026-12-06`)
- Added synthetic reference IT Estate dataset (`eval/synthetic/ref_it_estate/`), gold truth (`eval/gold/ref_it_estate/expected.json`), and offline evaluator `eval/estate_runner.py`.
- Authored `docs/security/self-threat-model-phase4.md` and verified evaluation/adversarial security checks via `backend/tests/unit/test_phase4_exit_estate_eval.py` (`1.0` attack-path recall, ranking, design-vs-observed accuracy, evidence validity, stability); recorded `DEC-0061`.

### Step F10 (F) — IT Estate UI Workspace (`S16`, `2026-12-06`)
- Added `frontend/src/api/estate.ts`, `frontend/src/features/estate/EstateTabs.tsx`, `frontend/src/features/estate/EstateScreen.tsx`, and feature-flagged `/estate` nav gating in `frontend/src/App.tsx`.
- Implemented all 6 S16 tabs (`Overview`, `Sources`, `Graph`, `Attack paths`, `Coverage map`, `Reports`), prominent opaque-app disclaimer, design-vs-observed badges, loading/empty/error/permission-denied/disabled states, and Vitest + `axe-core` tests (`12/12` files / `38/38` tests passed, 0 axe violations); recorded `DEC-0060`.

### Step 41 (B) — Estate ATT&CK Control Coverage Map, Exports & Boundary Verification (`2026-12-06`)
- Created `backend/src/tmp/estate/coverage.py` (`build_estate_attack_coverage_map`) mapping ATT&CK techniques strictly to `covered`/`partial`/`gap`/`unknown` (`searched[]` preserved).
- Created `backend/src/tmp/estate/exports.py` (`render_estate_export`) rendering ranked-path-first `md`/`json`/`csv` exports with `OPAQUE_APP_DISCLAIMER` and CSV formula-injection neutralization.
- Added `EstateService.{get_coverage_map,create_export,download_export}` + `/coverage-map` & `/exports` endpoints, AST boundary verification (`13/13` `import-linter`), and recorded `DEC-0059`.

### Step 40 (B) — Recursive-CTE Estate Attack-Path Engine & ATT&CK Ranking (`2026-12-06`)
- Added `EstateRawPath` and cycle-safe recursive CTE traversal `GraphQueryService.find_estate_attack_paths` in `backend/src/tmp/core/model/graph_queries.py`.
- Created `backend/src/tmp/estate/paths.py` (`score_cte_estate_paths`, `rank_estate_paths_in_memory`, ATT&CK technique tagging, composite ranking, unknown-preserves-risk guarantees).
- Added `EstateService.{list_attack_paths,get_estate_graph,list_estate_threats}` and `GET /api/v1/estate/projects/{project_id}/{paths,graph,threats}` endpoints; recorded `DEC-0058`.

### Step 39 (B) — Estate Multi-Source Ingestors & Pipeline Persistence (`2026-12-05`)
- Added bounded offline ingestors (`tmp.estate.ingestors`, `87%+` coverage) for all 6 sources (`firewall`, `ad_entra`, `cmdb`, `cloud_snapshot`, `flow_log`, and `iac` delegating to `extract_deployment_artifacts`), keeping missing controls explicitly `unknown` with non-empty `searched[]` and locking CMDB apps to `application_asset` (`opaque=True`, `application_depth="none"`).
- Wired `GET/POST /api/v1/estate/projects/{id}/sources` (`@audited` multipart upload into `ArtifactStore`/`inputs`) and `POST /api/v1/estate/projects/{id}/runs` persisting `runs`, `model_versions`, `nodes`, `edges`, and dual `design`/`observed` `facts` under PostgreSQL RLS (`DEC-0057`).

### Step 38 (B) — Estate Scope, Canonical Node/Edge Catalog & Opaque App Guards (`2026-12-05`)
- Added canonical IT Estate taxonomy & guard helpers (`tmp.estate.catalog`, `93%` coverage): all 9 infrastructure node types + `application_asset`, 4 relationship edge types (`reachability`, `permission_trust`, `admin_access`, `data_flow`), `EstateScope` validation (`sites`, `networks`, `accounts`, `environment_type`, `crown_jewels`, `data_classes`), `design`-vs-`observed` conflict detection (`annotate_estate_fact`, `detect_design_vs_observed_conflicts`), and opaque-app depth guards (`OPAQUE_APP_DISCLAIMER`, `FR-IT-6`).
- Added optional `kind` filtering to `ProjectService.list_projects` and wired `EstateService` (`tmp.estate.service`, `93%` coverage) + `@audited` endpoints (`/api/v1/estate/{catalog,projects}`) gated behind `features.estate` (`404` when disabled) and verified under PostgreSQL RLS (`DEC-0056`, `13/13` `import-linter` contracts).

### Step 37 (B) & Phase 3 Exit — Cloud/AI Evaluation, Prompt-Injection & CI Verification (`2026-12-05`)
- Added synthetic Cloud + AI/LLM + Visio/Lucidchart benchmark (`eval/synthetic/cloud_ai_arch/`, `eval/gold/cloud_ai_arch/`) and `eval/cloud_ai_runner.py`, wired into `eval/runner.py` and `eval/smoke.py` (`entry_point_recall=1.0`, `entry_point_precision=1.0`, `auth_fact_accuracy=1.0`, `evidence_validity_rate=1.0`, `unsupported_absence_rate=0.0`, `hallucinated_reference_rate=0.0`, `threat_recall=1.0`, `threat_precision=1.0`, `stability=1.0`, exceeding `plain_llm` baseline).
- Hardened `_safe_block_ref` in `tmp.core.llm.prompts` against `</data>` attribute injection in untrusted filenames/metadata (`P-DIAGRAM-VISION`, `P-RULE-PROPOSE`), finalized `docs/ci/` CI/CD snippets (`FR-I-5`), documented Phase 3 trust boundaries in `docs/security/self-threat-model-phase3.md`, and verified `DEC-0055` + full `./ci/all` + `pip_audit`.

### Step F9 (F) — Phase 3 UI Workflows (`2026-12-03`)
- Added `.vsdx`/`.vdx`/`.lucid`/`.json`/`.csv`/image/PDF diagram support and low-confidence (`<= 0.50`) Confirmation Gate warning banners/badges (`ProjectPrimitives.tsx`, `ProjectInputsScreen.tsx`), plus `OWASP LLM` and `ATLAS` taxonomy options (`NewProjectWizard.tsx`, `SettingsScreen.tsx`).
- Built `AttackTreePanel.tsx` (AND/OR hierarchy, fact/evidence/control chips, retry/empty states, Mermaid toggle) inside `ThreatInspector.tsx`, and `PastaWorkflowPanel.tsx` (7-stage PASTA breakdown) inside `ProjectOverviewScreen.tsx` (`S4`) and `ModelGraphScreen.tsx` (`S8`).
- Added `Phase3AdminPanels.tsx` wiring Admin `KB updates` (dry-run diff/apply/rollback), feature-flagged `Rule learning` (snippet-test gate before approval + 404 disabled state), and `Adapters` (Jira/DefectDojo/SonarQube env-var config) into `SettingsScreen.tsx` (`S14`), verified with `36/36` Vitest + zero-`axe` checks, ESLint, strict `tsc -b`, and Vite build.

### Step 36 (B) — Optional Jira, DefectDojo & SonarQube Adapters (`2026-12-03`)
- Implemented isolated HTTP clients strictly inside `tmp.adapters.{http_base,jira,defectdojo,sonarqube}` (`87%` coverage, `94%` Jira, `85%` SonarQube, `83%` DefectDojo) using env-var credential references, secret/PII redaction, and SARIF v2.1.0 serialization with zero ORM/domain imports (`13/13` `import-linter` contracts).
- Added Admin `GET/PUT /api/v1/settings/adapters` (`422` on inline secrets, non-admin `403`) and `@audited` sync endpoints `POST /api/v1/adapters/{jira/sync,defectdojo/sync,sonarqube/pull}` supporting offline `MockTransport` reconciliation against `ReviewService` and `VulnService` while keeping core workflows standalone (`FR-O-7`, `FR-X-15`, `DEC-0054`).

### Step 35 (B) — KB update dry-run diff & feature-flagged rule learning (`2026-12-03`)
- Added reversible KB version updates (`compute_kb_import_diff`, `apply_kb_import`, `rollback_kb_import`, migration `0008_kb_rev_draft_rules`, `91%` `importer.py` / `90%` `service.py` / `93%` `repositories.py`) exposed via Admin `@audited` routes `POST /api/v1/kb/import` (`dry_run=true` default, non-admin `403`) and `POST /api/v1/kb/import/rollback` (`FR-K-5`).
- Added prompt `P-RULE-PROPOSE` (`job_class="reasoning"`, `allow_tools=false`, passing all prompt-injection fixtures), PG RLS-isolated `draft_rules` with DB invariant `ck_draft_rules_approval_invariant`, `RuleLearningService` (`88%` coverage), feature-flagged `/api/v1/rules/drafts*` routes (`404` when disabled), positive/negative graph test verification, and strict approval gating in `generate_candidates_for_run` (`FR-C-14`, `DEC-0053`).

### Step 34 (B) — AI/LLM OWASP & ATLAS analysis, PASTA workflow & attack trees (`2026-12-03`)
- Added `tmp.ingestion.code.ai_detect` (`detect_ai_components`, `92%` coverage) detecting LLM/RAG/agent frameworks with explicit `unknown` + `searched[]` handling, expanded `owasp_llm` & `atlas` KB catalogs and `AI-002..AI-005` rule packs with `.test.yaml` suites (`FR-T-9`).
- Added `tmp.engine.methodology` (`86%` coverage) for optional 7-stage PASTA workflow organization + additive `PASTA:Stage<N>` tagging (`FR-T-12`), deterministic AND/OR `tmp.engine.attack_tree` (`97%` coverage) with Mermaid export (`FR-T-11`), and read-only endpoints `GET /api/v1/threats/{threat_id}/attack-tree` & `GET /api/v1/versions/{version_id}/pasta` (`DEC-0052`), verified across unit and PostgreSQL integration suites.

### Step 33 (B) — Feature-flagged vision diagram extraction (`2026-12-03`)
- Refactored `documents.py` LLM extraction normalization into shared `apply_extraction_payload` and added `tmp.ingestion.artifacts.vision` (`extract_vision_diagram_blocks`, `run_vision_diagram_extraction`) validating PNG/JPEG/`%PDF-` headers cleanly with zero native image decoding (`DEC-0051`).
- Enforced `features.vision_input` (`TMP_FEATURE_VISION_INPUT`), `P-DIAGRAM-VISION` invocation (`job_class="vision"`, `allow_tools=false`), `<= 0.5` confidence clamping across every node/edge/fact, and mandatory Confirmation Gate routing via `artifact.vision_extracted` proposed facts (`test_FR_D_5_*`, `84%` coverage on `vision.py`).

### Step 32 (B) — Cloud rule pack, Visio (.vsdx/.vdx) & Lucidchart parsers (`2026-12-03`)
- Added `"cloud"` rule pack in `backend/rules/rule.schema.json` and 5 validated YAML rules with `.test.yaml` unknown-handling suites (`CLD-IAM-001`, `CLD-STG-001`, `CLD-NET-001`, `CLD-K8S-001`, `CLD-AUD-001`) using `ATT&CK-Cloud`, `CCM`, `CWE`, `NIST`, and `STRIDE` tags.
- Implemented XXE-safe (`defusedxml`), zip-bomb/path-traversal-bounded Visio (`.vsdx` / `.vdx`) and Lucidchart (JSON / `.lucid` archive / CSV) parsers in `tmp.ingestion.artifacts.{visio,lucidchart,models,stage}` sharing `safe_read_zip_entries` and `finalize_diagram_elements` (`DEC-0050`), verified in unit & PostgreSQL pipeline tests (`83%` module coverage).

### Step 31 (B) & Phase 2b Exit — Vulnerability Context labeled evaluation (`2026-12-02`)
- Added labeled multi-tool Vulnerability Context benchmark suites (`eval/synthetic/{mini_payments,mini_spring_billing}/vc_inputs/`, `eval/gold/*/findings_labels.json`) pairing Semgrep, CodeQL, OWASP ZAP (JSON/XML), Trivy, OWASP Dependency-Check, CycloneDX, SPDX, EPSS, and KEV inputs with frozen OTM snapshots, verified vs. unverified controls, and signed-off downgrade proposals (`DEC-0049`).
- Implemented `eval/vc_runner.py` exercising the real `tmp.vuln` pipeline (`parse_otm_snapshot`, `parse_findings_file`, `assign_root_cause_keys`, `resolve_group_mapping`, `parse_epss_payload`, `parse_kev_payload`, `evaluate_finding_factors`, `compute_deterministic_tier`, `validate_downgrade_proposal`) and integrated it into `eval/runner.py` & `eval/smoke.py`.
- Verified `wrongly_downgraded_exploitable_findings == 0.0`, `vc_mapping_accuracy == 1.0`, `vc_dedupe_accuracy == 1.0` across both benchmarks (including adversarial unverified-control rejection), created `docs/security/self-threat-model-phase2b.md`, and passed full `./ci/all`.

### Step F8 (F) — Vulnerability Context screens & sign-off flows (`2026-12-02`)
- Added typed Vulnerability Context API client (`frontend/src/api/vuln.ts`, `apiRequestBlob` in `api/client.ts`) and `/vuln` workspace route & nav rail integration (`frontend/src/App.tsx`).
- Implemented `VulnerabilityContextScreen.tsx` & `VulnDialogs.tsx` covering `S13a` (context snapshot freeze/select + imports + EPSS/KEV intel upload), `S13b` (deduplicated `raw -> groups` inbox displaying `SeverityBadge` beside `TierBadge`, filters, and OpenVEX/CycloneDX VEX/SARIF/CSV/Management/Feedback exports), and `S13c` (factor breakdown, model-drafted explanation notice, manual remap, verified-control recording, `ProposeDowngradeDialog` restricting selection strictly to verified snapshot controls + expiry, and `SignOffDowngradeDialog` gated to `role === "security_lead"`).
- Rendered `"no-architectural-context"` (with questionnaire) and `"stale-snapshot"` design-system `Banner` warnings plus loading/empty/feature-disabled/RBAC/error states, passing ESLint (`0` errors), `tsc -b`, `vite build`, and all `32` Vitest + zero-`axe` checks.

### Step 30 (B) — VEX/feedback exports and DB write-isolation verification (`2026-12-02`)
- Implemented schema-validated exporters (`tmp.vuln.exports`) for OpenVEX v0.2.0 (`vex_openvex`), CycloneDX 1.5 JSON VEX (`vex_cyclonedx`), CSV (formula-injection safe), JSON, SARIF 2.1.0 (with `properties.tmp` context metadata), Markdown management reports (`report`), and JSON model feedback reports (`feedback` listing confirmed exploits and modeled threats with zero scanner coverage), wired via `POST /api/v1/vuln/exports` returning downloadable attachments (`FR-X-12`, `FR-X-13`, `08-API-SPEC.md` §9).
- Enforced `FR-X-14` write isolation at the PostgreSQL layer via reversible migration `0002_vuln_isolated_role.py` (`0002_vuln_role`) creating least-privilege role `tmp_vuln_runtime` (`SELECT`-only on canonical model tables, write access strictly on `vuln_*`) and binding `VulnService._tenant_session` to `tmp_vuln_runtime` (`DEC-0048`). Verified AST import boundaries, OpenVEX/CycloneDX schema compliance, real PostgreSQL `InsufficientPrivilege` enforcement, `93%` coverage on `exports.py`, `13/13` `import-linter` contracts, and `./ci/all`.

### Step 29 (B) — Assessment engine and downgrade guard (`2026-12-02`)
- Implemented FIRST EPSS and CISA KEV exploit intelligence ingestion (`tmp.vuln.intel`, `PUT /api/v1/vuln/intel/{kind}`) and per-attack-class control effectiveness persistence (`GET/PUT /api/v1/vuln/snapshots/{id}/controls`, requiring non-empty evidence whenever `verified=true`) (`FR-X-5`, `FR-X-11`, `08-API-SPEC.md` §9).
- Implemented deterministic prioritization (`tmp.vuln.assessor`) evaluating reachability, exposure, authentication, affected data, verified controls per attack class, EPSS/KEV exploitation, and frozen linked modeled threats (`act_now | fix_soon | track | deprioritized` preserving `original_severity` beside the tier and `"No architectural context. Ranking uses exploit data only."` labeling on `source="none"`), plus `backend/prompts/P-VULN-EXPLAIN/` incapable of altering tiers (`FR-X-7`, `FR-X-8`, `FR-X-10`).
- Implemented the Downgrade Guard & Sign-Off workflow (`tmp.vuln.guard`, `tmp.vuln.service`, `POST /vuln/assessments/{aid}/decisions`, `POST /vuln/decisions/{did}/sign-off`) blocking unverified, wrong-attack-class, expiring-less, or non-`security_lead` high/critical downgrades while triggering automatic `re_review_required` flags and deterministic tier restoration upon snapshot, control, or mapping changes (`FR-X-9`, `DEC-0047`). Verified across `test_FR_X_5_8_to_11_*` (`85%` `assessor.py`, `83%` `guard.py`, `88%` `intel.py`, `88%` `routers/vuln.py`, `86%` `service.py`), prompt injection suite (`P-VULN-EXPLAIN`), `mypy`, `13/13` `import-linter` contracts, and `./ci/all`.

### Step 28 (B) — Frozen snapshots and mapping (`2026-12-02`)
- Added read-only model snapshot serializer `read_model_version_snapshot` (`tmp.core.model.snapshots`) exporting canonical nodes, edges, facts, evidence refs, threats, and applied controls into frozen Open Threat Model (OTM) documents with deterministic SHA-256 `content_hash`, alongside `parse_otm_snapshot` and `build_none_snapshot` (`tmp.vuln.snapshots`, `FR-X-4`, `FR-X-5`, `DEC-0046`).
- Implemented deterministic + validated LLM fallback mapping (`tmp.vuln.mapper`, `backend/prompts/P-VULN-MAP/`) scoring URL/HTTP paths, IaC resources, PURL/packages, and source file paths exclusively against `vuln_snapshots.otm`, keeping unmapped findings visible and exposing `POST/GET /api/v1/vuln/snapshots` and `POST /api/v1/vuln/findings/{group_id}/mapping` (`tmp.vuln.service`, `api/routers/vuln.py`, `FR-X-6`, `FR-X-7`).
- Verified Step 28 across `test_FR_X_4_to_7_vuln_snapshots_and_mapping.py`, PostgreSQL RLS `test_FR_X_4_to_7_vuln_snapshots_mapping_pipeline.py` (confirming canonical model mutation never alters frozen snapshots), `test_phase1_exit_security.py` prompt injection suite (`P-VULN-MAP`), `mypy --strict`, `13/13` `import-linter` contracts, and `84%` coverage across Step 28 modules.

### Step 27 (B) — Importers, normalize, root-cause group (`2026-12-02`)
- Implemented `tmp.vuln.models`, `tmp.vuln.parsers` (XXE-safe `defusedxml`, size-capped, secret/PII-redacted parsers for SARIF 2.x, CycloneDX JSON/XML, SPDX JSON, Trivy JSON, OWASP Dependency-Check JSON, and OWASP ZAP JSON/XML), and `tmp.vuln.dedupe` (deterministic SHA-256 fingerprints and cross-tool root-cause grouping across SCA CVEs, SAST `±3`-line hits, DAST URLs, and IaC resources).
- Extended `tmp.vuln.repositories`, added `VulnService` (`tmp.vuln.service`), feature-flagged `/api/v1/vuln/{imports,findings}` routes (`api/routers/vuln.py`, `api/schemas/vuln.py`) gated on `features.vuln_context` / `TMP_FEATURE_VULN_CONTEXT`, and added `tmp findings import [--snapshot S] FILE...` (`tmp.cli.{client,main}`, `FR-I-4`, `DEC-0045`).
- Verified across Step 27 unit (`test_FR_X_1_to_3_I_4_vuln_importers.py`) and PostgreSQL RLS integration (`test_FR_X_1_to_3_I_4_vuln_import_pipeline.py`) tests (`7` passed, `85%` coverage across `tmp.vuln` + `routers/vuln`, `13/13` `import-linter` contracts kept, `mypy` `0` errors) and full `./ci/all`.

### Phase 2 Exit — Artifact Benchmark, Incremental Efficiency, NFR-8 Usability & Self-Security Checklist (`2026-12-02`)
- Created artifact-only synthetic architecture benchmark (`eval/synthetic/mini_payments_artifacts/` + `eval/gold/mini_payments_artifacts/`), extended `eval/runner.py` & `eval/smoke.py` (`DEFAULT_BENCHMARKS`), and proved artifact-pack metrics pass all `12-TEST-EVAL.md` thresholds (`entry_point_recall: 1.0`, `threat_recall: 1.0`, `evidence_validity_rate: 1.0`, `stability: 1.0`, `beats_baseline: true`, `violations: []`).
- Added `compute_rules_only_capabilities` guard in `tmp.ingestion.artifacts.stage.execute_extract_documents_stage` (`DEC-0044`) so Approach 2 (`artifact`) pipelines execute deterministically in rules-only deployments while surfacing explicit capability warnings.
- Verified PostgreSQL Phase 2 Exit suite (`tests/integration/test_phase2_exit_eval_and_usability.py`), incremental refresh efficiency `<= 0.30` with preserved review states, `NFR-8` baseline creation well under 15 minutes, draw.io XXE rejection, `CI_CLIENT` `403` isolation, formula-safe CSV audit export, `docs/security/self-threat-model-phase2.md`, `pip_audit` (`0` CVEs), `npm audit --omit=dev` (`0` CVEs), and full `./ci/all` (`200` backend tests, `89.48%` coverage; `30` Vitest tests; `vite build`).

### Step F7 (F) — Phase 2 screens (`2026-12-02`)
- Implemented `S11` Versions & Diff (`VersionsDiffScreen.tsx`, `api/runs.ts`, `/projects/:id/versions`) with version dropdown comparisons, side-by-side Model/Threat delta panels, `[Set as baseline]` incremental run trigger, and JSON diff download (`FR-M-4`, `FR-R-4`).
- Implemented `S14` Settings (`SettingsScreen.tsx`, `api/settings.ts`, `/settings`) with Admin RBAC, tabbed `LLM` / `Frameworks` / `Risk` / `Retention` / `Users and roles` / `General` forms, masked credential env refs, live `[Test connection]`, and explicit rules-only capabilities banner (`FR-S-1`, `FR-L-8`).
- Implemented `S15` Immutable Audit Log (`AuditLogScreen.tsx`, `/audit`) with `admin`/`security_lead` RBAC, action/actor/target/date filters, cursor pagination, and formula-safe `[Export CSV]` (`FR-A-5`), widened `S12` Reports & Exports to all 11 formats + `include_test_cases`, added rules-only & budget banners (`RunDetailScreen`, `ReportsExportsScreen`), and verified zero `axe` violations across `30` Vitest tests (`eslint`, `tsc -b`, `vite build`).

### Step 26 (B) — Extra verification, rules-only mode, settings, retention, expiry, notifications (`2026-12-02`)
- Added `tmp.verification.checks` implementing cross-source conflict detection (`detect_cross_source_conflicts`, `FR-V-4`), logical fact contradiction detection (`detect_fact_contradictions`, `FR-V-8`), and alternate-seed stability verification (`sample_threat_stability` + `evaluate_stability_verdicts`, `FR-V-5`) integrated cleanly into `verification/stage.py`.
- Added `tmp.core.common.capabilities.compute_rules_only_capabilities` (`FR-L-8`), admin settings management (`tmp.core.model.platform_settings`, `GET/PUT /settings/{llm,frameworks,retention}`, `POST /settings/llm/test`), automated data retention sweeps (`FR-S-2`), and filtered/paginated/CSV-safe immutable audit queries (`GET /audit`, `FR-A-5`).
- Added reversible migration `0007_step26_suppressions_notifications.py` (`0007_suppressions_notifs`) with RLS policies on `suppression_candidates` (`FR-R-3`) and `notifications` (`FR-R-8`), threat rejection suppression tracking & re-run annotation, risk-acceptance expiry sweeps spawning owner review `RequirementORM` tasks (`FR-R-5`), and HMAC-SHA256 signed summary-only webhook dispatchers (`DEC-0043`).

### Step 25 (B) — CI mode (`2026-12-01`)
- Implemented `tmp diff --base A --head B [--fail-on severity] [--no-fail-on-reopened] [--out FILE]` (`tmp.cli.main`, `tmp.cli.client`) evaluating new and reopened active unmitigated threats against `residual_risk or risk_level`, returning exit code `2` when blocking threats appear (`FR-I-2`, `08-API-SPEC.md` §12), and `0` cleanly when threats are below threshold or mitigated/rejected/risk-accepted.
- Extended `DiffThreatSnapshot` / `load_model_diff_input` with `residual_risk`, added `AutomationPrincipal` granting `Role.CI_CLIENT` Bearer tokens strict least-privilege automation rights (`POST /inputs`, `POST /runs`, `POST /exports` + read/diff while denying gate/review/admin routes with `403`), added CI snippets (`docs/ci/{README.md,github-actions.yml,gitlab-ci.yml,Jenkinsfile}`), and verified via unit/integration tests (`83.68%` `tmp.cli` coverage, `DEC-0042`) and `./ci/all`.

### Step 24 (B) — Rich outputs and test cases (`2026-12-01`)
- Implemented OTM 0.2.0 export (`tmp.outputs.otm`) preserving model/evidence/fact/threat provenance inside `attributes.tmp`, updated `otm_parser.py` asset provenance parsing, and implemented DFD exporters (`tmp.outputs.dfd`: Mermaid `flowchart LR` with nested trust boundaries, standalone script-free SVG vector diagrams, and draw.io `mxfile` XML), verified via lossless parser round-trips with zero unresolved elements (`FR-O-2`, `FR-O-3`).
- Implemented SARIF 2.1.0 (`tmp.outputs.sarif`) with physical locations, severity levels, suppressions, and `FR-O-9` provenance under `runs[0].properties.tmp`, plus standalone PDF 1.4, OOXML `.docx`, and Markdown reports (`tmp.outputs.reports`, `backend/prompts/P-REPORT-SUMMARY/`) stating `UNCONFIRMED MODEL` labels, 9-layer coverage with explicit `"not assessed"` layers, model assumptions, and per-threat evidence extractable via Step 22 parsers (`FR-O-4`, `FR-O-5`, `DEC-0041`).
- Implemented deterministic + `P-REQ-TESTS` requirements/test-case generation (`tmp.outputs.req_tests`, `backend/prompts/P-REQ-TESTS/`) constraining `standard_ref` to DB `KBItemORM` mitigation catalogs, wired generation after worker `scoring`, added reversible migration `0006_exports_tests_format` supporting grouped test-case ZIP export (`authorization/`, `injection/`, `config/`, `zap_context/`, `semgrep_rule/` + `manifest.json`), extended `test_phase1_exit_security.py` prompt-injection checks across both new prompts, and verified via Step 24 unit/integration tests (`87.51%` `tmp.outputs` coverage) and `./ci/all`.

### Step 23 (B) — Versions, diff, and incremental refresh (`2026-12-01`)
- Implemented pure stable-key/hash diff engine (`tmp.core.model.diff`: nodes, edges, normalized facts, threat new/changed/resolved/reopened/unchanged lifecycle, and dirty-node scope propagation across nodes, touching edges, and subject facts) exposed via `GET /api/v1/versions/{version_a}/diff/{version_b}` (`VersionDiffResponse`) with strict tenant isolation (`404`) and project validation (`422`).
- Implemented same-project baseline auto-selection in `RunService.start_run` (unless `full_reanalysis=true`), baseline threat/evidence/target/fact/tag/control/risk carry-forward in `tmp.engine.incremental.prepare_incremental_refresh`, and slicer/stage LLM bypass (`focus_node_keys`, `carried_threat_keys`) across `threat_gen`, `verifying`, and `scoring` while preserving deterministic residual-risk scoring.
- Verified via unit tests (`test_FR_M_4_M_7_R_4_diff_and_incremental.py`), PostgreSQL integration tests (`test_FR_M_4_M_7_R_4_versions_diff_and_incremental_pipeline.py` — proving unchanged `svc-alpha` never hits LLM, token savings, `GET /versions/{a}/diff/{b}`, reopened mitigated Beta threat, edge/fact carry-forward), `89.77%` combined coverage (`DEC-0040`), and `./ci/all`.

### Step 22 (B) — Document extraction and normalizer (`2026-11-30`)
- Implemented `.md`, `.txt`, `.docx` (guarded ZIP + `defusedxml`), and `.pdf` (`FlateDecode`/uncompressed `BT..ET` text extraction) bounded passage chunking and schema-constrained `P-DOC-EXTRACT` extraction (`tmp.ingestion.artifacts.documents`, `backend/prompts/P-DOC-EXTRACT/`) enforcing secret/PII redaction, `<= 0.8` confidence capping, and mandatory passage evidence IDs (`FR-D-3`).
- Implemented normalizer proposals (`tmp.ingestion.artifacts.normalizer`) proposing missing trust boundaries (`internet`, `app-zone`, `data-zone`) and unannotated flow attributes (`flow.protocol`, `flow.authn`, `data.classes`) as proposed facts registered in `AssumptionORM`, paired with the Minimum Viable Model check (`components`, `actors`, `flows`, real evidence-backed `data_classes`) generating deduplicated `GapQuestionORM` rows (`FR-D-6`, `FR-D-7`, `DEC-0039`).
- Wired `execute_extract_documents_stage` and `execute_normalize_model_stage` (`tmp.ingestion.artifacts.stage`) into `tmp.workers.tasks._make_worker_stage_handler` (delivering end-to-end `AWAITING_GATE` Approach 2 execution), extended `test_phase1_exit_security.py` prompt-injection coverage across `P-DOC-EXTRACT`, and verified via `test_FR_D_3_D_6_D_7_documents_and_normalizer.py`, `test_FR_D_3_D_6_D_7_artifact_pipeline.py`, and full `./ci/all`.

### Step 21 (B) — Structured artifact parsers (`2026-11-29`)
- Implemented deterministic parsers under `backend/src/tmp/ingestion/artifacts/` for draw.io XML (`drawio.py`, XXE-safe via `defusedxml==0.7.1` recorded in `THIRD_PARTY.md` with bounded deflate decoding), Mermaid flowcharts/sequences (`mermaid.py`), PlantUML classic/C4 (`plantuml.py`), Structurizr DSL (`structurizr.py`), Open Threat Model YAML/JSON (`otm_parser.py` preserving `attributes.tmp`), and OpenAPI 3.x + GraphQL SDL (`openapi_graphql.py` reusing shared `map_openapi_scheme` with `oidc` support and extracting `data_asset` schemas + sensitive field classes).
- Enforced strict zero-guess handling (`AGENTS.md` Rule 2, `DEC-0038`): unknown diagram shapes, stereotypes, Structurizr constructs, and OTM types produce explicit `UnresolvedArtifactShape` records, `artifact.unresolved_shape` placeholder nodes, and `FactStatus.UNKNOWN` `artifact.element_kind` facts with `searched[]` (surfaced into `GateItemORM`), while every diagram element cites `evidence.kind="diagram"` (`ref="<filename>#<element_id>"`) and every OpenAPI/GraphQL item cites `evidence.kind="document"` (`spec_path`).
- Wired `execute_parse_artifacts_stage` and idempotent `persist_artifact_parse_results` (`stage.py`) into `tmp.workers.tasks._make_worker_stage_handler`, verified via `tests/unit/test_FR_D_1_D_2_structured_artifact_parsers.py` (`11` unit tests) and `tests/integration/test_FR_D_1_D_2_artifact_stage_pipeline.py` (PostgreSQL RLS integration test, `85.28%` `ingestion/artifacts` coverage) plus full `./ci/all` and `pip-audit`.

### Phase 1 Exit — Evaluation Thresholds, `plain_llm` Baseline Comparison & Self-Security Checklist (`2026-11-28`)
- Hardened redaction & logging via shared `tmp.core.common.redaction`, secret/PII-scrubbing `JsonFormatter(metadata_only=True)` in `tmp.core.common.logging`, `<data>` tag neutralization for template variables in `tmp.core.llm.prompts`, and secret/PII sanitization across JSON/CSV/Markdown exports in `tmp.outputs.exporters` (`DEC-0036`).
- Fixed end-to-end rule triggering (`input.object_id_param` canonical persistence in `assembler.py`, `*_id` handler argument matching in `FastAPIAdapter`, deployment/env fact inheritance in `evaluator.py`, quote-safe Java SQL sink matching in `backend/rules/semgrep/sinks.yaml`, `DEC-0037`).
- Added Java Spring Boot benchmark (`eval/synthetic/mini_spring_billing` + `eval/gold/mini_spring_billing`), extended `eval/runner.py` and `eval/smoke.py`, calibrated `eval/baselines/plain_llm.py`, and executed full 11-stage PostgreSQL evaluation proving all `12-TEST-EVAL.md` thresholds pass cleanly and beat `plain_llm.py` on `evidence_validity_rate`, `stability`, and `threat_precision`.
- Produced and reviewed the platform's own self-threat model (`docs/security/self-threat-model-phase1.{json,md}`), added grant-preserving PostgreSQL `deploy/scripts/{backup.sh,restore.sh}` verified in `testcontainers`, verified all 7 prompts × all 6 prompt-injection fixtures, dynamic per-table RLS isolation, role matrix enforcement, executable build-file isolation, and `THIRD_PARTY.md` dependency audit via `test_phase1_exit_security.py`, `test_phase1_exit_eval_and_rls.py`, `./ci/all`, `pip-audit`, and `npm audit`.

### Step F6 (F) — Overview, coverage, reports & exports + P1 Playwright E2E (`2026-11-28`)
- Implemented `frontend/src/api/outputs.ts` (`getVersionCoverage`, `createVersionExport`, `getExportStatus`) and extended `frontend/src/api/threats.ts` (`listProjectRequirements`, `patchProjectRequirement`) matching `08-API-SPEC.md` §§6–7.
- Implemented `ProjectOverviewScreen` (`S4` 360 completeness summary, active gate/review metrics, top threats, editable security requirements tracker, `unconfirmed-model` banner), `CoverageMatrixScreen` (`S10` 9-layer hatched completeness matrix & interactive 5×5 likelihood × impact risk grid linking to `/projects/:id/threats?risk=...`), and `ReportsExportsScreen` (`S12` CSV/JSON/MD export jobs, polling to download URL, unconfirmed-model disclaimer, RBAC `viewer` lock) wired into `App.tsx`.
- Resolved live-Chromium `axe-core` audit findings across `design/index.css` (`.tmp-hover-accent`/`.tmp-hover-danger` `color-mix` hover states preserving >= 4.5:1 button contrast), `Controls.tsx`, and `Shell.tsx` (`label-content-name-mismatch` on `TopBar` command palette trigger + `<PageHeader>`/`<Tabs>` containment inside `<main>`).
- Authored and ran full-slice Playwright E2E `frontend/e2e/phase1_slice.spec.ts` (`login -> create project -> blocked wizard -> add repo -> gap question -> start run -> confirmation gate -> model graph -> threat review -> 360 coverage -> markdown export` + real-Chromium `axe-core` `0` violations against both `vite dev` and built `vite preview`).
- Verified via `OverviewCoverageExportsFlow.test.tsx` (`26` Vitest tests across F1..F6), Playwright Chromium E2E (`3` specs passing), `eslint`, `tsc -b --noEmit`, `vite build` (zero CDN URLs), and full `./ci/all` + `pip-audit`.

### Step F5 (F) — Threat register + keyboard review + inspector (`2026-11-28`)
- Implemented `frontend/src/api/threats.ts` matching `08-API-SPEC.md` §6 (`listVersionThreats` with bracketed filters, `getThreatDetail`, `patchThreat`, `acceptThreatRisk`, `postThreatComment`, `bulkUpdateThreats`, `createProjectRequirement`).
- Extended virtualized `DataTable` (`frontend/src/components/data/DataTable.tsx`) with selection change callbacks, bulk toolbar slot, and `j`/`k`/`a`/`r`/`u` keyboard review hooks.
- Implemented `ThreatInspector` (controls/standard refs, residual risk, risk override with required rationale, `security_lead` Risk Acceptance with expiry date, requirements + test cases, `@mention` comments, `EvidenceViewer`) and `ThreatRegisterScreen` (`S9` with filters, formula-safe CSV export of current view, bulk state updates, `unconfirmed-model` banner, RBAC notices, and loading/empty/error/permission-denied states) wired into `/projects/:id/threats`.
- Verified via `ThreatRegisterFlow.test.tsx` (`22` Vitest tests passing across F1..F5 + `axe-core` checks passing), `eslint`, `tsc -b --noEmit`, `vite build`, and full `./ci/all` + `pip-audit`.

### Step F4 (F) — Model graph with React Flow + inspector (`2026-11-28`)
- Extended `frontend/src/api/runs.ts` with `getVersionSummary`, `getVersionGraph` (`layer`, `min_confidence`, `include_unconfirmed`), and `getVersionNodeDetail`.
- Added `@xyflow/react@13.0.3` (`MIT`) and `elkjs@0.12.2` (`EPL-2.0` elected under dual license, `DEC-0035`) in `THIRD_PARTY.md`, bundled locally via `elk.bundled.js` (`elkLayout.ts`) with trust-boundary container groups, token-styled entity nodes, `ProvenanceGlyph` indicators, and dashed edges for unconfirmed assumptions (`ModelGraphCanvas.tsx`).
- Implemented `NodeInspector` (node metadata, facts with `UnknownPattern` `searched[]`, inline `PATCH /facts/{fid}`, evidence chips + `EvidenceViewer`, and linked threat navigation) and `ModelGraphScreen` (`S8`: layer/confidence/unconfirmed filters, minimap, accessible `[Graph view] / [Table view]`, `unconfirmed-model` banner, loading/empty/error/permission-denied states) wired into `App.tsx`.
- Verified via `ModelGraphFlow.test.tsx` (`19` Vitest tests passing across F1..F4 + `axe-core` checks passing), `eslint`, `tsc -b --noEmit`, `vite build`, `npm audit` (`0` vulnerabilities), and full `./ci/all` + `pip-audit`.

### Step F3 (F) — Run detail and confirmation gate + Monaco evidence (`2026-11-28`)
- Added typed run orchestration, version, fact, and confirmation gate API client (`frontend/src/api/runs.ts`), including live SSE subscription (`subscribeRunEvents`).
- Added `monaco-editor@0.58.0` (`THIRD_PARTY.md`), mounted directly with local WebWorker bundling and zero CDN requests (`DEC-0034`) in `MonacoPane.tsx` + `EvidenceViewer.tsx` (line range highlighting + line-numbered fallback for `jsdom`).
- Implemented `RunDetailScreen` (`S6`) and `ConfirmationGateScreen` (`S7`: 3-pane queue/facts/evidence layout, `j`/`k`/`a`/`r`/`u`/`e` keyboard review, `[Confirm]`/`[Edit]`/`[Reject]`/`[Unknown]`, `[Bulk confirm high confidence]` + `[Undo bulk confirm]`, and `[Skip gate]` unconfirmed-model confirmation dialog), wired into `App.tsx`.
- Verified via `RunsAndGateFlow.test.tsx` (`16` Vitest tests passing across F1..F3 + `axe-core` checks passing), `eslint`, `tsc -b --noEmit`, `vite build`, `npm audit` (`0` vulnerabilities), and full `./ci/all` + `pip-audit`.

### Step F2 (F) — Projects list, wizard, inputs + gap questions (`2026-11-28`)
- Extracted shared CSRF/multipart-capable HTTP helper (`frontend/src/api/client.ts`) and implemented typed API bindings for `/api/v1/projects/*` (`frontend/src/api/projects.ts`).
- Implemented design-system project components (`WizardStepper`, `RepoSourceForm`, `FileDropzone`, `CompletenessPanel` with 9-layer hatched `"Not assessed"` state, and `GapQuestionForm` locking human-sourced answers with `ProvenanceGlyph`) with zero inline hex/pixel styles.
- Implemented screens `ProjectsListScreen` (`S2`), 5-step `NewProjectWizard` (`S3`, blocking Continue when `missing_mandatory` is non-empty, `FR-P-2`, `DEC-0033`), and `ProjectInputsScreen` (`S5`) with full loading, empty, error, and permission-denied states, wired into `App.tsx`.
- Verified via `ProjectsFlow.test.tsx` (`12` Vitest tests passing across S2/S3/S5/F1 + `axe-core` checks passing), `eslint` (`0` errors), `tsc -b --noEmit`, `vite build`, and full `./ci/all` + `pip-audit` (`144` backend tests passed in `162.22s`, `89.34%` total backend coverage, `13 kept, 0 broken` `lint-imports`, `eval/smoke.py` passed, `0` vulnerabilities).

### Step 20 (B) — Basic exports and CLI (`2026-11-28`)
- Added tenant-isolated `exports` table via reversible Alembic migration `0005_exports.py` (`tenant_id`, RLS `tenant_isolation`, `Idempotency-Key` uniqueness, `03-DATA-MODEL.md`, `DEC-0032`) and `ExportORM`.
- Implemented CSV/JSON/Markdown exporters (`tmp/outputs/exporters.py`) embedding `model_version`, `run_id`, completeness score, confidence summary, and explicit `unconfirmed_model` banners while preventing spreadsheet formula injection; implemented `OutputsService` and `08-API-SPEC.md` §7 routes (`/versions/{vid}/exports`, `/exports/{eid}`, audited `/exports/{eid}/download`).
- Implemented pure HTTP `tmp` CLI (`tmp/cli/client.py`, `tmp/cli/main.py`) supporting `login`, `project create`, `input add`, `run start [--wait]`, `run wait`, and `export` with zero server imports.
- Verified via unit (`test_FR_O_1_O_9_I_1_exports_and_cli.py`) and end-to-end PostgreSQL + ASGI test server (`test_FR_O_1_O_9_I_1_exports_and_cli_e2e.py`) tests; full `./ci/all` + `pip-audit` passed (`144 passed in 158.83s`, `89.34%` backend coverage with `exporters.py` 95%, `outputs/service.py` 82%, `routers/exports.py` 100%, `schemas/outputs.py` 100%, `cli/main.py` 86%; `7` Vitest passed; `eval/smoke.py` passed; `0` vulnerabilities).

### Step 19 (B) — Review lifecycle and requirements (`2026-11-28`)
- Implemented threat review transition state machine and `@mention` extraction (`tmp/review/state_machine.py`) enforcing valid transitions (`ConflictError` on illegal jumps), required reasons on `rejected`/`risk_accepted`, and `Role.SECURITY_LEAD` RBAC + valid non-past `expires_on` on `risk_accepted`.
- Implemented `ReviewService` (`tmp/review/service.py`, `DEC-0031`), review API schemas (`tmp/api/schemas/review.py`), and all `08-API-SPEC.md` §6 endpoints (`tmp/api/routers/threats.py`) wrapped in `@audited` (`FR-A-5`): `/versions/{vid}/threats`, `/threats/{tid}`, `/threats/{tid}/risk-accept`, `/threats/{tid}/comments`, `/threats/bulk`, `/projects/{pid}/requirements`, and `/threats/{tid}/tests`.
- Verified via unit (`test_FR_R_1_R_2_R_6_review_state_machine.py`) and PostgreSQL integration (`test_FR_R_1_R_2_R_6_threats_api_and_requirements.py`) tests; full `./ci/all` + `pip-audit` passed (`141 passed in 150.89s`, `89.47%` backend coverage with `routers/threats.py` 100%, `schemas/review.py` 100%, `state_machine.py` 94%, `review/service.py` 86%; `7` Vitest passed; `eval/smoke.py` passed; `0` vulnerabilities).

### Step 18 (B) — Risk, controls, 360 coverage (`2026-11-28`)
- Authored `backend/prompts/P-RISK-FACTORS/{meta.yaml,schema.json,v1.md}` (`09-LLM-PROMPTS.md`) proposing bounded `1..5` likelihood/impact factor values without letting LLM compute final scores.
- Implemented deterministic risk scoring (`qualitative_matrix`, `dread`, `cvss_like`), `RiskService` for tenant risk settings (`GET/PUT /api/v1/settings/risk` restricted to `Role.ADMIN`) and audited `override_threat_risk` enforcing required reasons (`tmp/core/model/risk.py`, `api/routers/settings.py`, `DEC-0030`).
- Implemented `mitigations` KB catalog seeding & standard mappings, verified control presence evaluation and residual risk calculation (`tmp/engine/controls.py`), 9-layer 360 coverage matrix marking zero-evidence layers `not_assessed` (`hatched: true`, `tmp/engine/coverage360.py`, `GET /api/v1/versions/{version_id}/coverage`), and `execute_scoring_stage` (`tmp/engine/scoring.py`, `workers/tasks.py`).
- Verified via unit (`test_FR_T_6_T_7_T_10_risk_controls_coverage.py`) and PostgreSQL integration (`test_FR_T_6_T_7_T_10_risk_controls_coverage_pipeline.py`) tests; full `./ci/all` + `pip-audit` passed (`137 passed in 146.35s`, `89.37%` backend coverage with `risk.py` 89%, `controls.py` 89%, `coverage360.py` 100%, `scoring.py` 86%, `settings.py` 100%, `versions.py` 98%; `7` Vitest passed; `eval/smoke.py` passed; `0` vulnerabilities).

### Step 17 (B) — Verification layer (`2026-11-28`)
- Implemented standalone evidence existence and line/element resolver (`tmp/verification/evidence_checker.py`, `DEC-0029`) validating workspace files, ZIP/IaC/diagram/document `ArtifactStore` inputs, diagram identifiers, and answers without importing `tmp.ingestion`.
- Implemented free-text output sanitizer (`tmp/verification/sanitizer.py`) and verification engine (`tmp/verification/verifier.py`) calling `P-VERIFY-THREAT` via `LLMGateway`, enforcing `propagate_min_confidence`, setting `verified`/`plausible`/`needs_info`, and opening deduplicated open `GateItemORM` rows when contradicted.
- Wired `execute_verifying_stage` (`tmp/verification/stage.py`) into `workers/tasks.py` and verified across unit (`test_FR_V_1_V_3_V_6_V_7_verification.py`, including all 6 `tests/fixtures/injection/` fixtures) and PostgreSQL integration (`test_FR_V_verifying_stage_pipeline.py`) tests; full `./ci/all` + `pip-audit` passed (`131 passed in 142.83s`, `89.41%` backend coverage with `verifier.py` 95%, `sanitizer.py` 87%, `evidence_checker.py` 84%, `stage.py` 80%, `tasks.py` 98%; `7` Vitest passed; `eval/smoke.py` passed; `0` vulnerabilities).

### Step 16 (B) — Threat reasoning and merge (`2026-11-28`)
- Authored versioned prompt bundles `backend/prompts/P-THREAT-CONTEXT/{meta.yaml,schema.json,v1.md}` and `backend/prompts/P-ABUSE-CASE/{meta.yaml,schema.json,v1.md}` (`09-LLM-PROMPTS.md`).
- Implemented Tier-1/Tier-2 component/boundary graph slicer (`tmp/engine/slicer.py`), grounded contextual + abuse-case reasoning rejecting uncited or hallucinated-target threats (`tmp/engine/reasoning.py`), canonical threat key merge with tag/evidence/rule unioning (`tmp/engine/merge.py`), and `execute_threat_generation_stage` (`tmp/engine/stage.py`, `workers/tasks.py`) with graceful deterministic-only fallback.
- Verified with unit (`test_FR_T_2_T_5_reasoning_and_merge.py`) and PostgreSQL integration (`test_FR_T_2_T_5_threat_generation_pipeline.py`) tests; full `./ci/all` + `pip-audit` passed (`123 passed in 136.36s`, `89.66%` backend coverage with `merge.py` 98%, `reasoning.py` 85%, `slicer.py` 90%, `stage.py` 81%, `workers/tasks.py` 98%; `7` Vitest passed; `eval/smoke.py` passed; `0` vulnerabilities).

### Step 15 (B) — Knowledge base, rule engine, candidate generation (`2026-11-28`)
- Added `api.spec_mismatch` to `03-DATA-MODEL.md` §6 (`DEC-0028`) and recorded 14 starter KB catalogs (`cwe`, `capec`, `attack_*`, `atlas`, `owasp_*`, `linddun`, `nist_800_53`, `cis_controls`, `csa_ccm`, `mitigations`) in `THIRD_PARTY.md` and `backend/kb/*.yaml`.
- Implemented schema-validating rule loader (`rule.schema.json`, `rules_loader.py`), idempotent KB importer (`importer.py`, `repositories.py`), `KBQueryService` (`service.py`), 27 starter YAML rules + `.test.yaml` suites across 8 packs, deterministic evaluator (`evaluator.py`, `candidates.py`) with GraphQuery CTE execution + `runs.config.rule_pack_hash`, and `/api/v1/kb/*` + `/api/v1/rules/packs` routes.
- Verified Step 15 modules (84%–100% coverage) with unit and PostgreSQL integration tests covering license checks, unknown handling across all 27 rules, graph queries, and OpenAPI parity.

### Step 14 (B) — Confirmation gate (`2026-11-27`)
- Implemented priority-scored Confirmation Gate planning and transactional service (`tmp/core/model/gate_service.py`), configurable `model.gate_undo_window_seconds` (`600`s, `DEC-0027`), and `AppRuntime.gate_service` dispatcher synchronization.
- Wired automatic parent version linking and locked human fact carry-forward across ingestion stages (`assembler.py`), idempotent gate queue creation in `execute_assemble_stage` (`stage.py`), and all `08-API-SPEC.md` §5 routes and schemas (`api/schemas/gate.py`, `api/routers/versions.py`).
- Verified via `./ci/all` + `pip-audit`: `113` backend tests passed (`90.01%` total coverage; `gate_service.py` 84%, `versions.py` 97%, `schemas/gate.py` 100%, `container.py` 100%, `assembler.py` 89%, `stage.py` 83%, `dispatcher.py` 87%), `7` frontend Vitest tests passed, `eval/smoke.py` passed, `0` vulnerabilities. Committed and pushed to `origin/dev`.

### Step 13 (B) — Gap fill, coverage report, gap questions (`2026-11-27`)
- Authored versioned `backend/prompts/P-GAP-QUESTIONS/{meta.yaml,schema.json,v1.md}` and implemented `tmp/core/model/coverage_report.py` (`ExtractionCoverageReport`, Hamilton `100.0%` tier percentage rounding, `validate_verified_absence_facts`).
- Implemented bounded slice selection (`select_unresolved_slices`), `P-EXTRACT-SLICE` gateway invocation with evidence/confidence validation, and no-code `P-GAP-QUESTIONS` generation in `tmp/ingestion/code/gap_fill.py`.
- Wired `load_version_graph_inputs` / `persist_gap_fill_results` / `persist_generated_gap_questions` (`assembler.py`), `execute_gap_fill_stage` / `execute_assemble_stage` / `execute_gap_questions_stage` (`stage.py`), and Celery worker routing (`workers/tasks.py`) with unit and PostgreSQL integration tests.

### Step 12 (B) — Deployment artifacts and environment profile (`2026-11-27`)
- Added `deploy.ingress_path` and `deploy.config_management` to `03-DATA-MODEL.md` §6 (`DEC-0026`) and logged `DEC-0025` for static, credential-free, line-preserving parsing of Dockerfile, Compose, Kubernetes/Helm, Terraform, CloudFormation, and CI/CD configs (`deploy_artifacts.py`).
- Implemented 9-field standalone `FR-E-1` Environment Profile assembler and idempotent `GapQuestionORM` generation/carry-forward (`tmp/core/model/environment.py`), updated `_layer_for_fact_key` and exposed `GET /api/v1/versions/{version_id}/environment` (`versions.py`, `schemas/environment.py`).
- Wired `persist_deployment_artifacts` (`assembler.py`), `execute_deployment_artifacts_stage` and `"iac"` acquisition (`stage.py`), and `"deployment_artifacts"` worker routing (`workers/tasks.py`) with unit and PostgreSQL integration tests (`FR-C-9`, `FR-E-1`..`FR-E-3`).

### Step 11 (B) — Security facts engine and secret scanning (`2026-11-27`)
- Updated `03-DATA-MODEL.md` §6 (`DEC-0024`) and logged `DEC-0023` for cross-platform bundled Semgrep-style YAML rules + optional CLI invocation.
- Implemented 15 original project-owned YAML rules (`backend/rules/semgrep/{sinks,authz_and_session,input_output_headers}.yaml`), `semgrep_runner.py`, and `secret_scan.py` (`detect-secrets` + named patterns, counts-only logging, `Redactor` on all stored evidence/values).
- Wired `persist_security_facts` (`assembler.py`), `execute_security_facts_stage` (`stage.py`), and `"security_facts"` worker dispatch (`workers/tasks.py`) with unit and PostgreSQL integration tests (`FR-C-7`, `FR-C-13`).

### Step 10 (B) — Java adapter, generic extraction, OpenAPI (`2026-11-27`)
- Added `tree-sitter-java` (`0.23.5`, `MIT`) to [pyproject.toml](backend/pyproject.toml), [requirements.lock](backend/requirements.lock), and [THIRD_PARTY.md](THIRD_PARTY.md); extended [manifests.py](backend/src/tmp/ingestion/code/manifests.py) (`pom.xml`, Gradle) and [inventory.py](backend/src/tmp/ingestion/code/inventory.py) (Java CST import inspection).
- Implemented `SpringBootAdapter` ([spring_boot.py](backend/src/tmp/ingestion/code/adapters/spring_boot.py)), generic structural extraction ([generic_extract.py](backend/src/tmp/ingestion/code/generic_extract.py)) for OpenAPI, route dumps, Kubernetes Ingress/HTTPRoute, Nginx, and Dockerfile/Compose ports, plus cross-source comparator ([cross_source.py](backend/src/tmp/ingestion/code/cross_source.py)) wired to [assembler.py](backend/src/tmp/ingestion/code/assembler.py) and [stage.py](backend/src/tmp/ingestion/code/stage.py).
- Added unit and PostgreSQL integration tests ([test_FR_C_5_C_6_java_generic_and_cross_source.py](backend/tests/unit/test_FR_C_5_C_6_java_generic_and_cross_source.py), [test_FR_C_5_C_6_spring_openapi_gate_pipeline.py](backend/tests/integration/test_FR_C_5_C_6_spring_openapi_gate_pipeline.py)).

### Step 9 (B) — Inventory and Python adapters (`2026-11-27`)
- Added `tree-sitter` (`0.27.0`, `MIT`) & `tree-sitter-python` (`0.25.0`, `MIT`) dependencies in [pyproject.toml](backend/pyproject.toml), [requirements.lock](backend/requirements.lock), and [THIRD_PARTY.md](THIRD_PARTY.md).
- Implemented immutable [file_tree.py](backend/src/tmp/ingestion/code/file_tree.py), pure DTOs ([models.py](backend/src/tmp/ingestion/code/models.py)), manifest/lockfile parsers ([manifests.py](backend/src/tmp/ingestion/code/manifests.py)), tree-sitter inventory ([inventory.py](backend/src/tmp/ingestion/code/inventory.py)), shared Python AST helpers ([python_ast.py](backend/src/tmp/ingestion/code/python_ast.py)), pure Python adapters ([adapters/](backend/src/tmp/ingestion/code/adapters/__init__.py) for FastAPI, Flask, Django), canonical model assembler ([assembler.py](backend/src/tmp/ingestion/code/assembler.py)), and `inventory`/`adapters` worker stage handlers ([stage.py](backend/src/tmp/ingestion/code/stage.py), [tasks.py](backend/src/tmp/workers/tasks.py)).
- Added unit and PostgreSQL integration tests ([test_FR_C_3_C_5_C_8_inventory_and_python_adapters.py](backend/tests/unit/test_FR_C_3_C_5_C_8_inventory_and_python_adapters.py), [test_FR_C_3_C_5_C_8_inventory_adapters_pipeline.py](backend/tests/integration/test_FR_C_3_C_5_C_8_inventory_adapters_pipeline.py)).

### Step 8 (B) — Acquire and sandbox (`2026-11-27`)
- Implemented Step 8 safe acquisition and sandbox modules under `backend/src/tmp/ingestion/code/` ([limits.py](backend/src/tmp/ingestion/code/limits.py), [sandbox.py](backend/src/tmp/ingestion/code/sandbox.py), [acquire.py](backend/src/tmp/ingestion/code/acquire.py), [stage.py](backend/src/tmp/ingestion/code/stage.py)) plus configurable limits/sandbox profile in [defaults.yaml](backend/config/defaults.yaml) & [config.py](backend/src/tmp/core/common/config.py).
- Wired `stage_handler_factory` in [run_service.py](backend/src/tmp/core/model/run_service.py) and [tasks.py](backend/src/tmp/workers/tasks.py), hardened `worker-ingest` in [docker-compose.yml](deploy/docker-compose.yml), and added `git` + `openssh-client` in [Dockerfile](backend/Dockerfile).
- Added unit and integration tests ([test_FR_C_1_C_2_C_4_acquire_and_sandbox.py](backend/tests/unit/test_FR_C_1_C_2_C_4_acquire_and_sandbox.py), [test_FR_C_1_C_2_C_4_acquire_stage_integration.py](backend/tests/integration/test_FR_C_1_C_2_C_4_acquire_stage_integration.py)) and logged `DEC-0022`.

### Step 7 (B) — Orchestrator and workers (`2026-11-27`)
- Implemented run state machine and durable orchestrator ([run_service.py](backend/src/tmp/core/model/run_service.py)), Celery app/tasks/dispatchers ([celery_app.py](backend/src/tmp/workers/celery_app.py), [tasks.py](backend/src/tmp/workers/tasks.py), [dispatcher.py](backend/src/tmp/workers/dispatcher.py)), Section 4 run endpoints + SSE events ([schemas/runs.py](backend/src/tmp/api/schemas/runs.py), [routers/runs.py](backend/src/tmp/api/routers/runs.py)), `WorkerSettings` (`defaults.yaml`, `config.py`), and reversible migration `0004_run_idempotency.py` (`runs.idempotency_key` partial unique index + stage lookup indexes).
- Added unit tests ([test_FR_L_6_NFR_6_run_orchestration.py](backend/tests/unit/test_FR_L_6_NFR_6_run_orchestration.py)) and PostgreSQL 16 integration tests ([test_FR_L_6_NFR_6_runs_api_and_worker.py](backend/tests/integration/test_FR_L_6_NFR_6_runs_api_and_worker.py)) covering kill-worker crash resumption, idempotent `(run_id, stage, input_hash)` execution, `budget_exceeded` partial preservation, `blocked_llm` degradation, `cancel` / `retry-stage`, cursor pagination, post-gate completion, and live SSE streaming (`90%–100%` coverage across all Step 7 modules).
- Logged `DEC-0019` (`blocked_llm` stage status), `DEC-0020` (`runs.idempotency_key`), and resolved `DEC-0021` (Docker Desktop `29.9.2` started).
- Verified full `ci/all` and `pip-audit`. Ready for Step 8.

### Step 6 (B) — Projects, inputs, completeness (`2026-11-26`)
```text
Step: 6 Projects, inputs, completeness
Requirements covered: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5, FR-P-6, FR-P-8, FR-A-3, FR-A-5, FR-A-6
Files changed:
  - backend/pyproject.toml, backend/requirements.lock, backend/config/defaults.yaml
  - backend/alembic/versions/0003_gap_questions.py
  - backend/src/tmp/core/common/{config.py,exceptions.py,storage.py}
  - backend/src/tmp/core/model/{orm.py,completeness_policy.py,project_service.py}
  - backend/src/tmp/api/{app.py,deps/container.py,schemas/projects.py,routers/projects.py}
  - backend/tests/unit/test_FR_P_projects_inputs_completeness.py
  - backend/tests/integration/test_FR_P_projects_api.py
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests (`ci/all`): 64 passed (93.70% backend coverage)
  - frontend Vitest: 3 files, 7 passed; vite build: passed; playwright --list: 2 listed; ci/eval-smoke: passed
Acceptance checks:
  - code project created without repo input returns missing_mandatory list: PASS
  - multipart & repo inputs stored once per sha256 hash; traversal rejected: PASS
  - business rules enforced up to 20 items (21 rejected with 422): PASS
  - ETag/If-Match 412, member RBAC, RLS isolation, and audit logs verified: PASS
  - gap question answer stores human-locked fact; assumption confirm upgrades backing fact: PASS
  - OpenAPI schema covers all 08-API-SPEC section 3 routes: PASS
Decisions logged: DEC-0017, DEC-0018
```

### Step F1 (F) — Design system and application shell (`2026-11-26`)
```text
Step: F1 Design system and application shell
Requirements covered: NFR-9, 06-UI-DESIGN-SYSTEM.md
Files changed:
  - frontend/{package.json,package-lock.json,vite.config.ts,tsconfig.app.json}
  - frontend/src/{main.tsx,App.tsx,App.test.tsx}
  - frontend/src/api/auth.ts
  - frontend/src/design/{tokens.css,index.css,types.ts,theme.ts,DesignSystem.test.tsx}
  - frontend/src/components/{inputs/Controls.tsx,trust/ProvenanceGlyph.tsx,badges/RiskBadges.tsx,feedback/Feedback.tsx,data/DataTable.tsx,shell/Shell.tsx}
  - frontend/src/features/auth/{LoginScreen.tsx,LoginScreen.test.tsx}
  - frontend/src/routes/DesignShowcasePage.tsx
  - frontend/e2e/smoke.spec.ts
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - frontend Vitest (`App.test.tsx`, `DesignSystem.test.tsx`, `LoginScreen.test.tsx`): 3 files, 7 tests passed (including `axe-core` with `color-contrast` disabled per `DEC-0016`)
  - backend (`ci/all`): 58 passed (94.87% backend coverage), `vite build` passed, Playwright listed 2 tests, `ci/eval-smoke` passed
Acceptance checks:
  - tokens.css light/dark variables, Tailwind v4 theme, self-hosted IBM Plex Sans & JetBrains Mono fonts: PASS
  - axe-core passes on /design with zero violations: PASS
  - keyboard navigation verified on 5,000-row virtualized DataTable and Ctrl+K CommandPalette: PASS
  - visual states verified for loading (Skeleton), empty, error, permission denied: PASS
  - login flow, CSRF cookie header, and error states verified against Step 2 auth contracts: PASS
Decisions logged: DEC-0016
```

### Step 5 (B) — Evaluation harness skeleton (`2026-11-26`)
```text
Step: 5 Evaluation harness skeleton
Requirements covered: FR-H-1, FR-H-2
Files changed:
  - eval/{__init__.py,__main__.py,thresholds.yaml,thresholds.py,schemas.py,compare.py,report.py,runner.py,smoke.py}
  - eval/metrics/{__init__.py,calculators.py}
  - eval/baselines/{__init__.py,plain_llm.py}
  - eval/synthetic/mini_payments/{README.md,app/main.py}
  - eval/gold/mini_payments/{model.json,threats.json}
  - backend/tests/unit/test_FR_H_evaluation_harness.py
  - DECISIONS.md, CHANGELOG.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests (`ci/all`): 58 passed (94.87% backend coverage)
  - eval harness tests (`tests/unit/test_FR_H_evaluation_harness.py`): 3 passed (87% eval package coverage)
  - frontend vitest: 1 passed, vite build: passed, playwright --list: 1 listed
  - ci/eval-smoke: PASS on mini_payments synthetic app & thresholds gate (`entry_point_recall=1.0`, `evidence_validity_rate=1.0`, `hallucinated_reference_rate=0.0`, `stability=1.0`, `baseline_evidence_validity=0.0`)
Acceptance checks:
  - eval/thresholds.yaml exists and enforces blocking gates & stack-mode tolerances: PASS
  - all 18 12-TEST-EVAL.md metric functions implemented and tested: PASS
  - metrics.json + report.md emitted per run; base-vs-head regression comparison catches regressions: PASS
  - ci/eval-smoke runs synthetic app and verifies plain_llm baseline comparison: PASS
Decisions logged: DEC-0015
```

### Step 4 (B) — Canonical model service (`2026-11-26`)
```text
Step: 4 Canonical model service
Requirements covered: FR-M-1, FR-M-2, FR-M-3, FR-M-5, FR-P-5
Files changed:
  - backend/pyproject.toml, backend/requirements.lock, backend/config/defaults.yaml
  - backend/src/tmp/core/common/config.py
  - backend/src/tmp/core/model/{keys.py,hashing.py,entities.py,validator.py,completeness.py,service.py,graph_queries.py}
  - backend/tests/unit/test_FR_M_canonical_model.py
  - backend/tests/integration/test_FR_M_model_service_and_graph_queries.py
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests (`ci/all`): 55 passed (94.87% backend coverage)
  - frontend vitest: 1 passed, vite build: passed, playwright --list: 1 listed
Acceptance checks:
  - hypothesis property tests for stable key normalization & SHA-256 content hashing: PASS
  - provenance envelope validation & unknown value serialization round-trip: PASS
  - consistency validator rejects orphan edges, entry points missing authn, datastores outside trust zones, and orphan nodes: PASS
  - evidence-based 9-layer completeness ignores LLM confidence & reports not_assessed when empty: PASS
  - confirmed model version immutability & human-locked fact carry-forward across versions: PASS
  - recursive CTE reachability, cycle-safe simple paths, trust-boundary crossings & RLS isolation on Postgres 16: PASS
Decisions logged: DEC-0013, DEC-0014 (resolved)
```

### Step 3 (B) — LLM gateway (`2026-11-25`)
```text
Step: 3 LLM gateway
Requirements covered: FR-L-1 to FR-L-4, FR-L-7, FR-L-9, FR-V-7
Files changed:
  - backend/pyproject.toml, backend/requirements.lock, backend/config/defaults.yaml
  - backend/src/tmp/core/common/config.py
  - backend/src/tmp/core/llm/{redaction.py,prompts.py,validator.py,providers.py,gateway.py}
  - backend/prompts/{_shared/sp0.md,P-EXTRACT-SLICE/*,P-VERIFY-THREAT/*,P-DIAGRAM-VISION/*}
  - backend/tests/fixtures/injection/*.txt
  - backend/tests/unit/test_FR_L_llm_gateway.py
  - backend/tests/integration/test_FR_L_7_L_9_llm_calls_db.py
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests: 47 passed
  - frontend vitest: 1 passed, playwright --list: 1 listed
Acceptance checks:
  - redaction replaces secrets/PII with placeholders, counts-only logged, provider switch works: PASS
  - bounded schema validation retries -> unknown fallback: PASS
  - forged evidence IDs & out-of-range line quotes rejected: PASS
  - confidence caps applied (0.8 extraction/reasoning, 0.5 vision): PASS
  - all 6 prompt-injection fixtures pass with nonce delimiters & zero secret/code leaks: PASS
  - llm_calls DB accounting & metadata_only logging verified: PASS
Decisions logged: DEC-0011, DEC-0012
Open questions: Same as Step 0 (target phase, LLM provider, license posture)
```

### Step 2 (B) — Auth, users, roles, audit (`2026-11-25`)
```text
Step: 2 Auth, users, roles, audit
Requirements covered: FR-A-1, FR-A-3, FR-A-4, FR-A-5, FR-S-3
Files changed:
  - backend/pyproject.toml, backend/requirements.lock, backend/config/defaults.yaml
  - backend/alembic/versions/0002_auth_and_lookup_rls.py
  - backend/src/tmp/core/common/{config.py,exceptions.py}
  - backend/src/tmp/core/model/{auth.py,auth_service.py,repos_identity.py}
  - backend/src/tmp/api/{app.py,errors.py,deps/audit.py,deps/auth.py,deps/container.py,routers/{auth.py,ops.py,tokens.py,users.py},schemas/auth.py}
  - backend/tests/unit/{test_FR_A_1_auth_primitives.py,test_NFR_12_scaffold_and_boundaries.py}
  - backend/tests/integration/test_FR_A_1_A_3_A_5_S_3_api_auth.py
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests: 38 passed
  - frontend vitest: 1 passed, playwright --list: 1 listed
Acceptance checks:
  - role matrix across all endpoint classes and 5 roles + anonymous: PASS
  - every mutating route decorated with @audited & writes redacted audit_log: PASS
  - login rate limiting returns 429 + Retry-After: PASS
  - Argon2 passwords, CSRF double-submit cookies, encrypted TOTP, hashed API tokens, /health /ready /version: PASS
Decisions logged: DEC-0009, DEC-0010
Open questions: Same as Step 0 (target phase, LLM provider, license posture)
```

### Step 1 (B) — Database schema, migrations, tenancy (`2026-11-25`)
```text
Step: 1 Database schema, migrations, tenancy
Requirements covered: FR-A-6, FR-M-1, NFR-14
Files changed:
  - backend/pyproject.toml, backend/requirements.lock, backend/Dockerfile, backend/alembic.ini, backend/alembic_vuln.ini
  - backend/alembic/{env.py,script.py.mako,versions/0001_core_schema.py,versions_vuln/0001_vuln_schema.py}
  - backend/src/tmp/core/common/{ids.py,exceptions.py,db.py,migrations.py}
  - backend/src/tmp/core/model/{enums.py,provenance.py,orm.py,repos_identity.py,repos_project.py,repos_model.py,repos_threat.py,repositories.py}
  - backend/src/tmp/core/llm/{orm.py,repositories.py}, backend/src/tmp/core/kb/{orm.py,repositories.py}
  - backend/src/tmp/vuln/{orm.py,repositories.py}
  - backend/tests/unit/test_FR_M_1_uuid_and_provenance.py
  - backend/tests/integration/{conftest.py,test_FR_A_6_NFR_14_migrations_and_rls.py}
  - deploy/{docker-compose.yml,postgres/init.sql}
  - DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md
Tests added/run:
  - unit + Postgres testcontainers integration tests: 21 passed
  - frontend vitest: 1 passed, playwright --list: 1 listed
Acceptance checks:
  - core & feature-gated vuln migrations apply and roll back cleanly: PASS
  - tenant A cannot read/mutate/insert tenant B rows via any repository or RLS: PASS
  - DB + repository constraints enforce evidence-required-unless-unknown & absent searched[]: PASS
Decisions logged: DEC-0006, DEC-0007, DEC-0008
Open questions: Same as Step 0 (target phase, LLM provider, license posture)
```

### Step 0 (B) — Repository scaffold and tooling (`2026-11-25`)
```text
Step: 0 Repository scaffold and tooling
Requirements covered: NFR-12, NFR-13
Files changed:
  - docs/spec/* (relocated 13 spec docs + copied AGENTS.md)
  - AGENTS.md, README.md, DECISIONS.md, CHANGELOG.md, THIRD_PARTY.md, PROGRESS.md, .gitignore, .gitattributes, .env.example
  - backend/pyproject.toml, backend/requirements.lock, backend/Dockerfile, backend/config/defaults.yaml
  - backend/src/tmp/** (core, ingestion, engine, verification, review, outputs, vuln, estate, adapters, api, cli, workers)
  - backend/tests/unit/{test_NFR_12_scaffold_and_boundaries.py,test_NFR_12_hello_app.py}
  - frontend/{package.json,package-lock.json,tsconfig*.json,eslint.config.js,vite.config.ts,playwright.config.ts,index.html,Dockerfile}
  - frontend/{src/main.tsx,src/App.tsx,src/App.test.tsx,src/test/setup.ts,e2e/smoke.spec.ts}
  - deploy/{docker-compose.yml,Caddyfile,helm/.gitkeep}
  - eval/smoke.py, eval/{benchmarks,gold,metrics}/.gitkeep
  - ci/{run.py,lint,typecheck,test,boundaries,eval-smoke,all}
Tests added/run:
  - backend pytest: 13 passed (98.52% branch/line coverage on src/tmp)
  - frontend vitest: 1 passed
  - frontend playwright --list: 1 test discovered
Acceptance checks:
  - ci/all passes on empty app: PASS
  - deliberate illegal imports (engine->vuln, vuln->review, core/model->engine, cli->api) fail import-linter: PASS
  - docker compose config validation: PASS
  - pip-audit & npm audit: 0 known vulnerabilities
Decisions logged: DEC-0001 through DEC-0005
Open questions: Docker Desktop vs native Python 3.12 runtime preference, target phase stop point, LLM provider choice for Step 5/eval, license posture confirmation
```


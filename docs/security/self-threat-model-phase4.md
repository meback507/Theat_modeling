# Self Threat Model Addendum — Phase 4: IT Estate Domain Pack (`FR-IT-1`..`FR-IT-8`)

This addendum documents trust boundaries, abuse cases, and verified security controls introduced in **Phase 4** for the feature-flagged IT Estate domain pack (`tmp.estate.*`, `/api/v1/estate/*`, and S16 UI workspace).

## 1. Phase 4 Architectural Trust Boundaries & Data Flows

1. **Feature-Flag Gating & Project Scope Isolation (`FR-IT-1`, `FR-IT-3`)**
   - `features.estate` defaults to `false` in `defaults.yaml`; all `/api/v1/estate/*` routes return `404` when disabled, and `App.tsx` probes `/api/v1/estate/catalog` cleanly before exposing `/estate` navigation.
   - Projects carry explicit `kind = 'estate'` vs `'application'` guards (`_require_estate_row`) and PostgreSQL RLS `tenant_id` isolation across `projects`, `inputs`, `runs`, `model_versions`, `nodes`, `edges`, `facts`, `evidence`, and `exports`.

2. **Untrusted Offline Estate Ingestors (`FR-IT-2` — `tmp.estate.ingestors`)**
   - All six ingestors (`firewall`, `ad_entra`, `cmdb`, `cloud_snapshot`, `flow_log`, `iac`) perform strictly static offline parsing without subprocess execution, code imports, or live network calls.
   - Enforces path-traversal rejection (`../` filenames -> `ValidationError`), `MAX_ESTATE_SOURCE_BYTES` (`10 MiB`), `MAX_ESTATE_ROWS` (`50,000`), upload rate limiting (`runtime.upload_limiter`), and `Redactor` scrubbing of API tokens/PII from all persisted `EvidenceInput.excerpt_redacted` excerpts (`AGENTS.md` Rule 7).

3. **Design-vs-Observed Conflict Integrity (`FR-IT-7`)**
   - Every fact carries explicit `origin` (`"design"` or `"observed"`) and `source_kind`. When design intent disagrees with observed reality, `observed` takes precedence on the active primary key (recording `conflict=true` and `design_value`) while the design assertion is preserved intact under `estate.design.<key>` (`DEC-0057`).

4. **Opaque Application Boundary (`FR-IT-6`)**
   - Application nodes inside IT Estate models normalize strictly to `application_asset` (`build_opaque_application_asset`), marking `opaque=true` and `application_depth="none"`.
   - `validate_estate_fact_subject_depth` blocks deep code/endpoint fact prefixes (`authz.object_level`, `http.route`, etc.) on `application_asset` nodes.
   - Every API response, S16 UI banner, ATT&CK coverage map, and ranked-path export prominently states `OPAQUE_APP_DISCLAIMER`.

5. **Bounded SQL Recursive CTE Attack-Path Engine & Coverage Map (`FR-IT-4`, `FR-IT-5`, `FR-IT-8`)**
   - Raw SQL recursive CTE traversal is isolated exclusively inside `GraphQueryService.find_estate_attack_paths` (`tmp.core.model.graph_queries`) using array cycle detection (`NOT (e.dst_node_id = ANY(ep.node_path))`), parameter binding, and strict hop/result caps (`max_depth <= 16`, bounded `limit`).
   - Scoring (`tmp.estate.paths`) and ATT&CK coverage classification (`tmp.estate.coverage`) preserve non-empty `searched[]` lists and **never** downgrade risk scores or classify `unknown` controls as `"covered"`.

6. **Spreadsheet CSV Neutralization & Architecture Isolation (`import-linter`)**
   - `render_estate_export` renders ranked-attack-path-first Markdown, JSON, and CSV outputs (`FR-IT-8`), prefixing leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters with `'` to prevent CSV formula injection in spreadsheet clients.
   - `import-linter` contracts `#9`, `#10`, and `#12` (verified statically and in CI) guarantee `tmp.estate` never imports `tmp.vuln`, `tmp.api`, or `tmp.cli`, and `tmp.api` never imports SQLAlchemy directly.

## 2. Phase 4 Abuse Cases & Implemented Controls

| Threat / Abuse Case | Control Implemented | Verification |
| --- | --- | --- |
| Path traversal, oversized dump, or secret leakage in IT Estate logs/exports | `_safe_filename` traversal guard, `10 MiB` / `50k` row caps, `upload_limiter`, `Redactor` on excerpts | Unit & exit suite (`test_FR_IT_2_*`, `test_phase4_exit_estate_eval.py`) |
| Cross-tenant enumeration of estate graphs, attack paths, coverage maps, or exports | PostgreSQL RLS `tenant_session` + `project_id`/`kind='estate'` validation -> `404` | PG integration suite (`test_FR_IT_*_pg.py`) |
| Cyclic graph DoS or unbounded recursion in multi-hop attack-path queries | PostgreSQL CTE `NOT (dst = ANY(node_path))` cycle guard + `max_depth <= 16` + bounded `limit` | Cycle-safe CTE PG test (`test_FR_IT_4_8_estate_paths_cte_pg.py`) |
| Silent safety assumptions on unverified security controls | Strict `unknown` status + non-empty `searched[]` + zero risk reduction for unknown facts | Coverage & path unit tests (`test_FR_IT_4_8_*`, `test_FR_IT_5_6_8_*`) |
| CSV formula injection via asset names or summaries | `_csv_safe` leading-character prefix neutralization across CSV export cells | Unit & Phase 4 exit eval (`test_FR_IT_5_6_8_*`, `test_phase4_exit_estate_eval.py`) |

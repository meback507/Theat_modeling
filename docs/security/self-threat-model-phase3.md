# Self Threat Model Addendum — Phase 3: Cloud Pack, AI/LLM, Vision, Rule Learning & Optional Adapters (`FR-D-4`, `FR-D-5`, `FR-T-9`, `FR-T-11`, `FR-T-12`, `FR-K-5`, `FR-C-14`, `FR-O-7`, `FR-X-15`, `FR-I-5`)

This addendum documents trust boundaries, threats, and implemented controls introduced during **Phase 3** across binary diagram archives, vision diagram extraction, AI/LLM detection, rule learning, knowledge-base updates, and optional external adapters.

## 1. Phase 3 Architectural Trust Boundaries & Data Flows

1. **Untrusted Visio & Lucidchart Diagram Archives (`FR-D-4` — `tmp.ingestion.artifacts.{visio,lucidchart}`)**
   - Accepts `.vsdx` (OOXML ZIP), `.vdx` (Visio XML), `.lucid` (ZIP archive), `.json`, and `.csv`.
   - Enforces zip-bomb decompression limits, entry count limits, path-traversal normalization (`safe_read_zip_entries`), and XXE-disabled XML parsing via `defusedxml` without invoking native desktop office parsers.
   - Structural shape tokens (`NameU`, `Master`, stereotypes, shape classes) drive classification; custom/unrecognized vendor shapes remain `unresolved` rather than guessed from captions.

2. **Feature-Flagged Vision Diagram Extraction (`FR-D-5` — `P-DIAGRAM-VISION`, `tmp.ingestion.artifacts.vision`)**
   - Strictly disabled by default (`TMP_FEATURE_VISION_INPUT=false`); returns `"vision_input_feature_disabled"` with zero LLM calls when off.
   - Validates `.png`, `.jpg`/`.jpeg`, and `%PDF-` magic headers statically without running native image libraries.
   - Executes `P-DIAGRAM-VISION` (`job_class="vision"`, `allow_tools=false`, schema-validated `additionalProperties: false`) over redacted, nonce-delimited metadata/data blocks (`_safe_block_ref` sanitizing delimiter breaks in untrusted filenames too).
   - Clamps every extracted node, edge, and fact confidence strictly to `<= 0.50` (`settings.llm.vision_confidence_cap`) and attaches proposed `artifact.vision_extracted` facts so 100% of items require Confirmation Gate human review before canonical confirmation.

3. **AI/LLM & Cloud Detection + Methodology / Attack Trees (`FR-T-9`, `FR-T-11`, `FR-T-12`)**
   - `tmp.ingestion.code.ai_detect` and `deploy_artifacts` perform deterministic static inspection (`FileTree` + AST/regex/YAML/HCL2) with explicit `unknown` + `searched[]` when prompt sanitization, output validation, rate limits, or encryption controls are unverified.
   - `tmp.engine.attack_tree` and `tmp.engine.methodology` operate strictly read-only over confirmed/proposed model evidence, facts, controls, and unknown gaps, deriving deterministic AND/OR attack trees and additive `PASTA:Stage<N>` tags without inventing fabricated steps.

4. **Knowledge Base Updates & Feature-Flagged Rule Learning (`FR-K-5`, `FR-C-14`)**
   - `tmp.core.kb.importer` computes lossless dry-run diffs (`items_added`, `items_updated`, `items_removed`, mappings) without DB writes when `dry_run=true`, snapshots previous catalogs into `kb_import_revisions` for audited rollback, and preserves `import-linter` contract #2 (`tmp.core.kb` never imports `tmp.core.llm` or `tmp.core.model`).
   - Feature-flagged `RuleLearningService` (`TMP_FEATURE_RULE_LEARNING`) runs `P-RULE-PROPOSE` (`job_class="reasoning"`, `allow_tools=false`, prompt-injection hardened), stores drafts in PostgreSQL RLS-isolated `draft_rules`, enforces DB constraint `ck_draft_rules_approval_invariant` (`tests_passed = true` AND `approved_by IS NOT NULL` before `status = 'approved'`), and blocks unapproved or failing draft rules from candidate generation.

5. **Optional External Adapters (`FR-O-7`, `FR-X-15`, `FR-I-5` — `tmp.adapters.*`)**
   - Platform remains 100% functional standalone when no adapters are configured (`AGENTS.md` Rule 11).
   - Jira, DefectDojo, and SonarQube HTTP clients live solely under `tmp/adapters/`, pass `import-linter` contract #13 (zero SQLAlchemy ORM or domain pipeline imports), store only env-var credential references (`*_env` rejected if inline secret submitted -> `422`), scrub URLs/errors through `Redactor`, and bridge synced issues strictly through `ReviewService` / `VulnService`.
   - Ready-made CI templates (`docs/ci/`) authenticate strictly with scoped `ci_client` Bearer tokens (`TMP_TOKEN`) over TLS.

## 2. Phase 3 Abuse Cases & Implemented Controls

| Threat / Abuse Case | Control Implemented | Verification |
| --- | --- | --- |
| Zip-bomb, XXE entity expansion, or `../` path traversal via `.vsdx` / `.lucid` upload | Bounded `safe_read_zip_entries` + `defusedxml` safe XML parsing (`visio.py`, `lucidchart.py`) | XXE & traversal unit tests (`test_FR_D_4_cloud_pack_and_diagrams.py`) |
| Prompt injection via diagram filenames, captions, or code snippets in `P-DIAGRAM-VISION` / `P-RULE-PROPOSE` | `allow_tools=false`, nonce `<data>` blocks + `_safe_block_ref` attribute escaping + `Redactor` + `additionalProperties: false` | Injection suite (`test_phase1_exit_security.py`, `test_phase3_exit_cloud_ai_eval.py`) |
| Vision hallucinations silently entering confirmed threat models | Mandatory `<= 0.50` confidence cap + proposed `artifact.vision_extracted` fact routing to Confirmation Gate | Unit & PG pipeline tests (`test_FR_D_5_*`) |
| Unapproved or malicious LLM-synthesized rule activating in rule engine | Feature flag `TMP_FEATURE_RULE_LEARNING` + schema validation + positive/negative graph test gate + Admin/Lead review + PostgreSQL `ck_draft_rules_approval_invariant` | Unit & PG RLS tests (`test_FR_K_5_C_14_*`) |
| Plaintext third-party API tokens persisted in DB or leaked in adapter error logs | Env-var reference enforcement (`422` on inline secrets) + `Redactor` scrubbing in `ExternalServiceError` + strict `import-linter` #13 isolation | Adapter & PG API tests (`test_FR_O_7_X_15_*`) |

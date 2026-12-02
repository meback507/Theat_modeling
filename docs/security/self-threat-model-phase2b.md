# Self Threat Model Addendum — Phase 2b: Vulnerability Context (`FR-X-1`..`14`, `FR-H-4`)

This addendum documents trust boundaries, threats, and implemented mitigations introduced by the isolated **Vulnerability Context** module (`tmp.vuln`).

## 1. Architectural Trust Boundaries & Data Flows

1. **Untrusted Scanner & SBOM Uploads (`POST /api/v1/vuln/imports`, CLI `tmp vuln import`)**
   - Formats: SARIF v2.1.0, OWASP ZAP JSON/XML, Trivy JSON, OWASP Dependency-Check JSON, CycloneDX JSON/XML, SPDX JSON.
   - Untrusted external tool payloads never touch the canonical threat model graph or execute host binaries.
2. **Frozen Architectural Snapshots (`POST /api/v1/vuln/snapshots`)**
   - Serialized JSONB copy (`platform_model`, `otm_import`, or `none`) stored in `vuln_snapshots`.
   - Protected by PostgreSQL least-privilege runtime role `tmp_vuln_runtime` (read-only `SELECT` on canonical model tables, read/write restricted strictly to `vuln_*` tables) and AST import-boundary enforcement (`FR-X-14`).
3. **LLM Gap-Fillers (`P-VULN-MAP`, `P-VULN-EXPLAIN`)**
   - `P-VULN-MAP` resolves unmapped findings only among enumerated snapshot candidate keys (`node_stable_key`).
   - `P-VULN-EXPLAIN` drafts rationale strings for an already-locked deterministic tier (`FR-X-7`); schema forbids altering or emitting priority tiers (`additionalProperties: false`).
4. **Exploit Intelligence & Guarded Governance (`PUT /api/v1/vuln/intel/{kind}`, `decisions/{id}/sign-off`)**
   - FIRST EPSS CSV/JSON and CISA KEV feeds trigger automatic upward escalation (`act_now` / `fix_soon`).
   - Downward tier proposals require matching `attack_class`, verified control evidence references, future `expires_at` date, explicit rationale, and `security_lead` role sign-off (`FR-X-9`, `FR-X-11`).
5. **External Exports & Model Feedback (`POST /api/v1/vuln/exports`)**
   - Generates CSV, JSON, SARIF 2.1.0, OpenVEX v0.2.0, CycloneDX VEX v1.5, Markdown reports, and Threat Model feedback payloads strictly on demand without external tool dependencies (`FR-X-12`, `FR-X-13`).

## 2. Abuse Cases & Implemented Controls

| Threat / Abuse Case | Control Implemented | Verification |
| --- | --- | --- |
| XXE / entity expansion in ZAP XML or CycloneDX XML imports | `defusedxml` safe XML parsing (`parse_findings_file`) | Unit XXE rejection tests (`test_FR_X_1_to_3_I_4_vuln_importers.py`) |
| Cross-module privilege escalation writing from `vuln` back into `nodes`/`edges`/`threats` | Dedicated PG role `tmp_vuln_runtime` (`0002_vuln_role`) + `import-linter` forbidden contracts | PG `InsufficientPrivilege` + AST import tests (`test_FR_X_12_to_14_vuln_exports_and_db_privileges.py`) |
| Prompt injection via finding titles/snippets altering assigned tier via `P-VULN-EXPLAIN` or spoofing node IDs via `P-VULN-MAP` | Delimited `DataBlock` wrapping, `additionalProperties: false`, zero tools, candidate allowlist check, deterministic tier computed before & independent of `P-VULN-EXPLAIN` | Adversarial prompt-injection tests + Step 31 evaluation gate |
| Analyst silently deprioritizing high/critical or KEV vulnerabilities without evidence | `validate_downgrade_proposal` + `attack_class_matches` + `security_lead` sign-off gate | Integration guard tests (`test_FR_X_5_8_to_11_vuln_assessment_guard_pipeline.py`) + `wrongly_downgraded_exploitable_findings == 0` |
| CSV formula injection (`=`, `+`, `-`, `@`) in exported triage sheets | Single-quote neutralization prefix on dangerous leading characters (`exports.py`) | Unit formula-injection test (`test_FR_X_12_to_14_vuln_exports.py`) |
| Cross-tenant snapshot/finding leakage | Mandatory `tenant_id` column + PostgreSQL RLS policies across all 7 `vuln_*` tables | Multi-tenant PG isolation integration tests (`tenant_a` vs `tenant_b`) |

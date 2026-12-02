# Phase 2 Self-Threat Model Review Addendum

Covers newly introduced Phase 2 surfaces (`Steps 21–26`, `Step F7`) extending [self-threat-model-phase1.md](./self-threat-model-phase1.md) and verified at **Phase 2 Exit** (`2026-12-02`).

## New Phase 2 Attack Surfaces & Verified Mitigations

| Surface | Threat & CWE | Mitigation & Verified Evidence | Residual Risk |
|---|---|---|---|
| Structured Diagrams & Docs (`draw.io`, `.docx`, `.pdf`, OTM YAML) | XML External Entity (XXE), entity expansion bombs, zip bombs, malformed YAML/XML (`CWE-611`, `CWE-409`, `CWE-20`) | `defusedxml` strict XML parsing across `drawio.py` and `documents.py`, compression ratio & byte caps (`IngestLimits`), safe YAML (`yaml.safe_load`) raising typed `ValidationError`. Verified by `test_phase2_exit_self_security_checklist` & `test_FR_D_1_D_2_structured_artifact_parsers.py`. | Low |
| `P-DOC-EXTRACT`, `P-REQ-TESTS`, `P-REPORT-SUMMARY` LLM Calls | Indirect prompt injection breaking `<data>` boundaries or forging evidence IDs (`OWASP-LLM01`, `CWE-200`) | Random per-call nonces escaping nested `<data>` tags, `allow_tools=False`, secret/PII redaction beforehand, strict JSON Schema + KB `standard_ref` validation, confidence capping. Verified by `test_FR_L_3_FR_V_7_all_prompts_defend_against_all_injection_fixtures` across all 10 prompt bundles and 6 injection fixtures. | Low |
| Webhook Notifications (`FR-R-8`) | SSRF, secret leakage in webhook payload, unauthenticated forged webhooks (`CWE-918`, `CWE-200`, `CWE-345`) | Webhooks restricted to IDs/summaries (no source/excerpts), HMAC-SHA256 `X-TMP-Signature` backed by env-var ref (`secret_env`) rather than DB plaintext, disabled (`NoopWebhookDispatcher`) in test mode. Verified by `test_FR_V_4_5_8_L_8_S_R_step26.py`. | Low |
| CI Client Automation (`Role.CI_CLIENT`) | Privilege escalation from CI Bearer token to project admin/settings/audit/gate bypass (`CWE-284`, `CWE-863`) | Scoped `AutomationPrincipal` restricted to `inputs`, `runs`, `exports`; `/settings/*`, `/audit`, project creation/deletion, and gate approvals explicitly return `403`. Verified by `test_FR_I_2_I_3_ci_mode_e2e.py` & `test_phase2_exit_self_security_checklist`. | Low |
| Audit Log & Export CSV Download (`FR-A-5`, `FR-O-1`) | Spreadsheet CSV formula injection (`=`, `+`, `-`, `@`), secret leakage (`CWE-1236`, `CWE-200`) | Leading formula prefixes neutralized with leading `'` across threat/audit CSV exports; secret/PII redaction on exports; audit CSV restricted to `admin` and `security_lead`. Verified by `test_phase2_exit_self_security_checklist` & `test_phase1_exit_security.py`. | Low |
| Phase 2 Tenant Tables (`exports`, `suppression_candidates`, `notifications`) | Cross-tenant reads or privilege loss after backup/restore (`CWE-639`, `CWE-284`) | Migrations `0005`–`0007` enable+force PostgreSQL RLS with `tmp_runtime` grants preserved by `deploy/scripts/{backup.sh,restore.sh}`. Dynamically verified across every `tenant_id` table by `test_FR_A_6_rls_enabled_and_isolated_on_every_tenant_table` and `test_NFR_14_pg_dump_and_pg_restore_preserve_data_and_rls`. | Low |

## Phase 2 Exit Verification Checklist

- [x] Self-threat model updated and reviewed (`self-threat-model-phase1.{md,json}`, `self-threat-model-phase2.md`).
- [x] Sandbox & parser hardening verified (`defusedxml` XXE rejection, `IngestLimits`, zero repo execution).
- [x] All 10 prompt bundles pass all 6 prompt-injection fixtures (`test_phase1_exit_security.py`).
- [x] Secret/PII redaction & `metadata_only` JSON logging verified (`test_phase1_exit_security.py`).
- [x] PostgreSQL RLS & tenant isolation verified dynamically across every `tenant_id` table (`test_phase1_exit_eval_and_rls.py`).
- [x] Dependency vulnerability & license audit recorded (`THIRD_PARTY.md`, `pip_audit` `0` CVEs, `npm audit --omit=dev` `0` CVEs).
- [x] PostgreSQL custom backup & grant/RLS-preserving restore verified (`test_NFR_14_pg_dump_and_pg_restore_preserve_data_and_rls`).

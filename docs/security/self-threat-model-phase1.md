# Threat Register Export — threat-modeling-platform-self-model-phase1

## Export Metadata

- **Project:** `threat-modeling-platform-self-model-phase1` (`00000000-0000-7000-8000-000000000001`)
- **Model Version:** `00000000-0000-7000-8000-000000000002` (phase1-exit-baseline)
- **Run ID:** `00000000-0000-7000-8000-000000000003`
- **Confirmed Model:** `yes` (`unconfirmed_model=false`)
- **Completeness Score:** `1.0` (8/9 layers assessed)
- **Confidence Summary:** min=0.8, avg=0.9, max=0.95 (verified=5, plausible=0, needs_info=0)
- **Exported At:** `2026-11-28T14:28:07.476901+00:00`

## Threat Register Summary

| Key | Title | Layer | State | Verification | Confidence | Risk | Residual |
|---|---|---|---|---|---:|---|---|
| `self|auth_session_cookie|ep_count=64` | Session Cookie Forgery & Credential Brute Force on Authentication API | `identity_access` | `mitigated` | `verified` | 0.95 | `high` | `low` |
| `self|untrusted_repo_acquisition|zip_git_sandbox` | Arbitrary Code Execution, Symlink Escape, or Zip Bomb via Analyzed Repository Inputs | `deployment_env` | `mitigated` | `verified` | 0.95 | `critical` | `low` |
| `self|llm_prompt_injection_and_secret_exfiltration` | Indirect Prompt Injection & Secret/PII Exfiltration via LLM Gateway | `design_code` | `mitigated` | `verified` | 0.90 | `critical` | `low` |
| `self|multi_tenant_data_isolation_and_backup_acl` | Cross-Tenant Data Exposure or RLS Bypass Across Database Operations & Restores | `data` | `mitigated` | `verified` | 0.95 | `critical` | `low` |
| `self|compose_exposure|deploy_facts=7_sem_facts=3` | External Network Exposure & Credential Hygiene in Compose Deployment Stack | `deployment_env` | `mitigated` | `verified` | 0.85 | `high` | `low` |

### self|auth_session_cookie|ep_count=64: Session Cookie Forgery & Credential Brute Force on Authentication API

Platform exposes 64 HTTP endpoints including POST /auth/login. Reviewed semgrep session.cookie_flags signal on double-submit tmp_csrf cookie (httponly=False intentionally for SPA header reflection while tmp_session enforces httponly=True, samesite='lax', secure=auth.cookie_secure, Argon2id hashing, and rate limiting).

- **Controls:** MIT-AUTHN-STRONG, ASVS-3.4.1, RateLimitedError-login-limiter
- **Tags:** CWE-287, CWE-1004, OWASP-API2, STRIDE:S
- **Evidence:** backend/src/tmp/api/routers/auth.py:35-70, backend/src/tmp/core/model/auth.py:21-30

### self|untrusted_repo_acquisition|zip_git_sandbox: Arbitrary Code Execution, Symlink Escape, or Zip Bomb via Analyzed Repository Inputs

Untrusted repositories uploaded as ZIP or cloned over git could include malicious build scripts, symlinks, or high-ratio zip payloads. Platform strictly forbids repo execution, parses static AST only, enforces path containment, compression ratios, and non-root read-only worker container limits.

- **Controls:** MIT-SANDBOX-ISOLATION, FR-C-2-limits, deploy-worker-ingest-hardening
- **Tags:** CWE-94, CWE-22, CWE-409, STRIDE:E
- **Evidence:** backend/src/tmp/ingestion/code/acquire.py:178-230, backend/src/tmp/ingestion/code/acquire.py:305-315, deploy/docker-compose.yml:48-63

### self|llm_prompt_injection_and_secret_exfiltration: Indirect Prompt Injection & Secret/PII Exfiltration via LLM Gateway

Adversarial strings inside analyzed code or docs attempt </data> boundary breakout, forged evidence IDs, or secret leakage. Prompts neutralize <data> tags across both data blocks and template variables with per-call random nonces, disable tools (allow_tools=False), run detect-secrets/regex Redactor beforehand, and enforce JSONSchema + evidence-ID resolution + confidence caps + metadata_only redacted logging.

- **Controls:** MIT-LLM-NONCE-BOUNDARY, FR-L-4-redaction, metadata-only-json-logging
- **Tags:** OWASP-LLM01, OWASP-LLM06, CWE-200, STRIDE:T
- **Evidence:** backend/src/tmp/core/llm/prompts.py:67-152, backend/src/tmp/core/llm/gateway.py:166-228, backend/src/tmp/core/common/redaction.py:73-111, backend/src/tmp/core/common/logging.py:16-38

### self|multi_tenant_data_isolation_and_backup_acl: Cross-Tenant Data Exposure or RLS Bypass Across Database Operations & Restores

Shared multi-tenant PostgreSQL schema requires tenant_id enforcement across every query and across backup/restore recovery cycles. Enforced via non-bypass role tmp_runtime (NOSUPERUSER NOBYPASSRLS), row-level security policies on all tenant tables, and grant-preserving pg_dump/pg_restore scripts.

- **Controls:** MIT-POSTGRES-RLS, FR-A-6-tenant-rls, grant-preserving-pg-restore
- **Tags:** CWE-639, CWE-284, NIST-AC-3, STRIDE:I
- **Evidence:** deploy/postgres/init.sql:5-11, deploy/scripts/backup.sh:1-29, deploy/scripts/restore.sh:1-34

### self|compose_exposure|deploy_facts=7_sem_facts=3: External Network Exposure & Credential Hygiene in Compose Deployment Stack

Deployment artifact analysis identified compose port exposure (deploy.exposure=internet) and env-based DB secret configuration. Mitigated via segmented compose networks (backend_internal/git_egress/llm_egress), mandatory explicit TMP_DB_PASSWORD fail-fast checks, and TLS edge termination in Caddyfile.

- **Controls:** MIT-NETWORK-SEGMENTATION, Caddy-TLS-Reverse-Proxy
- **Tags:** CWE-284, CWE-319, STRIDE:I
- **Evidence:** deploy/docker-compose.yml:1-116, deploy/Caddyfile:1-15

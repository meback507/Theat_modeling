# Third-Party Dependencies and Licenses

Policy (`NFR-13`, `AGENTS.md`): Every runtime, development, and knowledge-base dependency must be recorded here with its exact installed version, license, and purpose. No dependency or third-party rule/KB pack may be added without license review. Baseline policy avoids strong copyleft (`GPL`/`AGPL`) unless explicitly approved.

Lockfiles: `backend/requirements.lock` and `frontend/package-lock.json`.

## Backend Python Dependencies (Step 0)

| Package | Version | License | Scope | Purpose |
|---|---|---|---|---|
| fastapi | 0.165.0 | MIT | runtime | REST API framework and OpenAPI generation |
| pydantic | 2.14.4 | MIT | runtime | Boundary schema validation and typed config models |
| uvicorn | 0.54.0 | BSD-3-Clause | runtime | ASGI server for FastAPI |
| pyyaml | 6.0.4 | MIT | runtime | Configuration (`defaults.yaml`) and rule/prompt metadata parsing |
| celery | 5.7.0 | BSD-3-Clause | runtime | Background task orchestration (`worker`) |
| httpx | 0.28.1 | BSD-3-Clause | runtime/test | FastAPI `TestClient` transport and CLI HTTP client |
| sqlalchemy | 2.1.9 | MIT | runtime | ORM and typed SQL composition |
| alembic | 1.20.1 | MIT | runtime | Reversible database schema migrations |
| psycopg | 3.3.9 | LGPL-3.0-only | runtime | PostgreSQL 16 driver |
| psycopg-binary | 3.3.9 | LGPL-3.0-only | runtime | Prebuilt PostgreSQL C/binary bindings |
| argon2-cffi | 25.1.0 | MIT | runtime | Argon2id password hashing (`FR-A-1`) |
| pyotp | 2.12.1 | MIT | runtime | Optional TOTP two-factor verification (`FR-A-1`) |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | runtime | AES-256-GCM encryption for stored TOTP secrets |
| litellm | 1.111.0 | MIT | runtime | Provider-agnostic LLM gateway (cloud and OpenAI-compatible) |
| jsonschema | 4.26.0 | MIT | runtime | Schema-constrained LLM output validation |
| detect-secrets | 1.5.0 | Apache-2.0 | runtime | Secret detection and redaction before external LLM calls |
| python-multipart | 0.0.34 | Apache-2.0 | runtime | Streaming multipart file upload parser for FastAPI |
| defusedxml | 0.7.1 | PSFL | runtime | XXE-safe XML parser for draw.io diagrams (`FR-D-1`) |
| redis | 7.4.1 | MIT | runtime | Celery broker/result backend and optional SSE pub/sub transport |
| tree-sitter | 0.27.0 | MIT | runtime | Incremental multi-language AST parser bindings (`FR-C-3`) |
| tree-sitter-python | 0.25.0 | MIT | runtime | Python grammar for tree-sitter AST extraction (`FR-C-3`) |
| tree-sitter-java | 0.23.5 | MIT | runtime | Java grammar for Spring Boot AST extraction (`FR-C-5`) |
| pytest | 9.2.0 | MIT | dev | Unit and integration test runner |
| pytest-cov | 7.1.0 | MIT | dev | Coverage reporting (>=80% gate) |
| ruff | 0.17.6 | MIT | dev | Linter and formatter |
| mypy | 1.20.2 | MIT | dev | Static type checker (`strict` on `tmp.core.*`) |
| types-PyYAML | 6.0.12.20261122 | Apache-2.0 | dev | Type stubs for PyYAML |
| types-jsonschema | 4.26.0.20261006 | Apache-2.0 | dev | Type stubs for jsonschema |
| import-linter | 2.17 | BSD-2-Clause | dev | Module architecture boundary enforcement |
| bandit | 1.9.4 | Apache-2.0 | dev | Static security analysis for backend code |
| pip-audit | 2.10.1 | Apache-2.0 | dev | Known vulnerability audit for Python dependencies |
| testcontainers | 4.15.0 | Apache-2.0 | dev | Ephemeral PostgreSQL containers for integration tests |
| hypothesis | 6.170.17 | MPL-2.0 | dev | Property-based testing for canonical model keys and hashing |

## Frontend JavaScript / TypeScript Dependencies (Step 0)

| Package | Version | License | Scope | Purpose |
|---|---|---|---|---|
| react | 19.3.1 | MIT | runtime | UI component library |
| react-dom | 19.3.1 | MIT | runtime | React DOM renderer |
| vite | 8.3.8 | MIT | dev | Build tool and dev server |
| @vitejs/plugin-react | 6.3.0 | MIT | dev | Vite React plugin |
| typescript | 6.0.3 | Apache-2.0 | dev | Strict static typing |
| eslint | 10.15.0 | MIT | dev | JavaScript/TypeScript linter |
| @eslint/js | 10.0.1 | MIT | dev | Core ESLint recommended rules |
| typescript-eslint | 8.74.0 | MIT | dev | TypeScript ESLint parser and rules |
| eslint-plugin-react-hooks | 7.1.1 | MIT | dev | React hooks lint rules |
| eslint-plugin-react-refresh | 0.5.8 | MIT | dev | Vite HMR lint safety |
| globals | 17.14.0 | MIT | dev | Global identifier sets for flat ESLint config |
| jsdom | 31.0.1 | MIT | dev | Browser DOM test environment |
| vitest | 5.1.2 | MIT | dev | Frontend unit test runner |
| @testing-library/react | 16.3.3 | MIT | dev | React component testing utilities |
| @testing-library/jest-dom | 8.0.0 | MIT | dev | DOM assertion matchers |
| @testing-library/user-event | 14.6.13 | MIT | dev | Accessible user interaction simulation |
| @types/react | 19.3.2 | MIT | dev | TypeScript definitions for React |
| @types/react-dom | 19.3.0 | MIT | dev | TypeScript definitions for ReactDOM |
| @types/node | 26.6.10 | MIT | dev | TypeScript definitions for Node build/test configs |
| lucide-react | 1.81.0 | ISC | runtime | Icon set matching 06-UI-DESIGN-SYSTEM |
| @fontsource/ibm-plex-sans | 5.3.0 | OFL-1.1 | runtime | Self-hosted IBM Plex Sans weights 400, 500, 600 |
| @fontsource/jetbrains-mono | 5.3.0 | OFL-1.1 | runtime | Self-hosted JetBrains Mono tabular figures font |
| @tanstack/react-virtual | 3.14.28 | MIT | runtime | Row virtualization for 5,000+ item tables |
| tailwindcss | 4.3.5 | MIT | dev | Utility CSS compiler driven by CSS variables |
| @tailwindcss/vite | 4.3.5 | MIT | dev | Vite integration plugin for Tailwind CSS v4 |
| axe-core | 4.14.1 | MPL-2.0 | dev | Automated WCAG 2.2 AA accessibility assertions |
| @playwright/test | 1.65.1 | Apache-2.0 | dev | End-to-end browser test runner |
| monaco-editor | 0.58.0 | MIT | runtime | Read-only source & artifact evidence viewer (`05-TECH-STACK`, Step F3) |
| @xyflow/react | 13.0.3 | MIT | runtime | Interactive model graph canvas & trust-boundary groups (`05-TECH-STACK`, Step F4) |
| elkjs | 0.12.2 | EPL-2.0 (elected over GPL-3.0-or-later) | runtime | Hierarchical layered graph auto-layout via bundled `elk.bundled.js` (`DEC-0035`) |

## Knowledge Base & Rule Packs

All starter Knowledge Base seed records in `backend/kb/` contain **codes, short official titles, and brief original paraphrased descriptions only** (no copied upstream prose), and all starter YAML threat rules under `backend/rules/` are authored originally for the Threat Modeling Platform.

| Source ID | Standard / Catalog | Version | License / Terms | Scope / Use |
|---|---|---|---|---|
| `cwe` | MITRE CWE Identifiers & Titles | 4.16 (curated index) | CWE Terms / BSD-style identifier index | Weakness classification tags (`FR-K-1`) |
| `capec` | MITRE CAPEC Identifiers & Titles | 3.9 (curated index) | CAPEC Terms / identifier index | Attack pattern tags (`FR-K-1`) |
| `attack_enterprise` | MITRE ATT&CK Enterprise Techniques | v16 (curated index) | Apache-2.0 (MITRE ATT&CK) | Enterprise adversary technique tags (`FR-K-1`) |
| `attack_cloud` | MITRE ATT&CK Cloud Matrix | v16 (curated index) | Apache-2.0 (MITRE ATT&CK) | Cloud adversary technique tags (`FR-K-1`) |
| `atlas` | MITRE ATLAS AI Threat Matrix | 4.7 (curated index) | Apache-2.0 (MITRE ATLAS) | AI/ML adversarial technique tags (`FR-K-1`) |
| `owasp_top10` | OWASP Top 10 Web Application Risks | 2021 (curated index) | CC-BY-SA-4.0 (codes/titles only) | Web application risk taxonomy tags (`FR-K-1`) |
| `owasp_api` | OWASP API Security Top 10 | 2023 (curated index) | CC-BY-SA-4.0 (codes/titles only) | API security taxonomy tags and rule group (`FR-K-1`) |
| `owasp_llm` | OWASP Top 10 for LLM Applications | 2025 (curated index) | CC-BY-SA-4.0 (codes/titles only) | LLM security taxonomy tags (`FR-K-1`) |
| `owasp_asvs` | OWASP Application Security Verification Standard | 4.0.3 (curated index) | CC-BY-SA-4.0 (control IDs/titles only) | Verification requirement and control refs (`FR-K-1`) |
| `linddun` | LINDDUN Privacy Threat Taxonomy | v2.0 (curated index) | CC-BY-4.0 (KU Leuven DistriNet, codes/titles only) | Privacy threat category tags (`FR-K-1`) |
| `nist_800_53` | NIST SP 800-53 Security & Privacy Controls | Rev 5.1.1 (curated index) | Public Domain (NIST, control IDs/titles only) | Control mapping references (`FR-K-1`) |
| `cis_controls` | CIS Critical Security Controls | v8.1 (curated index) | CIS Terms (safeguard IDs/titles only) | Control mapping references (`FR-K-1`) |
| `csa_ccm` | CSA Cloud Controls Matrix | v4.0 (curated index) | CC-BY-4.0 (control IDs/titles only) | Cloud control mapping references (`FR-K-1`) |
| `mitigations` | Threat Modeling Platform Starter Mitigations | 1.0.0 | Project-authored (Apache-2.0 / internal) | Canonical control library linked to ASVS/NIST/CIS (`10-KNOWLEDGE-RULES.md` §5) |

*(Exploit intelligence imports such as EPSS and CISA KEV remain user-imported in Step 29 / Vulnerability Context.)*

## Phase 5 Lockfile & Vulnerability Reconciliation (Step 47)

- **Python dependencies (`backend/requirements.lock`):** Audited via `pip_audit` (`0` known vulnerabilities across runtime and dev lockfile dependencies). Key cryptography/hardening packages (`cryptography 50.0.2`, `argon2-cffi 25.1.0`, `pyotp 2.9.0+`, `defusedxml 0.7.1`, `detect-secrets 1.5.0`) remain pinned and verified under compatible OSS licenses (`Apache-2.0`, `BSD-3-Clause`, `MIT`, `PSF-2.0`).
- **Frontend transitive security overrides (`frontend/package.json` & `frontend/package-lock.json`):**

| Package | Version | License | Scope | Purpose |
|---|---|---|---|---|
| `dompurify` | 3.5.1 (via npm `overrides`) | MPL-2.0 OR Apache-2.0 | runtime (transitive via `monaco-editor@0.58.0`) | Patched HTML/Markdown sanitizer resolving `GHSA-qm7q-q8h9-jg8q` and `GHSA-hrxw-jjj6-2g2j` without downgrading `monaco-editor` (`DEC-0067`) |
| `cross-spawn` | 7.1.2 (lockfile bump) | MIT | dev (transitive via `eslint`) | Patched process spawning dependency resolving `GHSA-ghv9-86vm-4v8m`, `GHSA-m6qr-m48x-3xhh`, and `GHSA-w3gc-668g-rf8f` |
| `minimatch` | 11.0.10 (lockfile bump) | ISC | dev (transitive via `eslint` / `typescript-eslint`) | Patched glob matcher resolving `GHSA-3924-r96c-gp9w` |

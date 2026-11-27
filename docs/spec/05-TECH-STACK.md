# 05. Technology Stack

Rule: use the latest stable release of each item at build time and pin exact versions in lockfiles. Record every dependency (name, version, license, purpose) in `THIRD_PARTY.md`. Licenses below are from general knowledge and must be re-verified when the dependency is added.

## 1. Choices

### Backend
| Concern | Choice | Reason |
|---|---|---|
| Language | Python 3.12+ | Best ecosystem for parsing, security tooling, LLM libraries |
| API | FastAPI + Pydantic v2 | Typed contracts, automatic OpenAPI |
| ORM and migrations | SQLAlchemy 2 + Alembic | Mature, supports RLS patterns |
| Database | PostgreSQL 16+ with `citext`, `pgcrypto` | JSONB, RLS, recursive queries for graph traversal |
| Queue and cache | Redis + Celery | Widely understood, retries and timeouts |
| Artifact store | Filesystem behind an interface; S3-compatible (MinIO) optional | Standalone by default |
| Code parsing | tree-sitter (py-tree-sitter with language grammars) | Multi-language syntax trees |
| Security facts | Semgrep CLI engine with project-owned rules in `rules/` | Source-to-sink and pattern rules. Do not bundle third-party rule packs without a license review (some registry rules carry restrictive terms). CodeQL only as an optional extra after license review |
| IaC parsing | python-hcl2 (Terraform), PyYAML (Kubernetes, Compose, CloudFormation), a Dockerfile parser | Deterministic environment facts |
| Diagram parsing | lxml (draw.io XML), custom Mermaid and PlantUML parsers, Structurizr DSL parser, OTM JSON schema validation | Deterministic |
| API specs | OpenAPI parsing and validation library; GraphQL SDL parser | Endpoint facts |
| Documents | python-docx, a PDF text extractor | Text for LLM extraction |
| LLM access | LiteLLM (provider abstraction) + Pydantic schemas (and Instructor-style validation) | Cloud and self-hosted models via one interface |
| Secrets and PII redaction | detect-secrets plus pattern rules; Presidio optional for PII | Redaction before external calls |
| Reports | Jinja2 templates; WeasyPrint (PDF); python-docx (DOCX) | Offline report generation |
| Auth | argon2-cffi, pyotp, Authlib (OIDC later) | Local accounts first |
| Observability | structlog, OpenTelemetry, prometheus-client | Logs, traces, metrics |
| Testing | pytest, pytest-cov, hypothesis, testcontainers, respx or vcr-style recorded LLM fixtures | Isolated, repeatable |
| Quality | ruff, mypy (strict for `core/`), import-linter, bandit, pip-audit | Boundary enforcement and hygiene |

### Frontend
| Concern | Choice | Reason |
|---|---|---|
| Framework | React + TypeScript (strict) + Vite | SPA, fast builds |
| Routing and data | TanStack Router, TanStack Query | Typed routes, cache and mutations |
| Components | Radix UI primitives with shadcn/ui-style components owned in the repo | Accessible, themeable, no lock-in |
| Styling | Tailwind CSS with design tokens as CSS variables | Token-driven (see `06-UI-DESIGN-SYSTEM.md`) |
| Tables | TanStack Table + TanStack Virtual | Large, filterable, virtualized tables |
| Graph canvas | React Flow (xyflow) with elkjs auto-layout | Model graph and DFD views |
| Code and evidence viewer | Monaco editor (read-only, decorations for evidence ranges) | Real code viewing |
| Charts | Recharts (or visx) | Coverage and metrics |
| Forms | react-hook-form + zod | Typed validation |
| State | Zustand for UI state only; server state in TanStack Query | Clear separation |
| Icons | lucide-react | Consistent set |
| Fonts | IBM Plex Sans and JetBrains Mono, self-hosted | No third-party font requests |
| Testing | Vitest, Testing Library, Playwright, axe-core | Unit, component, e2e, accessibility |
| API client | Generated from OpenAPI (openapi-typescript) | Contract-first |

### Infrastructure
| Concern | Choice |
|---|---|
| Packaging | Docker images; `docker-compose.yml` for one machine; Helm chart later |
| CI for this repo | Any CI; pipeline defined as scripts in `ci/` (lint, types, tests, import-linter, evaluation smoke) |
| Reverse proxy | Caddy or Nginx in compose, TLS terminated there |
| Self-hosted LLM (optional) | vLLM or Ollama, exposed as an OpenAI-compatible endpoint |

## 2. Repository layout

```
repo/
  AGENTS.md  DECISIONS.md  CHANGELOG.md  THIRD_PARTY.md  README.md
  docs/spec/                 # this package
  backend/
    pyproject.toml  alembic/  config/defaults.yaml
    src/tmp/
      core/{common,model,llm,kb}/
      ingestion/{code,artifacts}/
      engine/  verification/  review/  outputs/
      vuln/                  # separate module
      estate/                # P4
      adapters/{jira,defectdojo,sonarqube}/   # optional
      api/{routers,deps,schemas}/  cli/
      workers/               # celery app and tasks
    rules/{stride,owasp_api,cwe_patterns,graph_queries,semgrep}/
    prompts/                 # versioned prompt files (see 09-LLM-PROMPTS.md)
    kb/                      # knowledge-base import scripts and data manifests
    tests/{unit,integration,eval,fixtures}/
  frontend/
    src/{app,routes,features,components,design,lib,api}/
    e2e/
  deploy/{docker-compose.yml,helm/,Caddyfile}
  eval/{benchmarks,gold,metrics}/
  ci/
```

## 3. Configuration

Environment variables (all have defaults in `config/defaults.yaml`; secrets read from `*_FILE` variables).

| Variable | Purpose |
|---|---|
| `TMP_DATABASE_URL` | Postgres connection |
| `TMP_REDIS_URL` | Queue and cache |
| `TMP_ARTIFACT_URI` | `file:///data/artifacts` or `s3://...` |
| `TMP_SECRET_KEY_FILE` | Signing and encryption key |
| `TMP_LLM_PROVIDERS` | JSON list of providers with job-class model mapping |
| `TMP_LLM_REDACTION_REQUIRED` | `true` by default for external providers |
| `TMP_LLM_LOG_MODE` | `full`, `metadata_only` |
| `TMP_RUN_TOKEN_BUDGET`, `TMP_RUN_COST_BUDGET_USD` | Per-run limits |
| `TMP_GIT_ALLOWLIST` | Allowed Git hosts |
| `TMP_INGEST_LIMITS` | Size, file count, depth, timeout |
| `TMP_FEATURES` | `vuln_context`, `estate`, `vision_input`, `rule_learning` |
| `TMP_RETENTION_DAYS` | Default retention |

LLM job class mapping example:
```yaml
llm:
  job_classes:
    extraction:  {provider: primary, model: <small-model>, max_tokens: 2000, temperature: 0}
    reasoning:   {provider: primary, model: <large-model>, max_tokens: 6000, temperature: 0.2}
    vision:      {provider: primary, model: <vision-model>, max_tokens: 3000, temperature: 0}
    reporting:   {provider: primary, model: <mid-model>, max_tokens: 4000, temperature: 0.3}
```

## 4. docker-compose services

| Service | Image or build | Notes |
|---|---|---|
| `web` | frontend static build behind proxy | TLS at proxy |
| `api` | backend image | Runs migrations on start (opt-in flag) |
| `worker-ingest` | backend image, ingestion queue | Read-only root filesystem, non-root user, memory and CPU limits, network limited to Git allowlist |
| `worker-engine` | backend image, engine and verification queues | Can reach the LLM endpoint |
| `postgres` | postgres | Volume, init script for extensions and RLS role |
| `redis` | redis | Persistence off for cache, on for queue if desired |
| `minio` | optional | Only when S3 interface needed |
| `llm` | optional vLLM or Ollama | For offline mode |

## 5. Security baseline for the platform
- OWASP ASVS Level 2 as checklist; run `bandit`, `pip-audit`, `npm audit` in CI.
- Content-Security-Policy strict; no inline scripts; same-origin API; CSRF protection for cookie sessions; secure, httponly, samesite cookies.
- Rate limiting on auth endpoints and uploads.
- Upload parsing in the sandbox worker, never in the API process.

## 6. Why these choices (feasibility)
- Python plus tree-sitter plus Semgrep engine gives deterministic extraction without writing parsers for each language.
- LiteLLM-style abstraction keeps the cloud versus self-hosted decision open.
- Postgres alone covers relational, JSON and graph-traversal needs for v1; a graph database is considered only if recursive queries become a bottleneck in P3 or P4.
- A repo-owned component library on Radix and Tailwind avoids vendor lock-in and allows the custom provenance visuals the design requires.

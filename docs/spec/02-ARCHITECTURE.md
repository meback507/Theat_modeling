# 02. Architecture

## 1. Principles
1. Deterministic first, LLM second, validation always.
2. Every fact has provenance, evidence and confidence.
3. Unknown is never absent.
4. One canonical model; application, cloud and estate are domain packs.
5. One deduplicated threat register; frameworks are tags.
6. Human review where it is cheapest and most valuable.
7. The platform is itself threat-modeled.
8. An evaluation harness gates releases.
9. Standalone: external systems are optional adapters.

## 2. Logical view

```
+---------------------------- Clients ---------------------------------+
| Web UI | REST API | CLI (tmp) | CI mode (any CI) | IDE/MCP (later)   |
+------------------------------+---------------------------------------+
                               |
+---------------------- API service (FastAPI) -------------------------+
| auth, RBAC, tenant context, validation, audit, OpenAPI                |
+--------+------------------------------------------+------------------+
         |                                          |
  Orchestrator (run state machine)            Query services
         |                                    (register, model, diff,
   +-----+-------------+----------+--------+   coverage, exports)
   |           |       |          |        |
 Ingestion  Model    Threat   Verification  Vuln Context (separate module)
 workers    service  engine   service       workers
   |           |       |          |        |
   +-----------+---+---+----------+--------+
                   |
        LLM Gateway | Knowledge Base | Rule Packs
                   |
   Postgres | Artifact store (filesystem or S3) | Redis (queue, cache)
```

## 3. Modules and boundaries

| Module (package) | Responsibility | May import | Must not import |
|---|---|---|---|
| `core/model` | Canonical model, versions, validation, graph queries | `core/common` | `ingestion`, `engine`, `vuln` |
| `core/llm` | Gateway, redaction, prompts registry, cache, budgets | `core/common` | all feature modules |
| `core/kb` | Knowledge base, rule loading, mappings | `core/common` | feature modules |
| `ingestion/code` | Approach 1 pipeline and adapters | `core/*` | `engine`, `vuln` |
| `ingestion/artifacts` | Approach 2 parsers and normalizer | `core/*` | `engine`, `vuln` |
| `engine` | Candidate generation, reasoning, dedupe, risk, controls | `core/*` | `ingestion`, `vuln` |
| `verification` | Evidence checks, verifier, propagation, stability | `core/*` | `ingestion`, `vuln` |
| `review` | Lifecycle, comments, requirements, audit views | `core/*` | `vuln` |
| `outputs` | Exports, reports, DFD rendering | `core/*`, `review` | `vuln` |
| `vuln` | Findings import, mapping, assessment, VEX | `core/*` (read-only on model snapshots) | `ingestion`, `engine`, `review` |
| `estate` (P4) | Estate ingestors, attack paths | `core/*` | `vuln` |
| `adapters/*` | Optional Jira, DefectDojo, SonarQube | `core/*`, public API only | internal tables |
| `api` | HTTP layer | any service via interfaces | direct SQL |
| `cli` | `tmp` client | HTTP API only | server packages |

Boundary tests (import-linter) enforce this table in CI.

## 4. Run orchestration

A run is one execution of the pipeline for a project and input set. State machine:

```
created -> queued -> ingesting -> modeling -> awaiting_gate -> threat_generation
 -> verifying -> scoring -> completed
Any stage -> failed (with stage, error code) | cancelled | budget_exceeded
awaiting_gate -> threat_generation (on approval or skip)
```

Rules:
- Stages are idempotent and keyed by (run_id, stage, input_hash); a restart resumes from the last completed stage.
- Each stage writes a `run_stage` record: start, end, status, counts, tokens, cost, warnings.
- The orchestrator never holds state in memory; state is in Postgres.
- Workers acquire jobs from the Redis queue; each job has a timeout and a retry policy with backoff.

### Pipeline per approach
**Approach 1:** acquire -> inventory -> adapters -> security facts -> deployment artifacts -> gap fill -> assemble -> gap questions -> gate -> threats.
**Approach 2:** parse -> normalize -> extract from documents -> assemble -> gap questions -> gate -> threats.
**Shared threat stage:** candidates -> contextual reasoning (per component and boundary) -> abuse cases -> verify -> merge and dedupe -> risk -> controls and tests -> coverage.

## 5. Canonical model summary
See `03-DATA-MODEL.md`. Key idea: nodes (components, data stores, actors, boundaries, entry points, dependencies, environment items), edges (flows, calls, trust, containment, permission), facts attached to any node or edge, and threats targeting nodes, edges or paths. Everything carries the provenance envelope.

## 6. Two-tier context for LLM stages
- Tier 1: a compact graph slice (JSON) with facts and candidate threats.
- Tier 2: evidence excerpts retrieved by pointer (file range or document passage) only when the prompt requires depth.
Prompts never receive whole repositories. Slice size limits and token budgets are enforced in the gateway.

## 7. Extraction ladder
1. Framework adapters (Python, Java first).
2. Generic structural analysis (tree-sitter, bundled Semgrep-style rules, OpenAPI, ingress and gateway config).
3. LLM extraction on small slices with schema-constrained output.
4. Rule learning (P3): LLM-proposed rules, tested, human-approved.
Each run records which tier produced each fact.

## 8. Verification layer
Components: schema and consistency validator, evidence checker, LLM verifier on slices, verified-absence records, cross-source checker, confidence propagation, stability sampler, contradiction detector, injection and output sanitizers. A threat becomes Verified, Plausible or Needs information. See FR-V.

## 9. Vulnerability Context module
- Independent package, API namespace `/api/v1/vuln`, tables prefixed `vuln_`, feature flag `feature.vuln_context`.
- Reads a frozen snapshot of a model (copy into `vuln_context_snapshots`) so later model edits never alter past decisions.
- Pipeline: import -> normalize -> group -> map -> assess -> explain -> review -> export.
- No writes to model tables; no imports from model feature modules except through `core/model` read interfaces.
- Downgrade guard implemented as a domain service with its own tests (FR-X-9).

## 10. Estate feature (P4)
Same `core`, new domain pack `estate`: ingestors, node and edge types, attack-path engine (graph traversal in SQL recursive queries first, graph database only if needed), coverage map. Applications appear as opaque assets.

## 11. Deployment

| Mode | Contents |
|---|---|
| Single machine | docker-compose: `web`, `api`, `worker`, `postgres`, `redis`, optional `minio`, optional `llm` (self-hosted server) |
| Scaled | Helm chart: separate deployments for api and workers, managed Postgres and Redis, object storage |
Workers for ingestion run as a separate service account with CPU, memory and time limits, a read-only root filesystem and no network except the Git host allowlist.

## 12. Cross-cutting
- **Tenancy:** `tenant_id` on all tables; Postgres row-level security keyed on a session variable set per request.
- **Security:** see section 13 and NFR-1 to NFR-3.
- **Configuration:** environment variables with defaults in `config/defaults.yaml`; secrets from files or a secret manager; no secrets in the database in plain text.
- **Observability:** structured logs, OpenTelemetry traces, Prometheus metrics, per-run cost and token dashboard.
- **Caching:** LLM cache keyed by hash(input slice, prompt ID and version, model, parameters).
- **Feature flags:** `feature.vuln_context`, `feature.estate`, `feature.vision_input`, `feature.rule_learning`.

## 13. Platform threat model (summary)
| Threat | Mitigation |
|---|---|
| Source code exfiltration | Encryption, per-project RBAC, retention limits, metadata-only logging option |
| Prompt injection via repository text | Data and instruction separation, tool-less extraction calls, schema-constrained output, sanitization |
| Malicious repositories (zip bombs, symlinks, traversal, hooks) | Limits, sandbox, no execution |
| Repository credential theft | Vault or encrypted store, short-lived tokens, read-only scopes |
| Cross-tenant access | Row-level security, tenant-scoped cache keys and queues |
| LLM provider exposure | Redaction, zero-retention agreements or self-hosting |
| Poisoned rule packs or KB | Hash manifests, review, version pinning |
| Threat models reveal weaknesses | Treat as sensitive; export audit; per-project access |
| Resource exhaustion | Size limits, quotas, budgets, timeouts |
| SSRF through fetched URLs | Allowlist for Git hosts; no URL fetching from repo content |

## 14. Failure behavior
- LLM unavailable: stages needing it end `blocked_llm`; deterministic stages continue; UI shows capability loss (FR-L-8).
- Validation failure after retries: item marked `unknown` with reason; run continues with a warning.
- Budget exceeded: run ends `budget_exceeded`; partial results are kept and labeled.
- Worker crash: resume from last completed stage.

# 01. Software Requirements Specification (SRS)

Version 1.0. Priorities: M = must, S = should, C = could. Phases: P0 foundation, P1 application MVP (codebase), P2 artifacts and environment, P2b Vulnerability Context, P3 cloud pack, P4 IT estate, P5 hardening.

## 1. Purpose and scope

### 1.1 Purpose
Define the requirements for a standalone platform that produces evidence-backed, verifiable threat models for applications and IT estates, and ranks scanner findings in the context of a threat model.

### 1.2 Product scope
In scope: the three feature areas in `README.md`, the shared core (canonical model, LLM gateway, knowledge base, verification, review workflow, exports), a web UI, a REST API and a CLI.
Out of scope: running scanners, penetration testing, runtime agents, live cloud scanning, billing, marketplace, tenant self-service onboarding.

### 1.3 Definitions
| Term | Meaning |
|---|---|
| Canonical model | The typed graph of components, flows, boundaries, data, actors, controls and facts for one system |
| Fact | A single security-relevant observation with provenance, evidence, confidence and status |
| Evidence | A pointer to where a fact came from (file and lines, diagram element, document passage) |
| Confirmation gate | Human review of low-confidence or high-impact facts before threats are generated |
| Threat register | The deduplicated list of threats for a model version |
| Snapshot | A frozen, read-only copy of a model version |
| OTM | Open Threat Model format, used as the base for import and export |
| Layer (360) | One of nine coverage areas: business context, design and code, data, identity and access, APIs and integrations, supply chain, deployment environment, operations, AI components |
| Finding | One scanner result (SAST, DAST, SCA, IaC) |

### 1.4 Users
| Role | Description | Key permissions |
|---|---|---|
| Admin | Runs the platform | Users, settings, LLM config, retention, all projects |
| Security Lead | Owns models and signs off | Approve gate, accept risk, sign off downgrades, all project actions |
| Analyst | Builds and reviews models | Create projects, run analyses, review threats |
| Viewer | Reads results | Read-only on assigned projects |
| CI Client | Automated caller | API token, upload inputs, start runs, read results |

### 1.5 Operating environment
Docker on Linux, macOS or Windows; modern evergreen browsers; optional self-hosted LLM server on the network; Git hosts reachable over HTTPS or SSH when cloning is used.

### 1.6 Constraints and assumptions
- The only mandatory external dependency is an LLM endpoint (cloud or self-hosted). A rules-only mode (FR-L-8) works without one with reduced capability.
- Analyzed repositories are never executed (NFR-2).
- Default first stacks: Python and Java. Adapter interface is generic (FR-C-5).
- Third-party content (knowledge bases, rule packs) is imported only after license review (FR-K-4).

## 2. Functional requirements

### 2.1 Access and administration (FR-A, FR-S)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-A-1 | Local accounts with argon2-hashed passwords and optional TOTP | M | P0 |
| FR-A-2 | OIDC login (generic provider) behind an adapter | S | P5 |
| FR-A-3 | Roles: Admin, Security Lead, Analyst, Viewer; per-project role assignment | M | P0 |
| FR-A-4 | API tokens for CI Client with scopes and expiry | M | P1 |
| FR-A-5 | Every state-changing action writes an immutable audit record (actor, action, target, time, diff summary) | M | P0 |
| FR-A-6 | All rows carry `tenant_id`; row-level security enforced in the database | M | P0 |
| FR-S-1 | Settings UI and API for LLM providers, models per job class, budgets, retention, risk matrix, enabled frameworks | M | P1 |
| FR-S-2 | Data retention policy per project (inputs, prompts, logs) with scheduled deletion | S | P2 |
| FR-S-3 | Health, readiness and version endpoints | M | P0 |
| FR-S-4 | Backup and restore instructions and scripts for database and artifact storage | S | P2 |

### 2.2 Projects and inputs (FR-P)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-P-1 | Create a project with: name, business purpose, scope (system, service, feature, or diff), exposure, data sensitivity, in-scope threat actors, compliance targets, chosen methodology, taxonomies and risk method | M | P1 |
| FR-P-2 | Mandatory-input validation per approach (see `README.md` input tables); block run start with a clear list of what is missing | M | P1 |
| FR-P-3 | Input registry: every uploaded or fetched input stored content-addressed with hash, size, source, time | M | P1 |
| FR-P-4 | Business rules input: user lists up to 20 invariants that must never be violated | M | P1 |
| FR-P-5 | Completeness score per 360 layer computed from evidence received, never from LLM confidence; layers without evidence show as "not assessed" | M | P1 |
| FR-P-6 | Gap questions generated for missing or low-confidence inputs, answerable in the UI; answers stored as human-sourced facts | M | P1 |
| FR-P-7 | Project duplication and archive | C | P2 |
| FR-P-8 | Assumption register per project listing every inferred (non-observed) fact for confirmation | M | P1 |

### 2.3 Approach 1: codebase ingestion (FR-C)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-C-1 | Acquire code from Git URL (HTTPS token or SSH key), zip upload, or local path; pin to a commit | M | P1 |
| FR-C-2 | Enforce limits: max size, file count, depth; reject symlinks leaving the repo, path traversal, git hooks, binary blobs above a threshold | M | P1 |
| FR-C-3 | Inventory languages, frameworks, build files and manifests using file heuristics and tree-sitter | M | P1 |
| FR-C-4 | Run in a sandboxed worker with no network except the configured Git host; no execution of repo code | M | P1 |
| FR-C-5 | Framework adapter interface: `detect()`, `entry_points()`, `auth_facts()`, `data_layer()`, `outbound_calls()`; ship adapters for Python (FastAPI, Flask, Django) and Java (Spring Boot) | M | P1 |
| FR-C-6 | Generic structural extraction when no adapter matches: OpenAPI files, route dumps, ingress and gateway config, container ports | M | P1 |
| FR-C-7 | Source-to-sink security facts using a bundled Semgrep-style engine with project-owned rules (untrusted input reaching queries, files, commands, templates, deserializers; where authentication and authorization checks occur) | M | P1 |
| FR-C-8 | Dependency extraction from manifests and lockfiles | M | P1 |
| FR-C-9 | Deployment artifact parsing (Dockerfile, Compose, Helm, Kubernetes manifests, Terraform, CloudFormation, CI config) into the environment profile | M | P1 |
| FR-C-10 | LLM gap fill on small code slices that earlier stages left unresolved, schema-constrained, with evidence pointers back to file and lines | M | P1 |
| FR-C-11 | Coverage report per run: percent of entry points recognized by adapter, generic rules, LLM, and unresolved | M | P1 |
| FR-C-12 | Verified-absence search records for missing controls (what patterns were searched, where) | M | P1 |
| FR-C-13 | Secret scan of the repository; found secrets raise a finding and are redacted from all downstream processing | M | P1 |
| FR-C-14 | Rule learning: LLM-proposed deterministic rules stored as drafts, activated only after tests pass and a human approves | C | P3 |

### 2.4 Approach 2: architecture and document ingestion (FR-D)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-D-1 | Parse draw.io XML, Mermaid, PlantUML, Structurizr DSL and OTM files into components, flows and boundaries | M | P2 |
| FR-D-2 | Parse OpenAPI 3.x and GraphQL schemas into endpoints, auth schemes and data shapes | M | P2 |
| FR-D-3 | Extract components, actors, flows, data classes and boundaries from text design documents (md, txt, docx, pdf text) with schema-constrained LLM output and evidence passages | M | P2 |
| FR-D-4 | Visio and Lucidchart export parsing | S | P3 |
| FR-D-5 | Image and PDF diagrams via a vision model; confidence capped at "low"; always routed to the confirmation gate | S | P3 |
| FR-D-6 | Normalizer proposes missing trust boundaries and flow attributes (protocol, authentication, data class), tagged as assumptions | M | P2 |
| FR-D-7 | Minimum viable model check: components, actors, flows, data classes present; otherwise ask the user | M | P2 |
| FR-D-8 | Hybrid mode: reconcile code-derived and artifact-derived models and report differences as design-versus-code findings | C | P5 |

### 2.5 Environment profile (FR-E)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-E-1 | Environment profile fields: hosting platform, network exposure, ingress path, runtime identity and permissions, secrets store, configuration management, CI/CD path to production, logging and monitoring, backup and recovery | M | P1 |
| FR-E-2 | Populate from deployment artifacts (FR-C-9), documents, and a short questionnaire; each field carries provenance | M | P1 |
| FR-E-3 | Profile is standalone per application; linking to an estate model is deferred | M | P1 |
| FR-E-4 | Link an application profile to IT Estate nodes by reference (inheritance of estate threats) | C | P5 |

### 2.6 Canonical model and versioning (FR-M)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-M-1 | Store the model as typed nodes, edges and facts as defined in `03-DATA-MODEL.md`; OTM-compatible core with namespaced extensions | M | P0 |
| FR-M-2 | Every node, edge and fact carries the provenance envelope (source type and extractor, evidence list, confidence value and band, status, first-seen and last-seen versions) | M | P0 |
| FR-M-3 | Immutable model versions; each node has a content hash | M | P1 |
| FR-M-4 | Diff between two versions: added, changed, removed nodes, facts and threats | M | P2 |
| FR-M-5 | Schema and consistency validator: flows need endpoints, entry points need an authentication fact (possibly unknown), datastores need a trust zone, no orphan nodes | M | P1 |
| FR-M-6 | Import and export OTM with provenance carried in extension fields | M | P2 |
| FR-M-7 | Incremental refresh: only nodes whose hash changed are re-analyzed on a re-run | S | P2 |

### 2.7 Confirmation gate (FR-G)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-G-1 | Build a ranked review queue: score = impact x (1 - confidence); includes internet-facing entry points, trust boundaries, authentication facts, sensitive data stores, cross-source disagreements | M | P1 |
| FR-G-2 | Reviewer actions: confirm, edit, reject, mark unknown; confirmed items become human-sourced and locked | M | P1 |
| FR-G-3 | Threat generation may start with an unconfirmed model only if the user chooses to skip; all outputs then carry an "unconfirmed model" label | M | P1 |
| FR-G-4 | Bulk confirm for items above a confidence threshold, with an undo | S | P2 |
| FR-G-5 | Show side-by-side evidence (code or diagram) for each queue item | M | P1 |

### 2.8 Threat engine (FR-T)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-T-1 | Deterministic candidate generation from rule packs: STRIDE per-element tables, CWE and CAPEC patterns, OWASP API Top 10 rules, graph-query rules | M | P1 |
| FR-T-2 | LLM contextual reasoning per component or trust boundary using only the graph slice, facts and candidates; adds missing threats and attack scenarios | M | P1 |
| FR-T-3 | Abuse-case pass using the project's business rules and workflows | M | P1 |
| FR-T-4 | Canonical threat key (target element, weakness class, attack vector); merge duplicates; frameworks attach as tags | M | P1 |
| FR-T-5 | Methodology and taxonomy selection per project; one register regardless of selections | M | P1 |
| FR-T-6 | Risk scoring: default qualitative matrix; optional DREAD or CVSS-style; LLM proposes factor values with rationale, score computed deterministically, human override recorded | M | P1 |
| FR-T-7 | Control mapping to the mitigation library (ASVS, NIST 800-53, CIS); control presence read from facts; residual risk computed | M | P1 |
| FR-T-8 | Requirement and test case generation per threat (authorization tests, ZAP context hints, Semgrep rule stubs) | S | P2 |
| FR-T-9 | AI/LLM component analysis using OWASP LLM Top 10 and ATLAS tags when AI components are detected | S | P3 |
| FR-T-10 | 360 coverage matrix per layer from evidence and threats, including "not assessed" | M | P1 |
| FR-T-11 | Attack trees as an optional representation of a selected threat | C | P3 |
| FR-T-12 | PASTA-style staged workflow as an optional methodology template | C | P3 |

### 2.9 Verification (FR-V)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-V-1 | Every threat must cite resolvable evidence; check that cited files, lines and diagram elements exist | M | P1 |
| FR-V-2 | LLM verifier on the retrieved evidence slice answers yes, no or unknown with a quoted location | M | P1 |
| FR-V-3 | Confidence propagation by minimum across supporting facts | M | P1 |
| FR-V-4 | Cross-source checker comparing independent sources (code vs OpenAPI, deterministic vs LLM) | S | P2 |
| FR-V-5 | Stability check: re-run a sample with different seeds and flag unstable threats | S | P2 |
| FR-V-6 | Each threat ends in Verified, Plausible or Needs information | M | P1 |
| FR-V-7 | Prompt-injection defenses as specified in `09-LLM-PROMPTS.md` plus output sanitization of free-text fields | M | P1 |
| FR-V-8 | Contradiction detector for facts that cannot both be true | S | P2 |

### 2.10 Review and lifecycle (FR-R)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-R-1 | Threat states: Proposed, Accepted, Rejected (reason required), Needs information, Mitigated, Verified, Risk accepted (owner and expiry) | M | P1 |
| FR-R-2 | Comments, assignment, mentions, bulk actions | M | P1 |
| FR-R-3 | Rejection reasons stored as suppression candidates for the same threat key in later runs | S | P2 |
| FR-R-4 | Re-run produces a diff: new, changed, resolved threats | M | P2 |
| FR-R-5 | Risk acceptance requires Security Lead role and an expiry date; expiry creates a review task | M | P2 |
| FR-R-6 | Built-in tracking of requirements with owner, status and due date | M | P1 |
| FR-R-7 | Drift alerts when a re-run shows design and code differences | C | P5 |
| FR-R-8 | Notifications (in-app, optional email and webhook) for assignments and expiries | S | P2 |

### 2.11 Outputs (FR-O)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-O-1 | Threat register export: CSV, JSON, Markdown | M | P1 |
| FR-O-2 | OTM export | M | P2 |
| FR-O-3 | DFD export as Mermaid, SVG and draw.io | S | P2 |
| FR-O-4 | Report generation (PDF, DOCX, Markdown) with coverage, assumptions, unconfirmed-model label, and per-threat evidence | M | P2 |
| FR-O-5 | SARIF output of threats for use in code-review tools | S | P2 |
| FR-O-6 | Test case export as files grouped by type | S | P2 |
| FR-O-7 | Optional Jira and DefectDojo adapters (two-way status for Jira) | C | P3 |
| FR-O-8 | Output templates configurable by Admin (report header, branding) | C | P5 |
| FR-O-9 | Every export embeds model version, run ID, completeness score and model confidence summary | M | P1 |

### 2.12 LLM gateway (FR-L)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-L-1 | Provider-agnostic gateway supporting cloud APIs and OpenAI-compatible self-hosted servers | M | P0 |
| FR-L-2 | Job classes with separate model settings: extraction (small), reasoning (large), vision, reporting | M | P0 |
| FR-L-3 | Schema-constrained output with validation, bounded retries, and failure flagging | M | P0 |
| FR-L-4 | Redaction of secrets and PII patterns before external calls; per-provider switch for "redaction required" | M | P0 |
| FR-L-5 | Cache keyed by content hash, prompt version and model | M | P1 |
| FR-L-6 | Budgets per run and per project (tokens and cost); runs stop with a clear status at budget | M | P1 |
| FR-L-7 | Prompt registry with versions; every call logs prompt ID, version, model, tokens, cache hit, validation result | M | P0 |
| FR-L-8 | Rules-only mode when no LLM is configured; the UI states which capabilities are unavailable | S | P2 |
| FR-L-9 | Prompt and response logging with retention setting; option to log metadata only | M | P1 |

### 2.13 Knowledge base and rules (FR-K)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-K-1 | Versioned knowledge base tables for CWE, CAPEC, ATT&CK, OWASP lists, LINDDUN, mitigation library, with mapping tables | M | P1 |
| FR-K-2 | Rule packs in YAML (format in `10-KNOWLEDGE-RULES.md`), each rule with unit tests | M | P1 |
| FR-K-3 | Rule pack signing (hash manifest) and version pinning per project | S | P5 |
| FR-K-4 | License record per imported source in `THIRD_PARTY.md` and in the KB metadata | M | P1 |
| FR-K-5 | Admin import of updated knowledge base versions with a dry-run diff | S | P3 |

### 2.14 CLI and CI mode (FR-I)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-I-1 | CLI `tmp` with commands: `login`, `project create`, `run start`, `run wait`, `export`, `diff` | M | P1 |
| FR-I-2 | Exit-code gate: nonzero when new unmitigated threats at or above a configured severity appear versus a baseline version | M | P2 |
| FR-I-3 | Works against a remote server using API tokens; usable from any CI system | M | P2 |
| FR-I-4 | `tmp findings import` for Vulnerability Context files | M | P2b |
| FR-I-5 | Ready-made snippets for Jenkins, GitHub Actions and GitLab CI in `docs/ci/` | C | P3 |

### 2.15 Vulnerability Context module (FR-X)
Separate feature. Own tables (prefix `vuln_`), own API namespace `/api/v1/vuln`, own feature flag.
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-X-1 | Import findings by file upload or API: SARIF, CycloneDX or SPDX SBOM, Trivy JSON, Dependency-Check JSON, ZAP JSON or XML | M | P2b |
| FR-X-2 | Normalize to one Finding record (tool, rule, CWE, location, severity, evidence); keep source file hash | M | P2b |
| FR-X-3 | Deduplicate and group findings into root causes across tools | M | P2b |
| FR-X-4 | Context sources: read-only snapshot of a model from this platform, an imported OTM file, or none | M | P2b |
| FR-X-5 | With no context, rank by exploit intelligence (EPSS, CISA KEV data imported as files) and a context questionnaire; label results "no architectural context" | M | P2b |
| FR-X-6 | Mapping: file and line to component; URL to endpoint; package to component dependency; resource ID to infrastructure node; unmapped findings stay visible | M | P2b |
| FR-X-7 | LLM assists ambiguous mapping and drafts explanations; it cannot set the tier | M | P2b |
| FR-X-8 | Deterministic assessment over factors: reachability, exposure, authentication, data affected, verified controls per attack class, known exploitation, linked modeled threat | M | P2b |
| FR-X-9 | Downgrading a high or critical finding requires: verified controls (not assumed), named reason, evidence list, reviewer sign-off, expiry or re-review when the snapshot changes. Upgrades may be automatic. Findings are never auto-closed | M | P2b |
| FR-X-10 | Tiers: Act now, Fix soon, Track, Deprioritized with evidence; original severity always shown beside the tier | M | P2b |
| FR-X-11 | Control effectiveness recorded per attack class | M | P2b |
| FR-X-12 | VEX export (OpenVEX and CycloneDX VEX) for dependency findings judged not affected | S | P2b |
| FR-X-13 | Exports: prioritized list (CSV, JSON, SARIF with context properties), management report, model feedback report (confirmed exploits, threats with no scanner coverage) as a downloadable file | S | P2b |
| FR-X-14 | The module never writes to model tables and model features never import from it | M | P2b |
| FR-X-15 | Optional live adapters (SonarQube, DefectDojo pull) | C | P3 |

### 2.16 IT Estate feature (FR-IT)
Same core, domain pack. Built after the application feature (P4); specified at a high level here.
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-IT-1 | Estate project type with scope (sites, networks, accounts), environment type, crown-jewel assets and data classes | S | P4 |
| FR-IT-2 | Ingestors: IaC, firewall and routing exports, AD and Entra exports, CMDB and asset inventory CSV, cloud snapshots (read-only JSON), flow logs (summaries) | S | P4 |
| FR-IT-3 | Node types: server, workstation, subnet, firewall, identity provider, privileged account, cloud account, cluster, SaaS tenant. Edge types: reachability, permission and trust, admin access, data flow | S | P4 |
| FR-IT-4 | Attack-path engine: graph traversal over reachability and permission edges, annotated with ATT&CK techniques, ranked by path length, privilege gained and crown-jewel proximity | S | P4 |
| FR-IT-5 | Control coverage map: ATT&CK techniques versus existing controls | S | P4 |
| FR-IT-6 | Applications appear as opaque assets; outputs state there is no application-level depth | S | P4 |
| FR-IT-7 | Design-versus-observed marker per fact (IaC intent versus snapshot reality) | C | P4 |
| FR-IT-8 | Ranked attack paths as the primary output, not isolated findings | S | P4 |

### 2.17 Evaluation harness (FR-H)
| ID | Requirement | Pri | Phase |
|---|---|---|---|
| FR-H-1 | Harness runs the platform on benchmark applications (OWASP Juice Shop, WebGoat, crAPI, plus internal) against gold threat models | M | P0 |
| FR-H-2 | Metrics as listed in `12-TEST-EVAL.md`, stored per run and compared with the previous release | M | P1 |
| FR-H-3 | CI gate: a change fails when metrics drop below thresholds | M | P1 |
| FR-H-4 | Labeled finding set for Vulnerability Context (exploitable or not) and the wrongly-downgraded metric | M | P2b |

## 3. Non-functional requirements
| ID | Requirement |
|---|---|
| NFR-1 Security | All data encrypted in transit (TLS) and at rest; secrets in an encrypted store; least-privilege tokens; OWASP ASVS L2 as the baseline for the platform itself |
| NFR-2 Isolation | Analyzed code is never executed; ingestion workers run unprivileged with CPU, memory and time limits and no network except the Git host |
| NFR-3 Privacy | No source code or prompts leave the platform unless an external provider is configured and redaction is on; metadata-only logging option |
| NFR-4 Performance | Baseline run on a 100k-line repository completes within 30 minutes on 8 vCPU with a cloud LLM; UI interactions under 200 ms for lists up to 5,000 rows (virtualized) |
| NFR-5 Cost control | Per-run token budget; cache hit rate reported; extraction uses small models |
| NFR-6 Reliability | Runs are resumable per stage after a worker crash; stages are idempotent |
| NFR-7 Determinism | Same inputs, same model version and rule pack give the same deterministic facts; LLM stages report stability |
| NFR-8 Usability | A first baseline model can be produced by a new user in under 15 minutes following the wizard |
| NFR-9 Accessibility | WCAG 2.2 AA for all screens; keyboard-operable; reduced-motion respected |
| NFR-10 Portability | Runs from one docker-compose file; no cloud-specific service required |
| NFR-11 Observability | Structured logs, metrics (run time, tokens, cost, queue depth), traces for run stages |
| NFR-12 Maintainability | Module boundaries as in `02-ARCHITECTURE.md`; 80 percent coverage on new code; typed interfaces |
| NFR-13 Licensing | Only dependencies whose licenses are compatible with the intended distribution; recorded in `THIRD_PARTY.md` |
| NFR-14 Upgrades | Database migrations are reversible; schema extensions versioned |
| NFR-15 Internationalization | UI strings externalized; English only at first |

## 4. External interfaces
- **User interface:** web app (see `06-UI-DESIGN-SYSTEM.md`, `07-WIREFRAMES.md`).
- **API:** REST over HTTPS, JSON (see `08-API-SPEC.md`).
- **CLI:** `tmp` command (FR-I).
- **LLM providers:** OpenAI-compatible and native provider APIs via the gateway.
- **Git hosts:** HTTPS or SSH, read-only.
- **File formats:** SARIF, CycloneDX, SPDX, OTM, OpenAPI, draw.io XML, Mermaid, PlantUML, Structurizr DSL, Terraform, Kubernetes YAML, Dockerfile, CSV.
- **Optional adapters:** Jira, DefectDojo, SonarQube (not required).

## 5. Primary user stories and acceptance criteria
| ID | Story | Acceptance |
|---|---|---|
| US-1 | As an analyst I give a repository and get a verified threat register with evidence | Run on a benchmark repo yields threats each with resolvable evidence; no threat without evidence; coverage report present |
| US-2 | As an analyst I review only the facts that matter before threats are generated | Queue shows ranked items with side-by-side evidence; confirmed facts are locked and used in the next run |
| US-3 | As an analyst I give diagrams and documents and get the same kind of register | Mermaid or draw.io plus an OpenAPI file produce a model; assumptions listed |
| US-4 | As a lead I see which of the nine layers are covered and by what evidence | Coverage matrix shows each layer with evidence count and "not assessed" where none |
| US-5 | As a developer in CI I fail a build on new unmitigated critical threats | CLI exit code is nonzero versus baseline when such threats appear |
| US-6 | As a lead I import scanner results and see which findings truly matter and why | Findings grouped, mapped, tiered with explanations; downgrades need sign-off |
| US-7 | As an admin I run everything on one machine with a self-hosted model | docker-compose up works; rules-only mode available; no external calls when configured offline |
| US-8 | As a lead I re-run after a release and see what changed | Diff lists new, changed and resolved threats |

## 6. Traceability
Build steps in `11-BUILD-PLAN.md` list the requirement IDs they implement; test names in `12-TEST-EVAL.md` carry the same IDs. A requirement is complete only when a passing test references its ID.

## 7. Out of scope for v1
Runtime agents, live cloud scanning, penetration testing, billing, marketplace, multi-tenant onboarding UI, mobile apps.

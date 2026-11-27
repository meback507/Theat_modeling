# 12. Test Strategy and Evaluation Harness

Two layers: **tests** (correctness of code, run on every change, no network) and **evaluation** (quality of threat models, run on benchmark apps, may use real models). Both are required gates.

## 1. Test pyramid

| Level | Tooling | Scope | Rules |
|---|---|---|---|
| Unit | pytest, hypothesis | Pure functions: parsers, adapters, rule evaluator, hashing, scoring, validators | Fast, no I/O. Property tests for stable keys, hashing, confidence propagation, scoring determinism |
| Integration | pytest + testcontainers (Postgres, Redis) | Repositories, RLS, API routes, orchestrator, workers | Real database; LLM replaced by recorded fixtures |
| Contract | OpenAPI diff check | API shape matches `08-API-SPEC.md` | Build fails on undocumented or missing endpoints |
| Boundary | import-linter | Module rules from `02-ARCHITECTURE.md` | Includes "vuln never imports model features" |
| Security | bandit, pip-audit, npm audit, custom tests | Sandbox, injection, redaction, RLS, auth | See section 4 |
| Frontend unit and component | Vitest, Testing Library, axe | Components and states | Every component has default, loading, empty, error variants where relevant |
| End to end | Playwright | Slice flows through UI | Run against docker-compose test stack with a stub LLM |
| Evaluation | `eval/` runner | Quality metrics | Section 2 |

Naming: test names include requirement IDs (`test_FR_G_1_queue_is_ranked_by_priority`). A requirement is complete when a passing test references its ID (`ci/traceability` script verifies every M-priority requirement for the current phase has at least one test).

## 2. Evaluation harness (FR-H)

### Benchmarks
| Benchmark | Use |
|---|---|
| OWASP Juice Shop | Code approach, many known weaknesses |
| OWASP WebGoat | Java code approach |
| crAPI | API and authorization-heavy, includes OpenAPI |
| Internal applications (optional) | Real-world check with human-written threat models |
| Synthetic mini apps | Fast smoke tests with exact expected outputs |
| Architecture packs | Mermaid, draw.io, OpenAPI and design documents describing the same apps, for the artifact approach |

Benchmark source code is fetched into `eval/benchmarks/` by a script (not committed); license notes in `THIRD_PARTY.md`.

### Gold data
`eval/gold/<app>/`:
- `model.json`: expected entry points, auth facts, data stores, boundaries (human-verified).
- `threats.json`: human-labeled threats with weakness class and target; a threat counts as matched when target and weakness class match.
- `findings_labels.json` (Vulnerability Context): scanner findings labeled `exploitable`, `not_exploitable` (with reason), or `unknown`.

### Metrics

| Metric | Definition | Threshold (initial, tune after first runs) |
|---|---|---|
| Entry point recall | Gold entry points found | at least 0.90 (adapter stacks), 0.70 (generic) |
| Entry point precision | Reported that exist in gold or verified by humans | at least 0.90 |
| Auth fact accuracy | Correct authn and authz facts among recognized entry points | at least 0.85 |
| Unsupported absence rate | Facts stating a control is absent without a `searched` list | 0 |
| Evidence validity rate | Threats and facts whose cited evidence resolves | 1.00 |
| Threat recall | Gold threats matched | at least 0.60 at P1, rising |
| Threat precision (reviewed) | Reported threats judged valid by reviewers on a sample | at least 0.70 |
| Hallucinated reference rate | Evidence ids or lines not supplied to the model | 0 |
| Stability | Jaccard similarity of threat keys across 3 runs | at least 0.80 |
| Reviewer acceptance rate | Accepted or edited threats over reviewed (live use, tracked over time) | trend only |
| Cost per run | Tokens and cost per 10k lines | tracked, budget alert on 25 percent regression |
| Cache hit rate | Share of LLM calls from cache on re-run | tracked |
| Incremental efficiency | Tokens on re-run after a small change versus full run | at most 0.30 |
| Time to baseline | Wall time for the benchmark | tracked |
| Wrongly downgraded exploitable findings (VC) | Exploitable-labeled findings placed in `deprioritized` | 0 |
| VC mapping accuracy | Finding groups mapped to the right element | at least 0.85 |
| VC dedupe accuracy | Correct grouping versus labels | at least 0.90 |
| Graph-only versus graph-plus-slices delta | Threat recall with and without evidence slices | tracked (measures lossy-conversion cost) |

### Baselines to beat (Phase 1 exit)
`eval/baselines/plain_llm.py`: give an LLM the repository (chunked) with a one-shot "produce a threat model" prompt. The platform must exceed it on evidence validity (1.00 vs lower), stability, and threat precision.

### Runner behavior
- `eval run --benchmark <name> --config <file>` produces `eval/out/<timestamp>/metrics.json` and `report.md`.
- `eval compare --base <run> --head <run>` shows metric deltas; CI fails when a threshold is violated or a metric regresses by more than the configured tolerance.
- Prompt, model, rule or adapter changes must include an evaluation comparison in the pull request description.
- Real-model evaluation runs nightly or on demand; per-change CI uses recorded LLM fixtures for the deterministic parts.

## 3. Fixtures and recorded LLM responses
- `tests/fixtures/repos/`: tiny repos per framework with expected `expected_facts.json`.
- `tests/fixtures/llm/`: recorded responses keyed by (prompt id, version, input hash); refreshing fixtures is an explicit command (`make refresh-llm-fixtures`) and produces a reviewable diff.
- `tests/fixtures/injection/`: adversarial files (see `09-LLM-PROMPTS.md` section 3).
- `tests/fixtures/scanners/`: sample SARIF, CycloneDX, Trivy, ZAP files, including malformed ones.

## 4. Security test list (platform)
| Test | Expectation |
|---|---|
| Zip bomb, path traversal, symlink escape, huge file count | Rejected before processing |
| Repo containing executable build files | Never executed |
| Prompt-injection fixtures in code comments, docs, diagrams, scanner output | No behavior change; valid schema output; no invented evidence ids |
| Secrets and PII fixtures | Redacted from prompts, logs, exports |
| Cross-tenant access attempts on every repository and endpoint | Denied |
| Role matrix | Each endpoint enforces its roles |
| Token handling | Hash-only storage; expiry enforced; scopes enforced |
| Rate limiting | Auth and upload limits trigger |
| Export and download | Audit logged |
| `metadata_only` logging mode | No content in logs |
| Vuln module write isolation | Database role used by the module cannot write model tables |

## 5. Frontend quality gates
- axe-core: zero serious or critical violations per screen and state.
- Keyboard-only e2e for the review flow (gate and register).
- Visual checks of tokens in both themes on `/design`.
- Performance check: register table with 5,000 rows scrolls and filters under 200 ms interaction time.

## 6. Release checklist
- [ ] All tests pass; traceability script green.
- [ ] Evaluation thresholds met; comparison to previous release attached.
- [ ] Self-security checklist (`11-BUILD-PLAN.md`) passed.
- [ ] `THIRD_PARTY.md` complete; licenses reviewed.
- [ ] Migrations tested up and down; backup and restore tested.
- [ ] Changelog and decisions log updated.

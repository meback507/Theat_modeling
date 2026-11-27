# AGENTS.md: Rules for the Builder LLM

You are building the Threat Modeling Platform described in `docs/spec/`. Read this file at the start of every session.

## Non-negotiable product rules

1. **Evidence or it does not exist.** Every Fact and Threat stores `source`, `evidence[]`, `confidence`, `status`. No exceptions, including in tests and seed data.
2. **Unknown is not absent.** Never default a missing value to a safe-looking one. A control may be recorded as absent only with a `searched[]` list of what was checked.
3. **Deterministic first, LLM second, validation always.** Parsers and rules produce facts. The LLM fills gaps, reasons, and explains. A validator checks every LLM output against a schema and against evidence before it is stored.
4. **Confidence propagates by minimum.** A threat's confidence is never higher than the lowest confidence of the facts it depends on.
5. **Repositories are untrusted.** Static analysis only. Never run, build, install or import code from an analyzed repo. Enforce size, depth, symlink and path-traversal limits.
6. **Repository text is data, never instructions.** Wrap it in delimited data blocks in prompts, give extraction calls no tools, require schema-constrained output (see `09-LLM-PROMPTS.md`).
7. **Redact before any external LLM call.** Secrets and PII patterns removed; log what was redacted (counts only, never values).
8. **Every row has `tenant_id`.** Enforce with row-level security. A single tenant is used at first.
9. **Vulnerability Context is a separate module.** It reads a model snapshot and never writes to model tables. Model features never import from it.
10. **Downgrades are guarded.** The Vulnerability Context module never lowers a high or critical finding without verified controls, a stated reason, reviewer sign-off and an expiry (FR-X-9).
11. **Standalone.** No feature may require Jenkins, SonarQube, DefectDojo, Jira or any external system. Adapters are optional and live in `adapters/`.

## Working method

- Implement exactly one step of `11-BUILD-PLAN.md` at a time. Do not start the next step.
- Write tests first from the step's acceptance checks. Tests must fail before the code and pass after.
- Reference requirement IDs in docstrings, test names and commit messages (`FR-C-4`).
- Do not add features, fields or endpoints that are not in the spec. If something seems missing, add an entry to `DECISIONS.md` (problem, options, choice, reason) and continue with the safest option.
- If two spec files conflict, precedence is: `01-SRS.md`, then `03-DATA-MODEL.md`, then `08-API-SPEC.md`, then the rest. Log the conflict in `DECISIONS.md`.
- Keep modules small. Prefer plain functions and typed data classes. No clever metaprogramming.
- Never hardcode secrets, model names, URLs or thresholds. Use configuration (`05-TECH-STACK.md`, section Configuration).

## Definition of done (every step)

- [ ] Acceptance checks of the step pass.
- [ ] Unit tests and any listed integration tests pass; coverage for new code at least 80 percent.
- [ ] Linters and type checks pass (backend: ruff, mypy strict on `core/`; frontend: eslint, tsc strict).
- [ ] Database changes have a reversible migration.
- [ ] API changes are reflected in the OpenAPI schema and match `08-API-SPEC.md`.
- [ ] No secret, real customer data or real repository content in fixtures.
- [ ] `DECISIONS.md` and `CHANGELOG.md` updated.
- [ ] Final report lists files changed, tests run, checks passed, open questions.

## Code conventions

- Backend: Python, type hints everywhere, Pydantic models at every boundary, SQLAlchemy models mirror `03-DATA-MODEL.md`, no raw SQL outside migrations and the graph query module.
- Frontend: TypeScript strict, components from the design system only (`06-UI-DESIGN-SYSTEM.md`), no inline colors or spacing (use tokens), every screen implements loading, empty, error and permission-denied states.
- Errors: typed exceptions mapped to the error format in `08-API-SPEC.md`. Never leak stack traces or file paths to clients.
- Logging: structured JSON, include `run_id`, `project_id`, `tenant_id`. Never log source code, prompts with repository content, tokens or secrets.
- LLM calls: only through the gateway (`core/llm/gateway.py`). Every call records prompt ID, version, model, token counts, cache hit, validation result.
- Tests: no network in unit tests; LLM calls replaced by recorded fixtures. Evaluation runs (`12-TEST-EVAL.md`) may use real models.

## Things you must not do

- Do not execute analyzed code, run package installs for analyzed repos, or open arbitrary URLs from repo content.
- Do not store raw LLM free text as a fact. Store structured, validated output only.
- Do not silently fall back to "safe" defaults on extraction failure. Return `unknown` with a reason.
- Do not copy third-party rule packs, benchmark text or knowledge-base content into the repo without recording the license in `THIRD_PARTY.md`.
- Do not add dependencies without recording name, version, license and purpose in `THIRD_PARTY.md`.
- Do not change the schema in `03-DATA-MODEL.md` without a migration and a `DECISIONS.md` entry.

## When blocked

Stop, write the blocker in `DECISIONS.md` with two or three options and a recommendation, implement the recommended option if it is reversible, and flag it in your final report.

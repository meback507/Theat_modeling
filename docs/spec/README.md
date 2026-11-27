# Threat Modeling Platform: Build Specification Package

A complete specification for building a standalone, LLM-assisted threat modeling platform from scratch. Written to be read by an LLM builder (for example an agentic coding assistant) as well as by humans.

## What is being built

One platform, three feature areas on a shared core:

1. **Application Threat Model (360 degrees)**, built from either (A) a codebase or (B) architecture, DFD and related documents. Includes the deployment-environment layer.
2. **IT Estate Threat Model**, a standalone model of networks, identity, cloud and endpoints (specified here, built last).
3. **Vulnerability Context**, a separate module that imports scanner findings (SAST, DAST, SCA, IaC) and ranks them against a threat model snapshot (read-only, never edits a model).

Standalone means: no dependency on Jenkins, SonarQube, DefectDojo, Jira or any external system. Those are optional adapters. The only external dependency is an LLM (cloud API or self-hosted).

## Files and reading order

| Order | File | Purpose |
|---|---|---|
| 1 | `AGENTS.md` | Rules the builder LLM must follow. Read first, every session. |
| 2 | `01-SRS.md` | Requirements with IDs, priorities and phases. Source of truth for scope. |
| 3 | `02-ARCHITECTURE.md` | Components, runtime flow, module boundaries. |
| 4 | `03-DATA-MODEL.md` | Database DDL, canonical schema, fact-key catalog. |
| 5 | `04-DFD.md` | Data flow diagrams (Mermaid) with trust boundaries. |
| 6 | `05-TECH-STACK.md` | Technology choices, repo layout, licensing notes. |
| 7 | `06-UI-DESIGN-SYSTEM.md` | Design tokens, components, interaction patterns. |
| 8 | `07-WIREFRAMES.md` | Screen-by-screen wireframes and behavior. |
| 9 | `08-API-SPEC.md` | REST API contract. |
| 10 | `09-LLM-PROMPTS.md` | Every in-product LLM prompt, with input and output schemas. |
| 11 | `10-KNOWLEDGE-RULES.md` | Rule format, starter rule pack, mitigation library. |
| 12 | `11-BUILD-PLAN.md` | Step-by-step build order with acceptance checks. |
| 13 | `12-TEST-EVAL.md` | Test strategy and evaluation harness. |

## How to use with an LLM

**Agentic coding tool (recommended).** Put this folder in the new repository as `docs/spec/`. Copy `AGENTS.md` to the repo root. Then give the tool one step at a time using the prompt below.

```
Read AGENTS.md and docs/spec/README.md. Then implement Step <N> from docs/spec/11-BUILD-PLAN.md.
Follow the requirement IDs it lists. Write tests first. Do not start Step <N+1>.
When done, report: files changed, tests run, acceptance checks passed, open questions.
```

**Chat-only LLM.** Provide `AGENTS.md`, `01-SRS.md`, `02-ARCHITECTURE.md`, `03-DATA-MODEL.md` plus the files named in the step you are working on. Ask for one step at a time.

## Conventions

- Requirement IDs: `FR-<area>-<n>` (functional), `NFR-<n>` (non-functional). Build steps and tests reference them.
- MoSCoW priorities: M (must), S (should), C (could). Phases: P0 to P5 (see build plan).
- All specs use plain ASCII. Diagrams are Mermaid or ASCII so an LLM can read them.

## Decisions assumed (change them here if wrong)

| Topic | Assumption |
|---|---|
| First code stacks | Python (FastAPI, Flask, Django) and Java (Spring Boot), behind a generic adapter interface |
| LLM access | Through a provider-agnostic gateway; default configurable between a cloud API and a self-hosted model |
| Database | PostgreSQL (the docker-compose setup includes it) |
| Packaging | One docker-compose file for a single machine |
| Tenancy | Single tenant first, with `tenant_id` on every row |
| IT Estate feature | Specified, built after the application feature |

## Feasibility notes the builder must respect

- The LLM proposes; deterministic code verifies. Never let LLM output become a fact without evidence and a confidence value.
- "Unknown" is a first-class value. A missing control is "absent" only after a recorded search.
- Analyzed repositories are untrusted input. Static analysis only; never execute their code.
- Start thin: finish each step fully before the next. Do not build the platform extras (multi-tenant operations, adapters) early.

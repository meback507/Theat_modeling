# 04. Data Flow Diagrams

Notation: rectangles are external entities, rounded boxes are processes (P), cylinders are data stores (D), dashed subgraphs are trust boundaries (TB). Diagrams are Mermaid; render with any Mermaid tool.

## 1. Trust boundaries

| ID | Boundary | Contains |
|---|---|---|
| TB1 | Browser and client zone | Web UI, CLI, CI jobs |
| TB2 | Platform core | API, orchestrator, engine, verification, review, outputs, Postgres, Redis |
| TB3 | Ingestion sandbox | Ingestion workers (no network except Git allowlist, no code execution) |
| TB4 | External LLM zone | Cloud LLM provider or self-hosted model server |
| TB5 | External sources | Git hosts, scanner files, optional trackers |

Every flow that crosses a boundary is authenticated, validated and logged.

## 2. Level 0: context

```mermaid
flowchart LR
  subgraph TB1[TB1 Clients]
    U[Analyst / Security Lead]
    A[Admin]
    CI[CI job / CLI]
  end
  subgraph TB5[TB5 External sources]
    G[Git host]
    S[Scanner result files]
    TR[Optional Jira / DefectDojo]
  end
  subgraph TB4[TB4 LLM zone]
    L[LLM provider]
  end
  SYS((Threat Modeling Platform))
  U -- projects, inputs, review decisions --> SYS
  SYS -- register, models, reports, queue --> U
  A -- users, settings, LLM config --> SYS
  CI -- tokens, uploads, run start --> SYS
  SYS -- exit status, exports --> CI
  G -- repository content --> SYS
  S -- SARIF, SBOM, ZAP --> SYS
  SYS -- redacted prompts --> L
  L -- structured responses --> SYS
  SYS -. optional tickets and findings .-> TR
```

## 3. Level 1: platform processes

```mermaid
flowchart TB
  U[Analyst / Lead]
  CI[CI / CLI]
  G[Git host]
  L[LLM provider]
  SF[Scanner files]

  subgraph TB2[TB2 Platform core]
    P1(P1 Accounts and access)
    P2(P2 Project and input management)
    P4(P4 Model service)
    P5(P5 Confirmation gate)
    P6(P6 Threat engine)
    P7(P7 Verification)
    P8(P8 Review and lifecycle)
    P9(P9 Outputs and reports)
    P10(P10 LLM gateway)
    P11(P11 Vulnerability Context)
    D1[(D1 Input store)]
    D2[(D2 Canonical model)]
    D3[(D3 Threat register)]
    D4[(D4 Knowledge base and rules)]
    D5[(D5 Findings store, vuln_*)]
    D6[(D6 Audit and run log)]
    D7[(D7 LLM cache)]
  end
  subgraph TB3[TB3 Ingestion sandbox]
    P3(P3 Ingestion workers)
  end

  U --> P1
  CI --> P1
  P1 --> P2
  U -- inputs, answers --> P2
  P2 --> D1
  G -- repo --> P3
  D1 --> P3
  P3 -- facts, nodes, edges --> P4
  P3 -- slices to resolve --> P10
  P4 --> D2
  P4 --> P5
  U -- confirmations --> P5
  P5 --> D2
  D2 --> P6
  D4 --> P6
  P6 -- slices, candidates --> P10
  P6 --> P7
  D2 --> P7
  P7 -- verify slices --> P10
  P7 --> D3
  D3 --> P8
  U -- decisions, comments --> P8
  P8 --> D3
  D3 --> P9
  D2 --> P9
  P9 -- exports --> U
  P9 -- exports --> CI
  P10 <--> L
  P10 <--> D7
  SF --> P11
  D2 -. read-only snapshot .-> P11
  P11 --> D5
  P11 -- mapping and explanations --> P10
  P11 -- prioritized list, VEX --> U
  P1 --> D6
  P2 --> D6
  P8 --> D6
  P11 --> D6
```

## 4. Level 2: P3 ingestion (Approach 1, codebase)

```mermaid
flowchart LR
  G[Git host / zip / local path]
  subgraph TB3[TB3 Sandbox]
    A1(3.1 Acquire and limit checks)
    A2(3.2 Inventory languages and manifests)
    A3(3.3 Framework adapters)
    A4(3.4 Generic structural extraction)
    A5(3.5 Security facts via rule engine)
    A6(3.6 Dependencies and deployment artifacts)
    A7(3.7 Secret scan and redaction)
    A8(3.8 Slice selection for gap fill)
    A9(3.9 Assemble graph and coverage report)
  end
  L[P10 LLM gateway]
  Q[Gap questions to user]
  M[P4 Model service]
  G --> A1 --> A2
  A2 --> A3
  A2 --> A4
  A3 --> A5
  A4 --> A5
  A2 --> A6
  A1 --> A7
  A7 -. redacted content .-> A3
  A5 --> A8
  A6 --> A9
  A8 -- unresolved slices --> L
  L -- schema-constrained facts --> A9
  A5 --> A9
  A9 --> M
  A9 --> Q
```

## 5. Level 2: P3 ingestion (Approach 2, artifacts)

```mermaid
flowchart LR
  F[Uploaded files: diagrams, OpenAPI, docs]
  B1(Format detection and safe parsing)
  B2(Structured parsers: draw.io, Mermaid, PlantUML, Structurizr, OTM, OpenAPI)
  B3(Document extraction via LLM, schema-constrained)
  B4(Vision extraction, low confidence, feature-flagged)
  B5(Normalizer: component types, boundaries, flow attributes as assumptions)
  B6(Minimum viable model check)
  Q[Gap questions]
  M[P4 Model service]
  L[P10 LLM gateway]
  F --> B1
  B1 --> B2
  B1 --> B3
  B1 --> B4
  B3 <--> L
  B4 <--> L
  B2 --> B5
  B3 --> B5
  B4 --> B5
  B5 --> B6
  B6 -- missing --> Q
  B6 -- ok --> M
```

## 6. Level 2: P6 threat engine and P7 verification

```mermaid
flowchart TB
  M[(D2 Model version, confirmed)]
  K[(D4 Rules and KB)]
  T1(6.1 Candidate generation from rules and graph queries)
  T2(6.2 Contextual reasoning per component and boundary)
  T3(6.3 Abuse-case pass from business rules)
  V1(7.1 Schema and consistency check)
  V2(7.2 Evidence resolution)
  V3(7.3 LLM verifier on evidence slice)
  V4(7.4 Cross-source check and contradiction check)
  V5(7.5 Confidence propagation by minimum)
  T4(6.4 Merge and dedupe by threat key, attach framework tags)
  T5(6.5 Risk factors and score)
  T6(6.6 Controls, residual risk, requirements, test cases)
  T7(6.7 360 coverage matrix)
  R[(D3 Threat register)]
  L[P10 LLM gateway]
  M --> T1
  K --> T1
  M --> T2
  T1 --> T2
  T2 <--> L
  M --> T3
  T3 <--> L
  T1 --> V1
  T2 --> V1
  T3 --> V1
  V1 --> V2 --> V3
  V3 <--> L
  V3 --> V4 --> V5 --> T4 --> T5 --> T6 --> T7 --> R
  T5 <--> L
```

## 7. Level 2: P11 Vulnerability Context

```mermaid
flowchart LR
  F[Scanner files: SARIF, SBOM, Trivy, ZAP]
  Snap[(Frozen model snapshot, read-only)]
  Intel[(EPSS and KEV files)]
  X1(11.1 Import and validate)
  X2(11.2 Normalize to Finding)
  X3(11.3 Deduplicate and group by root cause)
  X4(11.4 Map to snapshot elements)
  X5(11.5 Deterministic assessment over factors)
  X6(11.6 Downgrade guard)
  X7(11.7 Explanation drafting)
  X8(11.8 Review and sign-off)
  X9(11.9 Exports: list, VEX, SARIF, feedback report)
  D[(D5 vuln_* tables)]
  L[P10 LLM gateway]
  F --> X1 --> X2 --> X3 --> X4
  Snap --> X4
  X4 <--> L
  X4 --> X5
  Snap --> X5
  Intel --> X5
  X5 --> X6 --> X7
  X7 <--> L
  X7 --> X8 --> D
  D --> X9
```

## 8. Sensitive flows (for platform threat modeling)

| Flow | From to | Data | Controls |
|---|---|---|---|
| F1 | Git host to P3 | Source code | Read-only token, allowlist, size limits, sandbox |
| F2 | P3 or P6 to P10 | Code slices, graph slices | Redaction, schema-bound prompts, budgets |
| F3 | P10 to LLM provider | Redacted prompts | TLS, provider zero-retention or self-hosting, metadata-only logging option |
| F4 | LLM provider to P10 | Model output | Schema validation, evidence check, no tool access |
| F5 | P2 to D1 | Uploaded inputs | Type and size checks, content-addressed storage, malware-safe parsing |
| F6 | P9 to user or CI | Threat reports (sensitive) | RBAC, export audit |
| F7 | D2 to P11 | Model snapshot | Read-only interface, copy not link |
| F8 | P11 to optional trackers | Finding summaries | Opt-in adapter, scoped token |

## 9. Data dictionary (top level)

| Data | Description | Stores |
|---|---|---|
| Input | Uploaded or fetched artifact | D1 |
| Fact | Observation with provenance | D2 |
| Model version | Immutable snapshot of nodes, edges, facts | D2 |
| Candidate threat | Rule-derived possible threat | transient, then D3 |
| Threat | Verified, deduplicated, scored | D3 |
| Finding | Scanner result | D5 |
| Assessment | Contextual tier for a finding group | D5 |
| Audit record | Who did what | D6 |

# 07. Wireframes and Screen Specifications

Legend: `[Button]`, `(o)` radio, `[x]` checkbox, `[v]` dropdown, `{...}` input, `S D H I` provenance glyph shapes (S square deterministic, D diamond LLM, H circle human, I triangle imported), `###` hatched unknown, `>` expandable. Layout follows `06-UI-DESIGN-SYSTEM.md`. Each screen lists route, data, actions, states and requirement IDs.

## Route map
```
/login
/projects                          /projects/new
/projects/:id                      (overview)
/projects/:id/inputs
/projects/:id/runs/:runId
/projects/:id/gate
/projects/:id/model
/projects/:id/threats  /projects/:id/threats/:threatId
/projects/:id/coverage
/projects/:id/versions
/projects/:id/reports
/vuln                              /vuln/imports/:id   /vuln/findings/:groupId
/estate                            (feature flag, P4)
/settings/{general,llm,frameworks,risk,users,retention}
/audit
```

## S1. Login (FR-A-1)
```
+--------------------------------------------+
|  Threat Modeling Platform                  |
|  Sign in                                   |
|  Email     {____________________}          |
|  Password  {____________________}          |
|  [Sign in]          Use single sign-on     |
+--------------------------------------------+
```
States: invalid credentials ("Email or password is incorrect. Try again."), lockout, TOTP step.

## S2. Projects (FR-P-1, FR-P-7)
```
Projects                                              [New project]
{ Search projects }  [Kind v] [Status v] [Owner v]        Saved views v
+-----------------------------------------------------------------------+
| Name              Kind   Approach  Last run     Coverage   Open threats|
| payments-api      App    Code      2 h ago      7/9 layers  12 (3 H)  |
| customer-portal   App    Artifact  yesterday    5/9 layers  21 (5 H)  |
| hq-network        Estate -         never        -           -         |
+-----------------------------------------------------------------------+
```
Actions: open, duplicate, archive. Empty: "No projects yet. Create one to model an application." with [New project].

## S3. New project wizard (FR-P-1, FR-P-2, FR-P-4)
```
New project            Step 2 of 5   [1 Basics]-[2 Approach]-[3 Inputs]-[4 Context]-[5 Review]
------------------------------------------------------------------------------
Choose how to build the model
 (o) From a codebase           Reads the repository. Best when code exists.
 ( ) From architecture and documents   Diagrams, DFDs, API specs, design docs.
 ( ) Both (hybrid)             Later phase. [disabled with tooltip]
Scope   (o) Whole system  ( ) One service  ( ) One feature  ( ) Pull request diff
                                                     [Back] [Continue]
```
Steps: Basics (name, purpose, exposure, data sensitivity); Approach; Inputs (repo source or file upload, OpenAPI, IaC); Context (threat actors, compliance, business rules list up to 20, methodology, taxonomies, risk method); Review (summary and missing-mandatory list, [Create project]).
Validation: block Continue with an inline list of missing mandatory inputs (FR-P-2).

## S4. Project overview (FR-P-5, FR-T-10)
```
payments-api   Application | Code | Model v7 (confirmed)        [Start run]
Tabs: Overview Inputs Model Gate Threats Coverage Versions Reports
+---------------------------------+-------------------------------------+
| Status                           | 360 coverage                        |
| Last run: completed 2 h ago      | Business context      ####..  3 ev  |
| Gate: 0 open items               | Design and code       ######  41 ev |
| Threats: 12 open, 3 high         | Data                  #####.  18 ev |
| Budget used: 38k tokens ($0.41)  | Identity and access   ######  22 ev |
|                                  | APIs and integrations ####..  9 ev  |
| Needs attention                  | Supply chain          ###### 31 ev  |
| - 4 assumptions unconfirmed      | Deployment env        ###... 7 ev   |
| - Layer "Operations" not assessed| Operations            ###  not assessed|
| - 2 risk acceptances expire soon | AI components         ###  not applicable|
+---------------------------------+-------------------------------------+
```
`###` is the hatched pattern for "not assessed". Banners shown here: unconfirmed model, rules-only mode, budget exceeded.

## S5. Inputs (FR-P-3, FR-C-1, FR-D-1, FR-P-6)
```
Inputs                                                   [Add input v]
Completeness: Mandatory 5 of 5   Recommended 3 of 7
+----------------------------------------------------------------------+
| Type       Name/source                       Added      Hash     Status|
| Repository github.com/acme/payments @a1b2c3d  today      7f3a..  Parsed |
| OpenAPI    openapi.yaml                       today      91c0..  Parsed |
| IaC        deploy/helm/                       today      22de..  Parsed |
+----------------------------------------------------------------------+
Gap questions (3)
 Q1 Who can call the internal /admin/export endpoint?   {________}  [Answer]
 Q2 Is the database reachable only from the app subnet? (o) Yes ( ) No ( ) Not sure
```
Add input menu: Repository URL, Upload zip, Upload diagram, Upload document, OpenAPI, IaC, Business rules. Repository form fields: URL, branch or commit, access token (stored encrypted, shown masked), limits summary.

## S6. Run detail (FR-L-6, NFR-6)
```
Run #18   Code approach   Status: awaiting gate          [Cancel run]
Stages
 [ok] Acquire              12 s    4,812 files
 [ok] Inventory            3 s     Python, Java
 [ok] Adapters             41 s    66 entry points (58 adapter, 5 generic, 3 llm)
 [ok] Security facts       2 m     214 facts
 [ok] Deployment artifacts 4 s     env profile 7/9 fields
 [ok] Gap fill             1 m     22 slices, 9.4k tokens
 [..] Gate                 waiting for review     [Open gate (14 items)]
 [  ] Threat generation
 [  ] Verification
 [  ] Scoring
Warnings: 2    Tokens: 38,120   Cost: $0.41   Cache hits: 31%
Coverage report > entry points: adapter 88%, generic 8%, LLM 4%, unresolved 0
```
States: failed stage shows error code, message, and [Retry stage].

## S7. Confirmation gate (FR-G-1 to FR-G-5)
```
Gate  14 open of 62                      [Bulk confirm high confidence] [Skip gate v]
+-------------------------+--------------------------+---------------------+
| Review queue            | Graph focus              | Evidence            |
| > Entry point           |   [Browser]--HTTPS-->    | AccountController.  |
|   GET /accounts/{id}    |     [API gateway]        | java  lines 41-58   |
|   authz.object_level    |        |                 | 41 @GetMapping(...) |
|   = ###### unknown   <- |   [svc-accounts]--SQL--> | 42 public Account   |
|   S medium              |        |   (TB: DB zone) | 43   get(String id){|
| > Boundary  DB zone     |   [(accounts-db)]        | 44   return repo.   |
| > Flow  svc -> payments |                          |   findById(id);     |
|   (j/k move, a confirm, | Facts for selected node  | Searched: middleware,|
|    r reject, u unknown) | authn.required true  S H | annotations, service|
|                         | transport.encrypted ###  | layer. Nothing found.|
|                         |                          | [Confirm] [Edit]    |
|                         |                          | [Reject] [Unknown]  |
+-------------------------+--------------------------+---------------------+
Footer: [Back]                                   [Approve and generate threats]
```
Rules: queue sorted by priority (FR-G-1); confirmed facts become human-sourced and locked; Skip gate shows a confirmation dialog explaining the "unconfirmed model" label.

## S8. Model graph (FR-M-1)
```
Model v7 (confirmed)   View: [Graph v] Layer [All v] Min confidence [Any v] [x] Show unconfirmed
+----------------------------------------------------------------------+
|  +---- TB: Internet ----+     +------ TB: App zone ------+            |
|  | [User] [Partner API] | --> | [Gateway] -> [svc-accts] |            |
|  +----------------------+     |              | SQL        |            |
|                               +--------------v------------+            |
|                                 +--- TB: DB zone ---+                   |
|                                 | [(accounts-db) PII]|                  |
|                                 +--------------------+                  |
|  minimap [ ]                                           Inspector >     |
+----------------------------------------------------------------------+
```
Selecting a node opens the inspector: facts with glyphs, evidence chips, linked threats, comments. Edges dashed when unconfirmed.

## S9. Threat register (FR-T, FR-R, FR-V)
```
Threats  12 open        [Filters: State v  Risk v  Layer v  Tag v  Verified v]  Export v
+------------------------------------------------------------------------------------+
| ID     Title                                  Risk   Verif.    State     Tags        |
| TM-01 S Object-level auth missing on accounts  High  Verified  Proposed  STRIDE:I,E  |
|        D                                              (2 sources)       CWE-639      |
| TM-02 D SQL injection via search endpoint      High  Plausible Accepted  CWE-89      |
| TM-03 H Session token theft                     Med   Needs info Proposed STRIDE:S   |
+------------------------------------------------------------------------------------+
Inspector for TM-01                                                 [Accept] [Reject]
 Scenario: attacker with a valid session requests another user's account id...
 Risk: Likelihood 4 x Impact 5 = High     Rationale: ...      [Override]
 Evidence: S AccountController.java:41-58   S openapi.yaml#/paths/~1accounts~1{id}
 Facts it depends on: authz.object_level_check = unknown (searched: ...)  conf 0.60
 Controls: Server-side object authorization (ASVS 4.2.1)  Status: not present
 Residual risk: High     Requirement: REQ-07  Test: TC-07 (authorization test)
 Comments (2)    Activity
```
Row glyph column: provenance glyph of the weakest supporting fact. Bulk actions: assign, change state, export selection.

## S10. Coverage (FR-T-10, FR-P-5)
```
360 coverage              Model v7      Threat methodology: STRIDE + OWASP API
+----------------------------------------------------------------------+
| Layer                  Status        Evidence  Threats  Highest risk  |
| Business context       Assessed      3         2        Medium        |
| Design and code        Assessed      41        6        High          |
| Data                   Assessed      18        3        High          |
| Identity and access    Assessed      22        4        High          |
| APIs and integrations  Partial       9         2        Medium        |
| Supply chain           Assessed      31        1        Low           |
| Deployment environment Partial       7         2        Medium        |
| Operations             ### Not assessed   0     0        -             |
| AI components          Not applicable -        -        -             |
+----------------------------------------------------------------------+
Risk matrix (5x5) with counts; click a cell to filter the register.
```

## S11. Versions and diff (FR-M-4, FR-R-4)
```
Versions   v7 (current)  v6  v5 ...         Compare: [v6 v] with [v7 v]
+------------------------------------+--------------------------------+
| Model changes                      | Threat changes                 |
| + endpoint POST /refunds           | New: TM-14 Refund abuse        |
| ~ flow svc-accts -> payments       | Changed: TM-03 risk Med -> High|
|     authn.required false -> true   | Resolved: TM-09                |
| - dependency lib-x 1.2             |                                |
+------------------------------------+--------------------------------+
[Set as baseline]   [Export diff]
```

## S12. Reports and exports (FR-O)
```
Reports                                         Model v7   Run #18
Format [PDF v]   Include: [x] Coverage [x] Assumptions [x] Evidence [ ] Test cases
Template [Default v]                                         [Generate]
Recent exports: register.csv, otm.json, dfd.svg, report.pdf   (download)
```
Every export header shows model version, run id, completeness score, unconfirmed label if applicable (FR-O-9).

## S13. Vulnerability Context (separate module, FR-X)

### S13a. Import
```
Vulnerability Context   Context: [Model: payments-api v7 (snapshot) v]  [Choose another]
Imports                                         [Import findings]
+-------------------------------------------------------------------+
| File               Tool             Findings  Imported    Snapshot  |
| semgrep.sarif      Semgrep          84        today       payments v7|
| sbom.cdx.json      CycloneDX        212       today       payments v7|
| zap.json           ZAP              31        today       payments v7|
+-------------------------------------------------------------------+
Banner (if no context): "No architectural context. Ranking uses exploit data only."
```

### S13b. Findings list
```
Findings  327 raw -> 141 groups     Tier: [All v] Mapped: [All v] Sev: [All v]   Export v
+-----------------------------------------------------------------------------------+
| Group (root cause)                  Orig.sev  Tier              Mapped to    Conf  |
| SQL injection in OrderRepo.find()   Critical  Act now           svc-orders   high  |
| Deserialization in lib-x 1.2        Critical  Deprioritized*    lib-x        med   |
| Reflected XSS /search               High      Fix soon          svc-web      high  |
| Outdated TLS in nginx.conf          Medium    Track             edge-proxy   med   |
+-----------------------------------------------------------------------------------+
* Pending sign-off (downgrade of a critical finding)
```

### S13c. Finding detail
```
SQL injection in OrderRepo.find()      Original: Critical   Tier: Act now   [Override]
Sources: Semgrep rule java.sqli.concat (2 hits), ZAP alert 40018 (1 hit)
Mapped to: svc-orders (confidence high, file OrderRepo.java:88)
Why this tier
  Reachability: reachable from POST /orders (internet-facing)        S
  Authentication: required, any authenticated user                    S
  Data affected: financial (orders-db)                                S
  Verified controls on path: WAF rule (does not cover this pattern)   H
  Known exploitation: EPSS 0.12                                       I
  Linked threat: TM-02 SQL injection through search API
Explanation (drafted by model, cannot change the tier) ...
Decision history: no downgrades.        [Export VEX] [Add comment]
```
Downgrade flow: [Propose downgrade] opens `ConfirmDialog` requiring reason, evidence selection (only verified controls selectable), expiry date; routes to a Security Lead for sign-off (FR-X-9).

## S14. Settings (FR-S-1, FR-L)
```
Settings > LLM
Providers                                   [Add provider]
 primary   OpenAI-compatible   https://...   key ****   Redaction required [on]
Job classes
 extraction  Model {small-model v}  Max tokens {2000}  Temp {0}
 reasoning   Model {large-model v}  Max tokens {6000}  Temp {0.2}
 vision      Model {vision v}   (feature flag off)
 reporting   Model {mid-model v}
Budgets  Per run tokens {200000}   Per run cost {$5}   Per project monthly {$100}
Logging  (o) Full  ( ) Metadata only                    [Test connection] [Save]
```
Other tabs: General, Frameworks (enable taxonomies, methodology default), Risk (matrix editor, scoring method), Users and roles, Retention.

## S15. Audit log (FR-A-5)
```
Audit   { Search }  [Actor v] [Action v] [Date range v]                 Export CSV
| Time        Actor        Action                 Target       Summary          |
| 10:42       a.rahman     threat.state_changed   TM-02        Proposed -> Accepted |
| 10:40       a.rahman     gate.confirmed         fact f-318   authz...            |
```

## S16. IT Estate (feature flag, P4)
```
IT Estate   hq-network
Tabs: Overview Sources Graph Attack paths Coverage map Reports
Attack paths (ranked): 1. VPN gateway -> svc account -> domain controller -> backup server
```
Placeholder in P0 to P3: rail entry hidden unless flag on.

## Screen-state checklist (applies to all)
Loading skeleton, empty, error, permission denied, partial data banner, stale banner, rules-only banner, keyboard navigation, focus order, axe check.

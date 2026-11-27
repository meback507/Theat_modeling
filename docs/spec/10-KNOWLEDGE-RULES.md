# 10. Knowledge Base and Rule Packs

Rules produce **candidate threats** deterministically from the canonical model (FR-T-1). The LLM then judges applicability and adds what rules cannot express. Rules never assert a control is missing unless the required fact says absent with a `searched` list.

## 1. Knowledge base contents (FR-K-1)

| Source | Use | Import notes |
|---|---|---|
| CWE | Weakness classes and tags | Check license; store codes, titles, short descriptions |
| CAPEC | Attack patterns and tags | Same |
| MITRE ATT&CK (Enterprise, Cloud) | Technique tags (estate and cloud) | Same |
| MITRE ATLAS | AI system technique tags | Same |
| OWASP Top 10, API Security Top 10, LLM Top 10 | Taxonomy tags and rule groups | Reference by code and short title; link out for full text |
| OWASP ASVS | Requirement and control library | Reference by requirement id and short text |
| LINDDUN | Privacy threat categories | Short category descriptions |
| NIST SP 800-53, CIS Controls, CSA CCM | Control mapping | Respect each license; store ids and titles |
| EPSS, CISA KEV | Exploit intelligence (Vulnerability Context) | Imported as files by the user |

Each import writes `kb_sources` with version and license, and a line in `THIRD_PARTY.md`. Do not paste long copyrighted text; store codes, titles and brief paraphrased descriptions.

## 2. Rule file format

Files: `backend/rules/<pack>/<rule_id>.yaml`. Each rule has a test file `<rule_id>.test.yaml`.

```yaml
id: API-BOLA-001
version: 1
pack: owasp_api
title: Object-level authorization may be missing on endpoint that takes an object id
layer: identity_access
applies_to:                       # selector over the graph
  node_type: entry_point
  where:
    - fact: deploy.exposure
      in: [internet, partner]
    - fact: input.object_id_param
      equals: true
requires_facts:                   # facts that must exist (value may be unknown)
  - authz.object_level_check
condition:                        # evaluated on fact values; unknown handled explicitly
  all:
    - fact: authz.object_level_check
      is: [false, unknown]
unknown_handling: emit_with_needs_info   # emit | skip | emit_with_needs_info
severity_hint: high
weakness_class: broken_object_level_authorization
attack_vector: parameter_tampering
tags:
  - {scheme: OWASP-API, code: API1}
  - {scheme: CWE, code: "639"}
  - {scheme: STRIDE, code: I}
  - {scheme: STRIDE, code: E}
scenario_template: >
  An authenticated user changes the object identifier in {entry_point.name} to another user's value and
  receives or modifies data they do not own.
mitigation_refs: [ASVS-4.2.1, NIST-AC-3]
test_hints: [authorization_test_other_user_object]
```

Rule semantics:
- `applies_to` selects nodes or edges. `where` conditions use fact values.
- `condition.is` accepts `true`, `false`, `unknown`; combinations with `all`, `any`, `none`.
- `unknown_handling` decides what happens when a needed fact is unknown. Default `emit_with_needs_info` creates a candidate flagged "Needs information" and a gate item.
- Graph-query rules use `applies_to.query` with a restricted query DSL (reachability, boundary crossing, path existence), implemented in `core/model/graph_queries.py`. No raw SQL in rule files.
- Every rule file must pass a schema check (`rule.schema.json`) in CI.

Rule test file:
```yaml
cases:
  - name: unknown check emits needs-info candidate
    graph: fixtures/graph_basic.json
    expect: {emitted: 1, needs_info: true}
  - name: confirmed check present emits nothing
    graph: fixtures/graph_with_authz.json
    expect: {emitted: 0}
```

## 3. Starter rule pack (implement these first)

| Rule id | Pack | Selector | Fact condition | Tags |
|---|---|---|---|---|
| STR-S-001 | stride | entry_point exposed | `authn.required` false or unknown | STRIDE:S, CWE-306 |
| STR-S-002 | stride | datastore or service credentials | `secrets.hardcoded` non-empty | STRIDE:S, CWE-798 |
| STR-T-001 | stride | data_flow carrying sensitive data | `transport.encrypted` false or unknown | STRIDE:T, STRIDE:I, CWE-319 |
| STR-T-002 | stride | entry_point with sink | `input.reaches_sink` has sql and `input.validation` not schema | STRIDE:T, CWE-89, CAPEC-66 |
| STR-R-001 | stride | component handling transactions | `ops.logging.audit_events` false or unknown | STRIDE:R, CWE-778 |
| STR-I-001 | stride | datastore with pii or financial data | `data.encrypted_at_rest` false or unknown | STRIDE:I, CWE-311 |
| STR-I-002 | stride | entry_point returning errors | `output.verbose_errors` true | STRIDE:I, CWE-209 |
| STR-D-001 | stride | internet-facing entry_point | `rate_limit.present` false or unknown | STRIDE:D, CWE-770 |
| STR-E-001 | stride | entry_point admin function | `authz.function_level_check` false or unknown | STRIDE:E, CWE-285 |
| API-BOLA-001 | owasp_api | see above | | API1, CWE-639 |
| API-AUTH-001 | owasp_api | login or token endpoint | `rate_limit.present` false or unknown | API2, CWE-307 |
| API-BOPLA-001 | owasp_api | endpoint returning objects | `output.field_filtering` false or unknown | API3, CWE-213 |
| API-RES-001 | owasp_api | list endpoint | `rate_limit.present` false and no pagination limit | API4, CWE-770 |
| API-BFLA-001 | owasp_api | privileged endpoint | `authz.function_level_check` false or unknown | API5, CWE-285 |
| API-SSRF-001 | owasp_api | endpoint with url parameter | `input.reaches_sink` has ssrf | API7, CWE-918 |
| API-MISCONF-001 | owasp_api | component | `deploy.runs_as_root` true or security headers absent | API8, CWE-16 |
| API-INV-001 | owasp_api | api inventory | undocumented endpoints (code vs spec mismatch) | API9 |
| SUP-001 | supply_chain | component | `deps.pinned` false | CWE-1357 |
| SUP-002 | supply_chain | env_item pipeline | `build.pipeline_protected` false or unknown | CAPEC-438 |
| ENV-001 | deployment | component | `deploy.runtime_identity_privileges` includes wildcard | CWE-250 |
| ENV-002 | deployment | env_item | `secrets.store` is env, file or none | CWE-522 |
| ENV-003 | deployment | env_item | `deploy.network_segmented` false or unknown | STRIDE:E |
| OPS-001 | operations | datastore | `ops.backup.tested` false or unknown | STRIDE:D |
| GRAPH-001 | graph_queries | path from internet entry to datastore with pii | no authn edge on path | STRIDE:I |
| GRAPH-002 | graph_queries | data flow crossing a trust boundary | `transport.encrypted` unknown | STRIDE:T, STRIDE:I |
| AI-001 | llm | component `ai.component.type` is llm_app | `ai.prompt_input_untrusted` true | OWASP-LLM:LLM01 |
| PRIV-001 | linddun | datastore with pii | `data.retention_defined` false or unknown | LINDDUN:Ndo |

Fact keys referenced here must exist in `03-DATA-MODEL.md`. Keys not yet in the catalog (`input.object_id_param`, `output.verbose_errors`, `output.field_filtering`) must be added to the catalog together with the extractor or question that produces them, following the catalog rule.

## 4. Framework mapping logic
- A **methodology** decides how analysis is organized: DFD-based STRIDE review (default), or a PASTA-style staged flow (P3).
- A **taxonomy** adds tags: STRIDE, LINDDUN, OWASP lists. One threat can carry several tags.
- The **canonical threat key** is `hash(target_stable_key, weakness_class, attack_vector)`. Candidates from different rules or the LLM with the same key merge into one threat; tags and evidence are unioned; the highest-priority scenario text is kept; contributing rule ids are recorded.

## 5. Mitigation library (starter entries)
Stored in `kb_items` under source `mitigations`; each maps to ASVS, NIST 800-53 and CIS ids.

| Id | Control | Typical mappings |
|---|---|---|
| MIT-AUTHZ-OBJ | Enforce server-side object-level authorization on every request | ASVS 4.2.1, NIST AC-3 |
| MIT-AUTHZ-FUNC | Enforce function-level authorization with deny by default | ASVS 4.1, NIST AC-6 |
| MIT-AUTHN-STRONG | Strong authentication, MFA for privileged roles | ASVS 2.x, NIST IA-2 |
| MIT-RATE-LIMIT | Rate limiting and lockout on authentication and costly endpoints | ASVS 2.2, NIST SC-5 |
| MIT-INPUT-PARAM | Parameterized queries and validated input schemas | ASVS 5.3, NIST SI-10 |
| MIT-TLS | TLS for all flows crossing a boundary | ASVS 9.1, NIST SC-8 |
| MIT-ENC-REST | Encrypt sensitive data at rest with managed keys | ASVS 6.x, NIST SC-28 |
| MIT-SECRETS | Secrets in a vault or KMS, none in code or images | ASVS 2.10, NIST IA-5 |
| MIT-AUDIT-LOG | Audit logging of security events with integrity protection | ASVS 7.x, NIST AU-2 |
| MIT-SEGMENT | Network segmentation and least-privilege network policy | NIST SC-7, CIS 12 |
| MIT-LEAST-PRIV | Least-privilege runtime identities | NIST AC-6, CIS 5 |
| MIT-PIN-DEPS | Pin and verify dependencies, scan for vulnerabilities | ASVS 14.2, NIST SA-12 |
| MIT-PIPELINE | Protect build and deploy pipeline, signed artifacts | NIST SA-10, CIS 16 |
| MIT-BACKUP | Isolated, tested backups | NIST CP-9, CIS 11 |
| MIT-LLM-GUARD | Treat model input as untrusted, constrain tool use, filter output | OWASP LLM01, LLM02 |

Verify the ASVS and control ids against the imported source versions before release; treat this table as a starting point.

## 6. Control presence
Controls present in the model are `control` nodes with `control.present` facts (`enforced_at`, `scope`). A mitigation is "present" for a threat only if a verified `control.present` fact covers the target. The risk engine computes residual risk from presence and (for Vulnerability Context) from per-attack-class effectiveness.

## 7. Semgrep-style code rules
Project-owned rules in `backend/rules/semgrep/` emit security facts (not findings). Example categories: sink reached by request parameter (sql, os_command, file path, template, deserialization, ssrf, xml, redirect), authentication decorators and middleware, authorization checks near object access, password hashing, cookie flags, hardcoded secrets (value never stored). Each rule has positive and negative test files and maps its output to a fact key from the catalog. Do not copy third-party registry rules without a license check.

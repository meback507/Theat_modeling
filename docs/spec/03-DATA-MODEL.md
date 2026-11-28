# 03. Data Model

PostgreSQL. All tables have `tenant_id uuid not null` and row-level security. Ids are UUIDv7 unless stated. Timestamps are `timestamptz`. JSON columns are `jsonb`.

## 1. Enumerations

| Enum | Values |
|---|---|
| `source_type` | `deterministic`, `llm`, `human`, `imported` |
| `fact_status` | `proposed`, `confirmed`, `rejected`, `unknown` |
| `confidence_band` | `low` (<0.4), `medium` (0.4 to 0.7), `high` (>0.7) |
| `threat_state` | `proposed`, `accepted`, `rejected`, `needs_info`, `mitigated`, `verified`, `risk_accepted` |
| `verification_state` | `verified`, `plausible`, `needs_info` |
| `run_status` | `created`, `queued`, `ingesting`, `modeling`, `awaiting_gate`, `threat_generation`, `verifying`, `scoring`, `completed`, `failed`, `cancelled`, `budget_exceeded` |
| `node_type` | `system`, `component`, `datastore`, `queue`, `external_system`, `actor`, `trust_boundary`, `entry_point`, `dependency`, `data_asset`, `control`, `env_item` (extensions add namespaced types, e.g. `app.http_endpoint`, `aws.s3_bucket`) |
| `edge_type` | `data_flow`, `call`, `contains`, `trusts`, `depends_on`, `protects`, `permits` |
| `layer` | `business_context`, `design_code`, `data`, `identity_access`, `apis_integrations`, `supply_chain`, `deployment_env`, `operations`, `ai_components` |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `role` | `admin`, `security_lead`, `analyst`, `viewer`, `ci_client` |

## 2. Core DDL (abridged but complete for the columns the code depends on)

```sql
-- Identity and access
create table tenants (id uuid primary key, name text not null, created_at timestamptz default now());
create table users (
  id uuid primary key, tenant_id uuid not null references tenants,
  email citext unique not null, name text, password_hash text, totp_secret_enc bytea,
  role role not null default 'analyst', is_active boolean default true, created_at timestamptz default now());
create table project_members (
  tenant_id uuid not null, project_id uuid not null, user_id uuid not null,
  role role not null, primary key (project_id, user_id));
create table api_tokens (
  id uuid primary key, tenant_id uuid not null, user_id uuid not null, name text,
  token_hash text not null, scopes text[] not null, expires_at timestamptz, last_used_at timestamptz);

-- Projects, inputs, runs
create table projects (
  id uuid primary key, tenant_id uuid not null, kind text not null check (kind in ('application','estate')),
  name text not null, purpose text, scope jsonb not null default '{}',
  exposure text, data_sensitivity text[], threat_actors text[], compliance text[],
  methodology text, taxonomies text[], risk_method text default 'qualitative_matrix',
  business_rules jsonb default '[]', settings jsonb default '{}', archived boolean default false,
  created_by uuid, created_at timestamptz default now());
create table inputs (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null,
  kind text not null,            -- repo, zip, diagram, document, openapi, iac, answer, findings
  approach text check (approach in ('code','artifact','shared')),
  sha256 text not null, size_bytes bigint, storage_uri text not null,
  meta jsonb default '{}', created_by uuid, created_at timestamptz default now());
create table runs (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null,
  approach text not null, status run_status not null default 'created',
  config jsonb not null,         -- methodology, taxonomies, rule pack versions, budgets
  baseline_version_id uuid, result_version_id uuid,
  tokens_in bigint default 0, tokens_out bigint default 0, cost_usd numeric(12,4) default 0,
  error jsonb, created_by uuid, created_at timestamptz default now(), finished_at timestamptz);
create table run_inputs (run_id uuid, input_id uuid, primary key (run_id, input_id));
create table run_stages (
  id uuid primary key, tenant_id uuid not null, run_id uuid not null, stage text not null,
  status text not null, input_hash text, started_at timestamptz, ended_at timestamptz,
  counts jsonb default '{}', tokens_in bigint default 0, tokens_out bigint default 0,
  cost_usd numeric(12,4) default 0, warnings jsonb default '[]', unique (run_id, stage, input_hash));

-- Canonical model
create table model_versions (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null,
  parent_id uuid, run_id uuid, label text, is_confirmed boolean default false,
  completeness jsonb default '{}',  -- per layer: {score, evidence_count, assessed}
  coverage_report jsonb default '{}', created_at timestamptz default now());
create table nodes (
  id uuid primary key, tenant_id uuid not null, version_id uuid not null,
  stable_key text not null,          -- survives across versions for diffing
  type text not null, name text not null, parent_node_id uuid,
  attrs jsonb default '{}', content_hash text not null,
  layer layer, unique (version_id, stable_key));
create table edges (
  id uuid primary key, tenant_id uuid not null, version_id uuid not null,
  stable_key text not null, type text not null,
  src_node_id uuid not null, dst_node_id uuid not null,
  attrs jsonb default '{}',          -- protocol, authn, data_classes, encrypted
  content_hash text not null, unique (version_id, stable_key));
create table facts (
  id uuid primary key, tenant_id uuid not null, version_id uuid not null,
  subject_kind text not null check (subject_kind in ('node','edge','project')),
  subject_id uuid not null, key text not null, value jsonb not null,   -- value may be {"unknown":true}
  source_type source_type not null, extractor text, extractor_version text,
  confidence numeric(3,2) not null check (confidence between 0 and 1),
  band confidence_band not null, status fact_status not null default 'proposed',
  searched jsonb,                    -- required when value says absent
  layer layer, locked boolean default false,
  first_seen_version uuid, last_seen_version uuid, created_at timestamptz default now());
create table evidence (
  id uuid primary key, tenant_id uuid not null, owner_kind text not null check (owner_kind in ('fact','threat','node','edge','finding')),
  owner_id uuid not null, kind text not null check (kind in ('file','diagram','document','answer','scanner')),
  ref text not null,                 -- path, diagram element id, document id
  range jsonb,                       -- {start_line,end_line} or {page,span}
  input_id uuid, content_hash text, excerpt_redacted text);
create table assumptions (
  id uuid primary key, tenant_id uuid not null, version_id uuid not null, fact_id uuid not null,
  reason text not null, confirmed_by uuid, confirmed_at timestamptz);
create table gate_items (
  id uuid primary key, tenant_id uuid not null, run_id uuid not null, version_id uuid not null,
  fact_id uuid, node_id uuid, reason text not null, priority numeric(6,3) not null,
  state text not null default 'open' check (state in ('open','confirmed','edited','rejected','unknown')),
  resolved_by uuid, resolved_at timestamptz);

-- Threats
create table threats (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null, version_id uuid not null,
  threat_key text not null,          -- hash(target, weakness_class, attack_vector)
  title text not null, scenario text not null, weakness_class text, attack_vector text,
  layer layer not null, state threat_state not null default 'proposed',
  verification verification_state not null, confidence numeric(3,2) not null,
  likelihood smallint, impact smallint, risk_score numeric(5,2), risk_level severity,
  risk_factors jsonb, risk_rationale text, risk_override jsonb,
  residual_risk severity, unconfirmed_model boolean default false,
  assignee uuid, due_date date, created_at timestamptz default now(),
  unique (version_id, threat_key));
create table threat_targets (threat_id uuid, target_kind text, target_id uuid, primary key (threat_id, target_kind, target_id));
create table threat_facts (threat_id uuid, fact_id uuid, primary key (threat_id, fact_id));   -- confidence dependency
create table threat_tags (threat_id uuid, scheme text, code text, primary key (threat_id, scheme, code));  -- STRIDE:S, CWE:639, CAPEC:122, OWASP-API:API1
create table controls_applied (threat_id uuid, control_id text, status text, evidence_fact_id uuid);
create table requirements (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null, threat_id uuid,
  title text not null, body text, standard_ref text, status text default 'open',
  owner uuid, due_date date);
create table test_cases (
  id uuid primary key, tenant_id uuid not null, threat_id uuid not null, kind text,
  title text, spec jsonb not null, status text default 'draft');
create table comments (
  id uuid primary key, tenant_id uuid not null, target_kind text, target_id uuid,
  author uuid, body text, created_at timestamptz default now());

-- Platform
create table audit_log (
  id bigserial primary key, tenant_id uuid not null, actor uuid, action text not null,
  target_kind text, target_id uuid, summary jsonb, at timestamptz default now());
create table llm_calls (
  id uuid primary key, tenant_id uuid not null, run_id uuid, stage text,
  prompt_id text not null, prompt_version text not null, model text not null, job_class text,
  tokens_in int, tokens_out int, cost_usd numeric(10,5), cache_hit boolean,
  validation text, redactions jsonb, latency_ms int, created_at timestamptz default now());
create table settings (tenant_id uuid, key text, value jsonb, primary key (tenant_id, key));
create table exports (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null,
  version_id uuid not null, run_id uuid, format text not null,
  status text not null default 'completed', options jsonb not null default '{}',
  filename text not null, media_type text not null, sha256 text not null,
  size_bytes bigint not null, storage_uri text not null, idempotency_key text,
  created_by uuid, created_at timestamptz default now(), completed_at timestamptz);

-- Knowledge base
create table kb_sources (id text primary key, name text, version text, license text, imported_at timestamptz);
create table kb_items (source_id text, code text, title text, body jsonb, primary key (source_id, code));
create table kb_mappings (from_source text, from_code text, to_source text, to_code text, kind text);
create table rule_packs (id text, version text, manifest_hash text, enabled boolean, primary key (id, version));
```

## 3. Vulnerability Context tables (separate module)

```sql
create table vuln_snapshots (
  id uuid primary key, tenant_id uuid not null, project_id uuid, source text not null check (source in ('platform_model','otm_import','none')),
  model_version_id uuid, otm jsonb, frozen_at timestamptz default now(), content_hash text not null);
create table vuln_imports (
  id uuid primary key, tenant_id uuid not null, snapshot_id uuid, tool text, format text,
  sha256 text not null, storage_uri text, counts jsonb, imported_by uuid, imported_at timestamptz default now());
create table vuln_findings (
  id uuid primary key, tenant_id uuid not null, import_id uuid not null, group_id uuid,
  tool text, rule_id text, cwe text[], title text, description text,
  severity severity, location jsonb,        -- {file,line} | {url,method} | {package,version} | {resource}
  raw jsonb, fingerprint text not null);
create table vuln_groups (
  id uuid primary key, tenant_id uuid not null, root_cause_key text not null, title text,
  mapped_node_id uuid, mapping_confidence numeric(3,2), mapping_status text default 'unmapped');
create table vuln_assessments (
  id uuid primary key, tenant_id uuid not null, group_id uuid not null, snapshot_id uuid not null,
  tier text not null check (tier in ('act_now','fix_soon','track','deprioritized')),
  original_severity severity, factors jsonb not null, linked_threat_key text,
  confidence numeric(3,2), explanation text, evidence jsonb, created_at timestamptz default now());
create table vuln_decisions (
  id uuid primary key, tenant_id uuid not null, assessment_id uuid not null,
  action text not null check (action in ('confirm','override','downgrade_approved','downgrade_rejected')),
  reason text, signed_off_by uuid, expires_at date, re_review_on_snapshot_change boolean default true,
  created_at timestamptz default now());
create table vuln_control_effectiveness (
  snapshot_id uuid, control_key text, attack_class text, effectiveness text check (effectiveness in ('none','reduces','blocks')),
  verified boolean not null, evidence jsonb, primary key (snapshot_id, control_key, attack_class));
create table vuln_exploit_intel (cve text primary key, epss numeric(6,5), kev boolean, source_date date);
```

Rule: only `vuln_*` tables are written by the `vuln` package; it reads model tables through `core/model` read interfaces.

## 4. Row-level security pattern

```sql
alter table <t> enable row level security;
create policy tenant_isolation on <t>
  using (tenant_id = current_setting('app.tenant_id')::uuid)
  with check (tenant_id = current_setting('app.tenant_id')::uuid);
```
The API sets `app.tenant_id` per request transaction. Workers set it per job.

## 5. Provenance envelope (JSON Schema, used by API and LLM outputs)

```json
{
  "$id": "provenance.schema.json",
  "type": "object",
  "required": ["source", "evidence", "confidence", "status"],
  "properties": {
    "source": {
      "type": "object",
      "required": ["type"],
      "properties": {
        "type": {"enum": ["deterministic", "llm", "human", "imported"]},
        "extractor": {"type": "string"},
        "extractor_version": {"type": "string"}
      }
    },
    "evidence": {
      "type": "array", "minItems": 1,
      "items": {
        "type": "object", "required": ["kind", "ref"],
        "properties": {
          "kind": {"enum": ["file", "diagram", "document", "answer", "scanner"]},
          "ref": {"type": "string"},
          "range": {"type": "object"},
          "excerpt": {"type": "string", "maxLength": 600}
        }
      }
    },
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "status": {"enum": ["proposed", "confirmed", "rejected", "unknown"]},
    "searched": {"type": "array", "items": {"type": "string"}}
  }
}
```
An evidence list may be empty only when `status` is `unknown` and `searched` is present.

## 6. Fact key catalog (v1)

Fact keys are dotted and namespaced. Each rule in `10-KNOWLEDGE-RULES.md` declares which keys it needs. Values are JSON; `{"unknown": true}` is valid for every key.

| Key | Subject | Value | Layer |
|---|---|---|---|
| `authn.required` | entry_point | boolean | identity_access |
| `authn.mechanism` | entry_point / component | enum: session, jwt, oauth2, api_key, mtls, basic, none | identity_access |
| `authz.object_level_check` | entry_point | boolean | identity_access |
| `authz.function_level_check` | entry_point | boolean | identity_access |
| `authz.role_model` | component | list of roles | identity_access |
| `input.validation` | entry_point | enum: schema, ad_hoc, none | design_code |
| `input.object_id_param` | entry_point | boolean | design_code |
| `input.reaches_sink` | entry_point | list of {sink_type: sql, os_command, file, template, deserialization, ssrf, xml, ldap, redirect} | design_code |
| `input.pagination_limit` | entry_point | boolean | operations |
| `output.encoding` | entry_point | boolean | design_code |
| `output.verbose_errors` | entry_point / component | boolean | design_code |
| `output.field_filtering` | entry_point | boolean | design_code |
| `api.spec_mismatch` | entry_point / project | {kind, method, path, source} | apis_integrations |
| `authn.password_hashing` | component | enum: argon2, bcrypt, scrypt, pbkdf2, weak | identity_access |
| `http.security_headers` | component | {csp, hsts, x_frame_options, x_content_type_options} | deployment_env |
| `session.cookie_flags` | component | {secure, httponly, samesite} | identity_access |
| `token.lifetime_seconds` | component | integer | identity_access |
| `rate_limit.present` | entry_point | boolean | operations |
| `transport.encrypted` | edge | boolean | data |
| `transport.protocol` | edge | string | data |
| `data.classes` | node / edge | list: pii, financial, health, credentials, secrets, public, internal | data |
| `data.encrypted_at_rest` | datastore | boolean | data |
| `data.retention_defined` | datastore | boolean | data |
| `secrets.hardcoded` | component | list of {type, location} (values never stored) | supply_chain |
| `secrets.store` | env_item | enum: vault, kms, env, file, none | deployment_env |
| `deps.vulnerable_known` | dependency | list of {id} (from imported SCA data only) | supply_chain |
| `deps.pinned` | component | boolean | supply_chain |
| `build.pipeline_protected` | env_item | boolean | supply_chain |
| `deploy.exposure` | component / env_item | enum: internet, partner, internal, local | deployment_env |
| `deploy.hosting` | env_item | enum: k8s, vm, serverless, paas, on_prem | deployment_env |
| `deploy.ingress_path` | env_item | enum/string: alb, nginx_ingress, api_gateway, load_balancer, nodeport, compose_ports, direct, none | deployment_env |
| `deploy.config_management` | env_item | enum/string: terraform, helm, gitops, cloudformation, compose, env_files, manual | deployment_env |
| `deploy.runs_as_root` | component | boolean | deployment_env |
| `deploy.network_segmented` | env_item | boolean | deployment_env |
| `deploy.runtime_identity_privileges` | component | list of permissions | deployment_env |
| `ops.logging.audit_events` | component | boolean | operations |
| `ops.monitoring.alerting` | env_item | boolean | operations |
| `ops.backup.tested` | datastore | boolean | operations |
| `ai.component.type` | component | enum: llm_app, agent, rag, ml_model | ai_components |
| `ai.prompt_input_untrusted` | component | boolean | ai_components |
| `biz.invariant` | project | {id, text} | business_context |
| `biz.workflow` | project | {id, name, steps[]} | business_context |
| `control.present` | node | {control_id, enforced_at, scope} | by control |

Adding a new key requires: this catalog entry, an extractor or question that produces it, and at least one rule or report that consumes it.

## 7. Stable keys
`stable_key` for nodes: `<type>:<normalized-identity>` such as `app.http_endpoint:GET /api/accounts/{id}` or `component:svc-accounts`. For edges: `<type>:<src stable_key>-><dst stable_key>`. The same entity across versions keeps the same stable key; diffs compare by stable key and content hash.

## 8. OTM mapping
| Platform | OTM |
|---|---|
| project / system | `project`, `representations` |
| component, datastore, external_system | `components` with `type` |
| trust_boundary | `trustZones` |
| data_flow edge | `dataflows` |
| threat | `threats` (provenance and evidence in `attributes`) |
| control | `mitigations` |
Provenance, confidence and evidence are serialized under `attributes.tmp`.

## 9. Retention
`inputs.storage_uri` objects, `llm_calls` and run logs follow project retention settings. Audit records are never deleted by retention jobs. Deleting a project cascades to its rows and artifacts and writes an audit record.

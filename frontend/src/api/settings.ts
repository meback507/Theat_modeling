import type { RoleName } from "../design/types";
import { apiRequest } from "./client";

export interface LLMProviderSetting {
  name: string;
  kind: "anthropic" | "openai" | "gemini" | "openai_compatible" | "mock";
  api_base: string | null;
  api_key_env: string | null;
  redaction_required: boolean;
  configured?: boolean;
}

export interface LLMJobClassSetting {
  provider: string;
  model: string;
  max_tokens: number;
  temperature: number;
}

export interface LLMBudgetSetting {
  run_token_budget: number;
  run_cost_budget_usd: number;
}

export interface LLMSettingsResponse {
  providers: LLMProviderSetting[];
  job_classes: Record<string, LLMJobClassSetting>;
  budgets: LLMBudgetSetting;
  log_mode: "metadata_only" | "full";
  redaction_required: boolean;
  rules_only: boolean;
  stability_sample_size: number;
  rules_only_mode: boolean;
  rules_only_reason: string;
  unavailable_capabilities: string[];
}

export interface LLMSettingsUpdateRequest {
  providers: Array<{
    name: string;
    kind: LLMProviderSetting["kind"];
    api_base: string | null;
    api_key_env: string | null;
    redaction_required: boolean;
  }>;
  job_classes: Record<string, LLMJobClassSetting>;
  budgets: LLMBudgetSetting;
  log_mode: "metadata_only" | "full";
  redaction_required: boolean;
  rules_only: boolean;
  stability_sample_size: number;
}

export interface LLMTestResponse {
  ok: boolean;
  status: string;
  provider: string;
  model: string;
  validation: string;
  latency_ms: number;
  error_code: string | null;
  message: string;
}

export type SupportedTaxonomy = "cwe" | "capec" | "attack" | "owasp_api" | "owasp_llm" | "atlas";

export interface FrameworkSettingsPayload {
  enabled_methodologies: Array<"stride" | "pasta" | "linddun">;
  default_methodology: "stride" | "pasta" | "linddun";
  enabled_taxonomies: SupportedTaxonomy[];
}

export interface RiskSettingsPayload {
  method: "qualitative_matrix" | "dread" | "cvss_like";
  critical_min: number;
  high_min: number;
  medium_min: number;
  low_min: number;
  override_matrix: Record<string, string>;
}

export interface RetentionSettingsPayload {
  inputs_days: number;
  llm_prompts_days: number;
  audit_log_days: number;
  exports_days: number;
}

export interface TenantUserRecord {
  id: string;
  tenant_id: string;
  email: string;
  name: string | null;
  role: RoleName;
  is_active: boolean;
  totp_enabled: boolean;
  created_at: string;
}

export interface UserListResponse {
  items: TenantUserRecord[];
  next_cursor: string | null;
  total: number | null;
}

export interface AuditEntryRecord {
  id: number;
  actor: string | null;
  action: string;
  target_kind: string | null;
  target_id: string | null;
  summary: Record<string, unknown>;
  at: string;
}

export interface AuditListResponse {
  items: AuditEntryRecord[];
  next_cursor: string | null;
  total: number;
  format: "json";
}

export interface AuditFilterParams {
  action?: string;
  actor?: string;
  target_kind?: string;
  since?: string;
  until?: string;
  cursor?: string;
  limit?: number;
}

export async function getLlmSettings(): Promise<LLMSettingsResponse> {
  return apiRequest<LLMSettingsResponse>("/api/v1/settings/llm");
}

export async function updateLlmSettings(
  payload: LLMSettingsUpdateRequest,
): Promise<LLMSettingsResponse> {
  return apiRequest<LLMSettingsResponse>("/api/v1/settings/llm", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function testLlmSettings(): Promise<LLMTestResponse> {
  return apiRequest<LLMTestResponse>("/api/v1/settings/llm/test", {
    method: "POST",
  });
}

export async function getFrameworkSettings(): Promise<FrameworkSettingsPayload> {
  return apiRequest<FrameworkSettingsPayload>("/api/v1/settings/frameworks");
}

export async function updateFrameworkSettings(
  payload: FrameworkSettingsPayload,
): Promise<FrameworkSettingsPayload> {
  return apiRequest<FrameworkSettingsPayload>("/api/v1/settings/frameworks", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function getRiskSettings(): Promise<RiskSettingsPayload> {
  return apiRequest<RiskSettingsPayload>("/api/v1/settings/risk");
}

export async function updateRiskSettings(
  payload: RiskSettingsPayload,
): Promise<RiskSettingsPayload> {
  return apiRequest<RiskSettingsPayload>("/api/v1/settings/risk", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function getRetentionSettings(): Promise<RetentionSettingsPayload> {
  return apiRequest<RetentionSettingsPayload>("/api/v1/settings/retention");
}

export async function updateRetentionSettings(
  payload: RetentionSettingsPayload,
): Promise<RetentionSettingsPayload> {
  return apiRequest<RetentionSettingsPayload>("/api/v1/settings/retention", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function listUsers(): Promise<UserListResponse> {
  return apiRequest<UserListResponse>("/api/v1/users");
}

export async function createUser(payload: {
  email: string;
  name?: string | null;
  password: string;
  role: RoleName;
}): Promise<TenantUserRecord> {
  return apiRequest<TenantUserRecord>("/api/v1/users", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function patchUser(
  userId: string,
  payload: { role?: RoleName; is_active?: boolean },
): Promise<TenantUserRecord> {
  return apiRequest<TenantUserRecord>(`/api/v1/users/${userId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

function buildAuditParams(filters: AuditFilterParams): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.action?.trim()) params.set("action", filters.action.trim());
  if (filters.actor?.trim()) params.set("actor", filters.actor.trim());
  if (filters.target_kind?.trim()) params.set("target_kind", filters.target_kind.trim());
  if (filters.since?.trim()) params.set("since", filters.since.trim());
  if (filters.until?.trim()) params.set("until", filters.until.trim());
  if (filters.cursor?.trim()) params.set("cursor", filters.cursor.trim());
  if (filters.limit !== undefined) params.set("limit", String(filters.limit));
  return params;
}

export async function queryAuditLog(
  filters: AuditFilterParams = {},
): Promise<AuditListResponse> {
  const qs = buildAuditParams(filters).toString();
  return apiRequest<AuditListResponse>(`/api/v1/audit${qs ? `?${qs}` : ""}`);
}

export function buildAuditCsvUrl(filters: AuditFilterParams = {}): string {
  const params = buildAuditParams(filters);
  params.set("format", "csv");
  return `/api/v1/audit?${params.toString()}`;
}

export interface KBImportBundleInput {
  source: { id: string; name: string; version: string; license: string };
  items: Array<{ code: string; title: string; body?: Record<string, unknown> }>;
  mappings?: Array<{
    from_source: string;
    from_code: string;
    to_source: string;
    to_code: string;
    kind: string;
  }>;
}

export interface KBSourceDiff {
  source_id: string;
  previous_version: string | null;
  incoming_version: string;
  source_changed: boolean;
  items_added: string[];
  items_updated: string[];
  items_removed: string[];
  items_unchanged_count: number;
  mappings_added_count: number;
  mappings_removed_count: number;
  mappings_unchanged_count: number;
}

export interface KBImportResponse {
  dry_run: boolean;
  applied: boolean;
  revision_id: string | null;
  diffs: KBSourceDiff[];
}

export async function previewOrApplyKbImport(payload: {
  bundles: KBImportBundleInput[];
  dry_run: boolean;
  replace_source?: boolean;
}): Promise<KBImportResponse> {
  return apiRequest<KBImportResponse>("/api/v1/kb/import", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function rollbackKbImport(revisionId: string): Promise<KBImportResponse> {
  return apiRequest<KBImportResponse>("/api/v1/kb/import/rollback", {
    method: "POST",
    body: JSON.stringify({ revision_id: revisionId }),
  });
}

export interface DraftRuleRecord {
  id: string;
  tenant_id: string;
  project_id: string | null;
  rule_id: string;
  pack: string;
  title: string;
  rule_yaml: string;
  positive_cases: Array<Record<string, unknown>>;
  negative_cases: Array<Record<string, unknown>>;
  rationale: string;
  source_fact_key: string | null;
  evidence_refs: Array<Record<string, unknown>>;
  status: "draft" | "tested" | "approved" | "rejected";
  tests_passed: boolean;
  test_results: Record<string, unknown>;
  proposed_by: string | null;
  approved_by: string | null;
  approved_at: string | null;
  rejected_reason: string | null;
  created_at: string;
}

export async function listDraftRules(status?: string): Promise<{ items: DraftRuleRecord[] }> {
  const qs = status ? `?status=${encodeURIComponent(status)}` : "";
  return apiRequest<{ items: DraftRuleRecord[] }>(`/api/v1/rules/drafts${qs}`);
}

export async function proposeDraftRule(payload: {
  project_id?: string | null;
  fact_key: string;
  evidence_excerpt: string;
  evidence_ref: string;
}): Promise<DraftRuleRecord> {
  return apiRequest<DraftRuleRecord>("/api/v1/rules/drafts/propose", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function testDraftRule(
  draftId: string,
  payload: {
    rule_yaml?: string | null;
    positive_cases?: Array<Record<string, unknown>> | null;
    negative_cases?: Array<Record<string, unknown>> | null;
  } = {},
): Promise<DraftRuleRecord> {
  return apiRequest<DraftRuleRecord>(`/api/v1/rules/drafts/${draftId}/test`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function reviewDraftRule(
  draftId: string,
  approve: boolean,
  reason?: string | null,
): Promise<DraftRuleRecord> {
  return apiRequest<DraftRuleRecord>(`/api/v1/rules/drafts/${draftId}/review`, {
    method: "POST",
    body: JSON.stringify({ approve, reason: reason ?? null }),
  });
}

export interface AdapterJiraSetting {
  enabled: boolean;
  base_url: string | null;
  project_key: string | null;
  email_env: string | null;
  token_env: string | null;
  issue_type: string;
  configured?: boolean;
}

export interface AdapterDefectDojoSetting {
  enabled: boolean;
  base_url: string | null;
  engagement_id: number | null;
  token_env: string | null;
  product_id: number | null;
  configured?: boolean;
}

export interface AdapterSonarQubeSetting {
  enabled: boolean;
  base_url: string | null;
  project_key: string | null;
  token_env: string | null;
  organization: string | null;
  configured?: boolean;
}

export interface AdaptersSettingsPayload {
  jira: AdapterJiraSetting;
  defectdojo: AdapterDefectDojoSetting;
  sonarqube: AdapterSonarQubeSetting;
}

export async function getAdaptersSettings(): Promise<AdaptersSettingsPayload> {
  return apiRequest<AdaptersSettingsPayload>("/api/v1/settings/adapters");
}

export async function updateAdaptersSettings(payload: {
  jira: Omit<AdapterJiraSetting, "configured">;
  defectdojo: Omit<AdapterDefectDojoSetting, "configured">;
  sonarqube: Omit<AdapterSonarQubeSetting, "configured">;
}): Promise<AdaptersSettingsPayload> {
  return apiRequest<AdaptersSettingsPayload>("/api/v1/settings/adapters", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export interface ReportBrandingPayload {
  organization_name: string;
  report_title_prefix: string;
  header_text: string;
  footer_text: string;
  classification_label: string;
  accent_color: string;
}

export interface RulePackSummaryRecord {
  id: string;
  version: string;
  manifest_hash: string | null;
  enabled: boolean;
  rule_count: number;
}

export interface SignedRulePackManifestRecord {
  algorithm: string;
  signer_id: string;
  combined_hash: string;
  signature: string;
  packs: RulePackSummaryRecord[];
}

export interface TenantKeyMetadataRecord {
  id: string;
  tenant_id: string;
  key_version: number;
  algorithm: string;
  dek_fingerprint: string;
  status: string;
  created_by: string | null;
  created_at: string;
  rotated_at: string | null;
}

export interface TenantKeyRotationResult {
  new_key: TenantKeyMetadataRecord;
  previous_version: number | null;
  totp_secrets_rotated: number;
  rotated_at: string;
}

export interface RetentionSweepResult {
  dry_run: boolean;
  inputs_deleted: number;
  llm_calls_deleted: number;
  exports_deleted: number;
  audit_deleted: number;
  ran_at: string;
}

export interface TenantOpsSummaryRecord {
  tenant_id: string;
  active_key_version: number | null;
  key_versions_total: number;
  retention_settings: Record<string, unknown>;
  counts: Record<string, number>;
  generated_at: string;
}

export async function getBrandingSettings(): Promise<ReportBrandingPayload> {
  return apiRequest<ReportBrandingPayload>("/api/v1/settings/branding");
}

export async function updateBrandingSettings(
  payload: ReportBrandingPayload,
): Promise<ReportBrandingPayload> {
  return apiRequest<ReportBrandingPayload>("/api/v1/settings/branding", {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function getSignedRulePackManifest(): Promise<SignedRulePackManifestRecord> {
  return apiRequest<SignedRulePackManifestRecord>("/api/v1/rules/packs/signature");
}

export async function listTenantKeys(): Promise<{ items: TenantKeyMetadataRecord[] }> {
  return apiRequest<{ items: TenantKeyMetadataRecord[] }>("/api/v1/settings/keys");
}

export async function rotateTenantKey(): Promise<TenantKeyRotationResult> {
  return apiRequest<TenantKeyRotationResult>("/api/v1/settings/keys/rotate", {
    method: "POST",
  });
}

export async function runRetentionSweep(dryRun: boolean): Promise<RetentionSweepResult> {
  return apiRequest<RetentionSweepResult>("/api/v1/settings/retention/sweep", {
    method: "POST",
    body: JSON.stringify({ dry_run: dryRun }),
  });
}

export async function getTenantOpsSummary(): Promise<TenantOpsSummaryRecord> {
  return apiRequest<TenantOpsSummaryRecord>("/api/v1/ops/tenant-summary");
}

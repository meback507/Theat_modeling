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

export interface FrameworkSettingsPayload {
  enabled_methodologies: Array<"stride" | "pasta" | "linddun">;
  default_methodology: "stride" | "pasta" | "linddun";
  enabled_taxonomies: Array<"cwe" | "capec" | "attack" | "owasp_api">;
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

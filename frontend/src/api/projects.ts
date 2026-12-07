import { apiRequest, apiRequestVoid } from "./client";

export type ProjectKind = "application" | "estate";
export type ProjectApproach = "code" | "artifact" | "shared";
export type InputKind =
  | "repo"
  | "zip"
  | "diagram"
  | "document"
  | "openapi"
  | "iac"
  | "answer"
  | "findings";

export interface MissingInputItem {
  key: string;
  label: string;
  accepted_kinds: string[];
}

export interface InputRequirementStatus {
  key: string;
  label: string;
  accepted_kinds: string[];
  satisfied: boolean;
  matched_input_ids: string[];
}

export interface ProjectRecord {
  id: string;
  tenant_id: string;
  kind: ProjectKind;
  name: string;
  purpose: string | null;
  scope: Record<string, unknown>;
  approach: ProjectApproach;
  exposure: string | null;
  data_sensitivity: string[];
  threat_actors: string[];
  compliance: string[];
  methodology: string | null;
  taxonomies: string[];
  risk_method: string;
  business_rules: string[];
  archived: boolean;
  created_by: string | null;
  created_at: string;
  etag: string;
  missing_mandatory: MissingInputItem[];
  ready_to_run: boolean;
}

export interface ProjectListResponse {
  items: ProjectRecord[];
  next_cursor: string | null;
  total: number | null;
}

export interface ProjectCreatePayload {
  kind: ProjectKind;
  name: string;
  purpose?: string | null;
  scope: Record<string, unknown>;
  approach?: ProjectApproach | null;
  exposure?: string | null;
  data_sensitivity?: string[];
  threat_actors?: string[];
  compliance?: string[];
  methodology?: string | null;
  taxonomies?: string[];
  risk_method?: string;
  business_rules?: string[];
}

export type ProjectUpdatePayload = Partial<ProjectCreatePayload>;

export interface ProjectInputRecord {
  id: string;
  project_id: string;
  kind: InputKind;
  approach: ProjectApproach | null;
  sha256: string;
  size_bytes: number | null;
  storage_uri: string;
  meta: Record<string, unknown>;
  created_by: string | null;
  created_at: string;
  deduplicated: boolean;
}

export interface InputListResponse {
  items: ProjectInputRecord[];
}

export interface RepoInputPayload {
  kind: "repo";
  url: string;
  ref: string;
  token_ref?: string | null;
  approach?: ProjectApproach | null;
}

export interface LayerCompletenessItem {
  layer: string;
  score: number;
  evidence_count: number;
  assessed: boolean;
  status: string;
}

export interface CompletenessResponse {
  project_id: string;
  approach: string;
  ready_to_run: boolean;
  mandatory: InputRequirementStatus[];
  recommended: InputRequirementStatus[];
  missing_mandatory: MissingInputItem[];
  assessed_layers: number;
  total_evidence: number;
  layers: LayerCompletenessItem[];
}

export interface GapQuestionRecord {
  id: string;
  project_id: string;
  version_id: string | null;
  question_text: string;
  answer_type: string;
  choices: unknown[];
  maps_to_fact_key: string;
  subject_kind: string;
  subject_id: string | null;
  status: string;
  answer_value: unknown;
  fact_id: string | null;
  created_at: string;
  answered_at: string | null;
}

export interface GapQuestionsListResponse {
  items: GapQuestionRecord[];
}

export interface BusinessRulesResponse {
  rules: string[];
  etag: string;
}

export interface RunStartResponse {
  run_id: string;
  status_url: string;
  status: string;
  approach: string;
}

export async function listProjects(options?: {
  includeArchived?: boolean;
  limit?: number;
  cursor?: string | null;
}): Promise<ProjectListResponse> {
  const params = new URLSearchParams();
  if (options?.includeArchived) {
    params.set("include_archived", "true");
  }
  if (options?.limit !== undefined) {
    params.set("limit", String(options.limit));
  }
  if (options?.cursor) {
    params.set("cursor", options.cursor);
  }
  const qs = params.toString();
  return apiRequest<ProjectListResponse>(`/api/v1/projects${qs ? `?${qs}` : ""}`);
}

export async function getProject(projectId: string): Promise<ProjectRecord> {
  return apiRequest<ProjectRecord>(`/api/v1/projects/${projectId}`);
}

export async function createProject(payload: ProjectCreatePayload): Promise<ProjectRecord> {
  return apiRequest<ProjectRecord>("/api/v1/projects", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateProject(
  projectId: string,
  payload: ProjectUpdatePayload,
  ifMatch: string,
): Promise<ProjectRecord> {
  return apiRequest<ProjectRecord>(`/api/v1/projects/${projectId}`, {
    method: "PATCH",
    headers: { "If-Match": ifMatch },
    body: JSON.stringify(payload),
  });
}

export async function archiveProject(projectId: string): Promise<void> {
  await apiRequestVoid(`/api/v1/projects/${projectId}`, {
    method: "DELETE",
  });
}

export async function duplicateProject(source: ProjectRecord): Promise<ProjectRecord> {
  return createProject({
    kind: source.kind,
    name: `${source.name} (copy)`.slice(0, 200),
    purpose: source.purpose,
    scope: source.scope,
    approach: source.approach,
    exposure: source.exposure,
    data_sensitivity: source.data_sensitivity,
    threat_actors: source.threat_actors,
    compliance: source.compliance,
    methodology: source.methodology,
    taxonomies: source.taxonomies,
    risk_method: source.risk_method,
    business_rules: source.business_rules,
  });
}

export async function listProjectInputs(projectId: string): Promise<InputListResponse> {
  return apiRequest<InputListResponse>(`/api/v1/projects/${projectId}/inputs`);
}

export async function registerRepoInput(
  projectId: string,
  payload: Omit<RepoInputPayload, "kind"> & { kind?: "repo" },
): Promise<ProjectInputRecord> {
  return apiRequest<ProjectInputRecord>(`/api/v1/projects/${projectId}/inputs`, {
    method: "POST",
    body: JSON.stringify({ kind: "repo", ...payload }),
  });
}

export async function uploadFileInput(
  projectId: string,
  payload: {
    kind: Exclude<InputKind, "repo" | "answer">;
    approach?: ProjectApproach | null;
    file: File;
  },
): Promise<ProjectInputRecord> {
  const form = new FormData();
  form.set("kind", payload.kind);
  if (payload.approach) {
    form.set("approach", payload.approach);
  }
  form.set("file", payload.file);
  return apiRequest<ProjectInputRecord>(`/api/v1/projects/${projectId}/inputs`, {
    method: "POST",
    body: form,
  });
}

export async function deleteProjectInput(projectId: string, inputId: string): Promise<void> {
  await apiRequestVoid(`/api/v1/projects/${projectId}/inputs/${inputId}`, {
    method: "DELETE",
  });
}

export async function getProjectCompleteness(projectId: string): Promise<CompletenessResponse> {
  return apiRequest<CompletenessResponse>(`/api/v1/projects/${projectId}/completeness`);
}

export async function listGapQuestions(
  projectId: string,
  status: "open" | "answered" = "open",
): Promise<GapQuestionsListResponse> {
  return apiRequest<GapQuestionsListResponse>(
    `/api/v1/projects/${projectId}/questions?status=${encodeURIComponent(status)}`,
  );
}

export async function answerGapQuestion(
  projectId: string,
  questionId: string,
  answer: unknown,
): Promise<GapQuestionRecord> {
  return apiRequest<GapQuestionRecord>(
    `/api/v1/projects/${projectId}/questions/${questionId}/answer`,
    {
      method: "POST",
      body: JSON.stringify({ answer }),
    },
  );
}

export async function putBusinessRules(
  projectId: string,
  rules: string[],
  ifMatch?: string,
): Promise<BusinessRulesResponse> {
  const headers: Record<string, string> = {};
  if (ifMatch) {
    headers["If-Match"] = ifMatch;
  }
  return apiRequest<BusinessRulesResponse>(`/api/v1/projects/${projectId}/business-rules`, {
    method: "PUT",
    headers,
    body: JSON.stringify({ rules }),
  });
}

export async function startProjectRun(
  projectId: string,
  payload?: {
    approach?: ProjectApproach | null;
    input_ids?: string[] | null;
    config?: Record<string, unknown>;
    baseline_version_id?: string | null;
  },
  idempotencyKey?: string,
): Promise<RunStartResponse> {
  const key = idempotencyKey ?? `ui-run-${String(Date.now())}-${Math.random().toString(36).slice(2, 8)}`;
  return apiRequest<RunStartResponse>(`/api/v1/projects/${projectId}/runs`, {
    method: "POST",
    headers: { "Idempotency-Key": key },
    body: JSON.stringify(payload ?? {}),
  });
}

export interface HybridDriftFinding {
  finding_id: string;
  category:
    | "undocumented_code_entry_point"
    | "unimplemented_design_component"
    | "fact_value_drift"
    | "unmatched_flow_drift";
  severity: "high" | "medium" | "low";
  subject_signature: string;
  code_ref: string | null;
  design_ref: string | null;
  fact_key?: string | null;
  design_value?: string | null;
  code_value?: string | null;
  summary: string;
}

export interface HybridDriftReport {
  version_id: string | null;
  drift_count: number;
  undocumented_code_count: number;
  unimplemented_design_count: number;
  fact_drift_count: number;
  flow_drift_count: number;
  findings: HybridDriftFinding[];
}

export interface RulePackPinRecord {
  project_id: string;
  pinned_combined_hash: string | null;
  pinned_packs: Record<string, string>;
}

export async function getVersionHybridDrift(versionId: string): Promise<HybridDriftReport> {
  return apiRequest<HybridDriftReport>(`/api/v1/versions/${encodeURIComponent(versionId)}/hybrid-drift`);
}

export async function getProjectRulePackPin(projectId: string): Promise<RulePackPinRecord> {
  return apiRequest<RulePackPinRecord>(`/api/v1/projects/${encodeURIComponent(projectId)}/rule-pack-pin`);
}

export async function updateProjectRulePackPin(
  projectId: string,
  payload: {
    pinned_combined_hash: string | null;
    pinned_packs: Record<string, string>;
  },
): Promise<RulePackPinRecord> {
  return apiRequest<RulePackPinRecord>(`/api/v1/projects/${encodeURIComponent(projectId)}/rule-pack-pin`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

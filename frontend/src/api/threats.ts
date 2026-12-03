import { apiRequest } from "./client";
import type { Severity, ThreatState, VerificationState } from "../design/types";

export interface ThreatTag {
  scheme: string;
  code: string;
}

export interface ThreatControl {
  control_id: string;
  status: string | null;
  evidence_fact_id: string | null;
  standard_refs: string[];
}

export interface ThreatEvidence {
  id: string;
  kind: string;
  ref: string;
  range: {
    start_line?: number;
    end_line?: number;
    element_id?: string;
    page?: number;
  } | null;
  input_id: string | null;
  content_hash: string | null;
  excerpt_redacted: string | null;
}

export interface ThreatFact {
  id: string;
  key: string;
  value: unknown;
  status: string;
  confidence: number;
  layer: string | null;
}

export interface ThreatTestCase {
  id: string;
  threat_id: string;
  kind: string | null;
  title: string | null;
  spec: Record<string, unknown>;
  status: string;
}

export interface ThreatComment {
  id: string;
  target_kind: string;
  target_id: string;
  author: string | null;
  author_name: string | null;
  author_email: string | null;
  body: string;
  mentions: string[];
  created_at: string;
}

export interface RequirementRecord {
  id: string;
  project_id: string;
  threat_id: string | null;
  title: string;
  body: string | null;
  standard_ref: string | null;
  status: string;
  owner: string | null;
  due_date: string | null;
}

export interface ThreatSummary {
  id: string;
  project_id: string;
  version_id: string;
  threat_key: string;
  title: string;
  scenario: string;
  weakness_class: string | null;
  attack_vector: string | null;
  layer: string;
  state: ThreatState;
  verification: VerificationState;
  confidence: number;
  likelihood: number | null;
  impact: number | null;
  risk_score: number | null;
  risk_level: Severity | null;
  residual_risk: Severity | null;
  unconfirmed_model: boolean;
  assignee: string | null;
  due_date: string | null;
  tags: ThreatTag[];
  created_at: string;
}

export interface ThreatDetail extends ThreatSummary {
  risk_factors: Record<string, unknown> | null;
  risk_rationale: string | null;
  risk_override: Record<string, unknown> | null;
  target_ids: string[];
  evidence: ThreatEvidence[];
  facts: ThreatFact[];
  controls: ThreatControl[];
  requirements: RequirementRecord[];
  test_cases: ThreatTestCase[];
  comments: ThreatComment[];
}

export interface ThreatListResponse {
  items: ThreatSummary[];
  next_cursor: string | null;
  total: number;
}

export interface ThreatBulkResponse {
  updated_count: number;
  updated_ids: string[];
  action: string;
}

export interface ThreatFilterQuery {
  state?: string | null;
  risk?: string | null;
  layer?: string | null;
  tag?: string | null;
  verification?: string | null;
  assignee?: string | null;
  sort?: string | null;
  limit?: number;
  cursor?: string | null;
}

export async function listVersionThreats(
  versionId: string,
  filters?: ThreatFilterQuery,
): Promise<ThreatListResponse> {
  const params = new URLSearchParams();
  if (filters?.state && filters.state !== "all") {
    params.set("filter[state]", filters.state);
  }
  if (filters?.risk && filters.risk !== "all") {
    params.set("filter[risk]", filters.risk);
  }
  if (filters?.layer && filters.layer !== "all") {
    params.set("filter[layer]", filters.layer);
  }
  if (filters?.tag?.trim()) {
    params.set("filter[tag]", filters.tag.trim());
  }
  if (filters?.verification && filters.verification !== "all") {
    params.set("filter[verification]", filters.verification);
  }
  if (filters?.assignee?.trim()) {
    params.set("filter[assignee]", filters.assignee.trim());
  }
  if (filters?.sort) {
    params.set("sort", filters.sort);
  }
  if (filters?.limit !== undefined) {
    params.set("limit", String(filters.limit));
  }
  if (filters?.cursor) {
    params.set("cursor", filters.cursor);
  }
  const qs = params.toString();
  return apiRequest<ThreatListResponse>(`/api/v1/versions/${versionId}/threats${qs ? `?${qs}` : ""}`);
}

export async function getThreatDetail(threatId: string): Promise<ThreatDetail> {
  return apiRequest<ThreatDetail>(`/api/v1/threats/${threatId}`);
}

export async function patchThreat(
  threatId: string,
  payload: {
    state?: ThreatState;
    reason?: string | null;
    expires_on?: string | null;
    assignee?: string | null;
    clear_assignee?: boolean;
    due_date?: string | null;
    risk_override?: {
      likelihood?: number | null;
      impact?: number | null;
      factors?: Record<string, unknown>;
      reason: string;
    };
  },
): Promise<ThreatSummary> {
  return apiRequest<ThreatSummary>(`/api/v1/threats/${threatId}`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export async function acceptThreatRisk(
  threatId: string,
  payload: { expires_on: string; reason: string },
): Promise<ThreatSummary> {
  return apiRequest<ThreatSummary>(`/api/v1/threats/${threatId}/risk-accept`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function postThreatComment(threatId: string, body: string): Promise<ThreatComment> {
  return apiRequest<ThreatComment>(`/api/v1/threats/${threatId}/comments`, {
    method: "POST",
    body: JSON.stringify({ body }),
  });
}

export async function bulkUpdateThreats(payload: {
  ids: string[];
  action: "set_state" | "assign" | "set_due_date";
  value?: unknown;
  reason?: string | null;
  expires_on?: string | null;
}): Promise<ThreatBulkResponse> {
  return apiRequest<ThreatBulkResponse>("/api/v1/threats/bulk", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function createProjectRequirement(
  projectId: string,
  payload: {
    threat_id?: string | null;
    title: string;
    body?: string | null;
    standard_ref?: string | null;
  },
): Promise<RequirementRecord> {
  return apiRequest<RequirementRecord>(`/api/v1/projects/${projectId}/requirements`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listProjectRequirements(
  projectId: string,
): Promise<{ items: RequirementRecord[] }> {
  return apiRequest<{ items: RequirementRecord[] }>(`/api/v1/projects/${projectId}/requirements`);
}

export async function patchProjectRequirement(
  projectId: string,
  payload: {
    requirement_id: string;
    status?: "open" | "in_progress" | "done" | "wont_fix";
    title?: string | null;
    standard_ref?: string | null;
  },
): Promise<RequirementRecord> {
  return apiRequest<RequirementRecord>(`/api/v1/projects/${projectId}/requirements`, {
    method: "PATCH",
    body: JSON.stringify(payload),
  });
}

export interface AttackTreeNode {
  node_id: string;
  kind: "goal" | "and_gate" | "or_gate" | "leaf_condition" | "mitigation";
  label: string;
  weakness_class: string | null;
  status: "satisfied" | "open" | "mitigated" | "unknown";
  evidence_refs: string[];
  fact_keys: string[];
  control_id: string | null;
  children: AttackTreeNode[];
}

export interface ThreatAttackTreeResponse {
  threat_id: string;
  threat_key: string;
  root: AttackTreeNode;
  summary: Record<string, unknown>;
  mermaid_diagram: string;
}

export interface PastaStageSummary {
  stage_number: number;
  stage_id: string;
  code: string;
  title: string;
  objective: string;
  element_count: number;
  threat_count: number;
  highlights: string[];
  threat_keys: string[];
}

export interface PastaWorkflowResponse {
  methodology: string;
  stages: PastaStageSummary[];
}

export async function getThreatAttackTree(threatId: string): Promise<ThreatAttackTreeResponse> {
  return apiRequest<ThreatAttackTreeResponse>(`/api/v1/threats/${threatId}/attack-tree`);
}

export async function getVersionPastaWorkflow(versionId: string): Promise<PastaWorkflowResponse> {
  return apiRequest<PastaWorkflowResponse>(`/api/v1/versions/${versionId}/pasta`);
}

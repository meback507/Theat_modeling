import type { FindingTier, Severity } from "../design/types";
import { apiRequest, apiRequestBlob } from "./client";

export type VulnSnapshotSource = "platform_model" | "otm_import" | "none";

export interface VulnSnapshotRecord {
  id: string;
  tenant_id: string;
  project_id: string | null;
  source: VulnSnapshotSource;
  model_version_id: string | null;
  content_hash: string;
  frozen_at: string;
  node_count: number;
  threat_count: number;
  banner: string | null;
}

export interface VulnImportRecord {
  id: string;
  tenant_id: string;
  snapshot_id: string | null;
  filename: string;
  tool: string;
  format: string;
  sha256: string;
  storage_uri: string | null;
  counts: Record<string, unknown>;
  imported_by: string | null;
  imported_at: string;
}

export interface VulnFindingRecord {
  id: string;
  import_id: string;
  group_id: string | null;
  tool: string;
  rule_id: string;
  cwe: string[];
  title: string;
  description: string;
  severity: Severity;
  location: Record<string, unknown>;
  evidence: Record<string, unknown>;
  fingerprint: string;
}

export type VulnDecisionAction =
  | "confirm"
  | "override"
  | "downgrade_proposed"
  | "downgrade_approved"
  | "downgrade_rejected";

export interface VulnDecisionRecord {
  id: string;
  assessment_id: string;
  action: VulnDecisionAction;
  target_tier: string | null;
  reason: string | null;
  evidence_ids: string[];
  signed_off_by: string | null;
  expires_at: string | null;
  re_review_on_snapshot_change: boolean;
  created_at: string;
}

export interface VulnControlEffectivenessRecord {
  snapshot_id: string;
  control_key: string;
  attack_class: string;
  effectiveness: "none" | "reduces" | "blocks";
  verified: boolean;
  evidence: Record<string, unknown>;
}

export interface VulnGroupSummaryRecord {
  id: string;
  snapshot_id: string | null;
  root_cause_key: string;
  title: string;
  severity: Severity;
  tier: FindingTier | null;
  mapped_node_id: string | null;
  mapped_node_key: string | null;
  mapped_node_name: string | null;
  mapping_confidence: number | null;
  mapping_status: string;
  raw_count: number;
  tools: string[];
  cwes: string[];
  sample_locations: Array<Record<string, unknown>>;
  re_review_required: boolean;
  architectural_context: boolean;
}

export interface VulnGroupDetailRecord {
  id: string;
  snapshot_id: string | null;
  root_cause_key: string;
  title: string;
  severity: Severity;
  tier: FindingTier | null;
  mapped_node_id: string | null;
  mapped_node_key: string | null;
  mapped_node_name: string | null;
  mapping_confidence: number | null;
  mapping_status: string;
  raw_count: number;
  tools: string[];
  cwes: string[];
  findings: VulnFindingRecord[];
  assessment_id: string | null;
  linked_threat_key: string | null;
  factors: Record<string, unknown>;
  explanation: string | null;
  review_again_if: string[];
  decisions: VulnDecisionRecord[];
  re_review_required: boolean;
  architectural_context: boolean;
}

export interface VulnGroupListResponse {
  items: VulnGroupSummaryRecord[];
  next_cursor: string | null;
  total: number;
  raw_findings_total: number;
}

export type VulnExportFormat =
  | "csv"
  | "json"
  | "sarif"
  | "vex_openvex"
  | "vex_cyclonedx"
  | "report"
  | "feedback";

export async function listVulnSnapshots(
  projectId?: string,
): Promise<{ items: VulnSnapshotRecord[]; total: number }> {
  const params = new URLSearchParams();
  if (projectId) params.set("project_id", projectId);
  const qs = params.toString();
  return apiRequest(`/api/v1/vuln/snapshots${qs ? `?${qs}` : ""}`);
}

export async function createVulnSnapshot(payload: {
  source: VulnSnapshotSource;
  project_id?: string | null;
  model_version_id?: string | null;
  file?: File | null;
}): Promise<VulnSnapshotRecord> {
  if (payload.file) {
    const form = new FormData();
    form.set("source", payload.source);
    if (payload.project_id) form.set("project_id", payload.project_id);
    form.set("file", payload.file);
    return apiRequest("/api/v1/vuln/snapshots", { method: "POST", body: form });
  }
  return apiRequest("/api/v1/vuln/snapshots", {
    method: "POST",
    body: JSON.stringify({
      source: payload.source,
      project_id: payload.project_id ?? null,
      model_version_id: payload.model_version_id ?? null,
    }),
  });
}

export async function listVulnImports(
  snapshotId?: string,
): Promise<{ items: VulnImportRecord[]; total: number }> {
  const params = new URLSearchParams();
  if (snapshotId) params.set("snapshot_id", snapshotId);
  const qs = params.toString();
  return apiRequest(`/api/v1/vuln/imports${qs ? `?${qs}` : ""}`);
}

export async function importVulnFindings(payload: {
  snapshot_id?: string;
  files: File[];
  tool?: string;
  format?: string;
}): Promise<{ import_id: string; total_findings: number; total_groups: number }> {
  const form = new FormData();
  if (payload.snapshot_id) form.set("snapshot_id", payload.snapshot_id);
  if (payload.tool) form.set("tool", payload.tool);
  if (payload.format) form.set("format", payload.format);
  for (const file of payload.files) {
    form.append("files", file);
  }
  return apiRequest("/api/v1/vuln/imports", { method: "POST", body: form });
}

export async function uploadVulnIntel(
  kind: "epss" | "kev",
  file: File,
): Promise<{ kind: string; records_processed: number; inserted: number; updated: number }> {
  const form = new FormData();
  form.set("file", file);
  return apiRequest(`/api/v1/vuln/intel/${kind}`, { method: "PUT", body: form });
}

export async function listSnapshotControls(
  snapshotId: string,
): Promise<{ snapshot_id: string; items: VulnControlEffectivenessRecord[]; total: number }> {
  return apiRequest(`/api/v1/vuln/snapshots/${snapshotId}/controls`);
}

export async function upsertSnapshotControls(
  snapshotId: string,
  controls: Array<{
    control_key: string;
    attack_class: string;
    effectiveness: "none" | "reduces" | "blocks";
    verified: boolean;
    evidence: Record<string, unknown>;
  }>,
): Promise<{ snapshot_id: string; items: VulnControlEffectivenessRecord[]; total: number }> {
  return apiRequest(`/api/v1/vuln/snapshots/${snapshotId}/controls`, {
    method: "PUT",
    body: JSON.stringify({ controls }),
  });
}

export async function runVulnAssessments(payload: {
  snapshot_id: string;
  questionnaire?: Record<string, unknown>;
  use_llm_explanation?: boolean;
}): Promise<{ total: number }> {
  return apiRequest("/api/v1/vuln/assessments", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listVulnFindings(filters: {
  snapshot_id?: string;
  tier?: string;
  mapped?: string;
  severity?: string;
  q?: string;
}): Promise<VulnGroupListResponse> {
  const params = new URLSearchParams();
  if (filters.snapshot_id) params.set("snapshot_id", filters.snapshot_id);
  if (filters.tier) params.set("tier", filters.tier);
  if (filters.mapped) params.set("mapped", filters.mapped);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.q) params.set("q", filters.q);
  const qs = params.toString();
  return apiRequest(`/api/v1/vuln/findings${qs ? `?${qs}` : ""}`);
}

export async function getVulnFindingGroup(groupId: string): Promise<VulnGroupDetailRecord> {
  return apiRequest(`/api/v1/vuln/findings/${groupId}`);
}

export async function remapVulnGroup(
  groupId: string,
  nodeStableKey: string,
  snapshotId?: string | null,
): Promise<VulnGroupDetailRecord> {
  return apiRequest(`/api/v1/vuln/findings/${groupId}/mapping`, {
    method: "POST",
    body: JSON.stringify({
      node_stable_key: nodeStableKey,
      snapshot_id: snapshotId ?? null,
    }),
  });
}

export async function createVulnDecision(
  assessmentId: string,
  payload: {
    action: "confirm" | "override" | "downgrade_proposed";
    target_tier?: FindingTier | null;
    reason: string;
    evidence_ids: string[];
    expires_at?: string | null;
    re_review_on_snapshot_change?: boolean;
  },
): Promise<VulnDecisionRecord> {
  return apiRequest(`/api/v1/vuln/assessments/${assessmentId}/decisions`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function signOffVulnDecision(
  decisionId: string,
  approve: boolean,
  note: string,
): Promise<VulnDecisionRecord> {
  return apiRequest(`/api/v1/vuln/decisions/${decisionId}/sign-off`, {
    method: "POST",
    body: JSON.stringify({ approve, note }),
  });
}

export async function exportVulnFindings(
  format: VulnExportFormat,
  snapshotId: string | null,
): Promise<{ filename: string; sha256: string | null; blob: Blob }> {
  return apiRequestBlob("/api/v1/vuln/exports", {
    method: "POST",
    body: JSON.stringify({ format, snapshot_id: snapshotId }),
  });
}

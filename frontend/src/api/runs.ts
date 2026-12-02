import { apiRequest } from "./client";

export interface RunStageRecord {
  id: string;
  run_id: string;
  stage: string;
  status: string;
  input_hash: string | null;
  started_at: string | null;
  ended_at: string | null;
  counts: Record<string, number>;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
  warnings: string[];
}

export interface RunErrorDetail {
  code?: string;
  message?: string;
  stage?: string;
}

export interface RunRecord {
  id: string;
  tenant_id: string;
  project_id: string;
  approach: string;
  status: string;
  config: Record<string, unknown>;
  baseline_version_id: string | null;
  result_version_id: string | null;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
  error: RunErrorDetail | null;
  created_by: string | null;
  created_at: string;
  finished_at: string | null;
  stages: RunStageRecord[];
  counts_summary: Record<string, number>;
  warnings: string[];
}

export interface RunListResponse {
  items: RunRecord[];
  next_cursor: string | null;
  total: number | null;
}

export interface CoverageReportRecord {
  run_id: string;
  version_id: string | null;
  adapter_pct: number;
  generic_pct: number;
  llm_pct: number;
  unresolved_pct: number;
  total_entry_points: number;
  raw: Record<string, unknown>;
}

export interface EvidenceSnapshot {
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

export interface GateFactSnapshot {
  id: string;
  subject_kind: string;
  subject_id: string;
  key: string;
  value: unknown;
  source_type: "deterministic" | "llm" | "human" | "imported";
  extractor: string | null;
  confidence: number;
  band: "low" | "medium" | "high";
  status: "proposed" | "confirmed" | "rejected" | "unknown";
  searched: string[] | null;
  layer: string | null;
  locked: boolean;
}

export interface GateNodeSnapshot {
  id: string;
  stable_key: string;
  type: string;
  name: string;
  parent_node_id: string | null;
  layer: string | null;
  attrs: Record<string, unknown>;
}

export interface GateItemRecord {
  id: string;
  run_id: string;
  version_id: string;
  fact_id: string | null;
  node_id: string | null;
  reason: string;
  priority: number;
  state: string;
  resolved_by: string | null;
  resolved_at: string | null;
  fact: GateFactSnapshot | null;
  node: GateNodeSnapshot | null;
  evidence: EvidenceSnapshot[];
}

export interface GateQueueResponse {
  version_id: string;
  is_confirmed: boolean;
  open_count: number;
  total_count: number;
  items: GateItemRecord[];
}

export type GateAction = "confirm" | "edit" | "reject" | "unknown";

export interface BulkConfirmResponse {
  version_id: string;
  confirmed_count: number;
  undone_count: number;
  undo_token: string | null;
  expires_at: string | null;
}

export interface GateApproveResponse {
  version_id: string;
  run_id: string | null;
  is_confirmed: boolean;
  unconfirmed_model: boolean;
  skipped: boolean;
  dispatched_post_gate: boolean;
}

export interface ModelVersionSummary {
  id: string;
  project_id: string;
  parent_id: string | null;
  run_id: string | null;
  label: string | null;
  is_confirmed: boolean;
  completeness: Record<string, unknown>;
  coverage_report: Record<string, unknown>;
  open_gate_items: number;
  created_at: string;
}

export interface ModelVersionListResponse {
  items: ModelVersionSummary[];
}

export interface FactListResponse {
  items: GateFactSnapshot[];
}

export interface EdgeSummaryRecord {
  id: string;
  stable_key: string;
  type: string;
  src_node_id: string;
  dst_node_id: string;
  attrs: Record<string, unknown>;
}

export interface ModelGraphResponse {
  version_id: string;
  nodes: GateNodeSnapshot[];
  edges: EdgeSummaryRecord[];
}

export interface NodeDetailResponse {
  version_id: string;
  node: GateNodeSnapshot;
  facts: GateFactSnapshot[];
  evidence: EvidenceSnapshot[];
  linked_threat_ids: string[];
}

export interface RunStatusEvent {
  run_id: string;
  status: string;
  tokens_in: number;
  tokens_out: number;
  cost_usd: number;
  stages: Array<{ stage: string; status: string }>;
}

export interface DiffNodeSnapshot {
  stable_key: string;
  node_type: string;
  name: string;
  layer: string | null;
  attrs: Record<string, unknown>;
  content_hash: string;
}

export interface DiffEdgeSnapshot {
  stable_key: string;
  edge_type: string;
  src_stable_key: string;
  dst_stable_key: string;
  attrs: Record<string, unknown>;
  content_hash: string;
}

export interface DiffFactSnapshot {
  subject_kind: string;
  subject_ref: string;
  key: string;
  value: unknown;
  status: string;
  confidence: number;
  source_type: string;
}

export interface DiffThreatSnapshot {
  threat_key: string;
  title: string;
  layer: string;
  state: string;
  verification: string;
  confidence: number;
  risk_level: string | null;
  residual_risk: string | null;
  risk_score: number | null;
}

export interface ChangedNodeDiff {
  stable_key: string;
  before: DiffNodeSnapshot;
  after: DiffNodeSnapshot;
}

export interface ChangedEdgeDiff {
  stable_key: string;
  before: DiffEdgeSnapshot;
  after: DiffEdgeSnapshot;
}

export interface ChangedFactDiff {
  subject_kind: string;
  subject_ref: string;
  key: string;
  before: DiffFactSnapshot;
  after: DiffFactSnapshot;
}

export interface ChangedThreatDiff {
  threat_key: string;
  change_kind: string;
  reason: string;
  before: DiffThreatSnapshot | null;
  after: DiffThreatSnapshot | null;
}

export interface DiffSummary {
  nodes_added: number;
  nodes_changed: number;
  nodes_removed: number;
  nodes_unchanged: number;
  edges_added: number;
  edges_changed: number;
  edges_removed: number;
  facts_added: number;
  facts_changed: number;
  facts_removed: number;
  threats_new: number;
  threats_changed: number;
  threats_resolved: number;
  threats_reopened: number;
  threats_unchanged: number;
}

export interface VersionDiffResponse {
  version_a_id: string;
  version_b_id: string;
  added_nodes: DiffNodeSnapshot[];
  removed_nodes: DiffNodeSnapshot[];
  changed_nodes: ChangedNodeDiff[];
  unchanged_node_keys: string[];
  added_edges: DiffEdgeSnapshot[];
  removed_edges: DiffEdgeSnapshot[];
  changed_edges: ChangedEdgeDiff[];
  added_facts: DiffFactSnapshot[];
  removed_facts: DiffFactSnapshot[];
  changed_facts: ChangedFactDiff[];
  new_threats: DiffThreatSnapshot[];
  changed_threats: ChangedThreatDiff[];
  resolved_threats: ChangedThreatDiff[];
  reopened_threats: ChangedThreatDiff[];
  unchanged_threat_keys: string[];
  summary: DiffSummary;
}

export async function getVersionDiff(
  versionA: string,
  versionB: string,
): Promise<VersionDiffResponse> {
  return apiRequest<VersionDiffResponse>(`/api/v1/versions/${versionA}/diff/${versionB}`);
}

export async function listProjectRuns(projectId: string): Promise<RunListResponse> {
  return apiRequest<RunListResponse>(`/api/v1/projects/${projectId}/runs`);
}

export async function getRun(runId: string): Promise<RunRecord> {
  return apiRequest<RunRecord>(`/api/v1/runs/${runId}`);
}

export async function getRunCoverageReport(runId: string): Promise<CoverageReportRecord> {
  return apiRequest<CoverageReportRecord>(`/api/v1/runs/${runId}/coverage-report`);
}

export async function cancelRun(runId: string): Promise<RunRecord> {
  return apiRequest<RunRecord>(`/api/v1/runs/${runId}/cancel`, {
    method: "POST",
  });
}

export async function retryRunStage(runId: string, stage: string): Promise<RunRecord> {
  return apiRequest<RunRecord>(`/api/v1/runs/${runId}/retry-stage`, {
    method: "POST",
    body: JSON.stringify({ stage }),
  });
}

export async function listProjectVersions(projectId: string): Promise<ModelVersionListResponse> {
  return apiRequest<ModelVersionListResponse>(`/api/v1/projects/${projectId}/versions`);
}

export async function getVersionSummary(versionId: string): Promise<ModelVersionSummary> {
  return apiRequest<ModelVersionSummary>(`/api/v1/versions/${versionId}`);
}

export async function getVersionGraph(
  versionId: string,
  filters?: {
    layer?: string | null;
    minConfidence?: number | null;
    includeUnconfirmed?: boolean;
  },
): Promise<ModelGraphResponse> {
  const params = new URLSearchParams();
  if (filters?.layer && filters.layer !== "all") {
    params.set("layer", filters.layer);
  }
  if (filters?.minConfidence !== null && filters?.minConfidence !== undefined) {
    params.set("min_confidence", String(filters.minConfidence));
  }
  if (filters?.includeUnconfirmed !== undefined) {
    params.set("include_unconfirmed", String(filters.includeUnconfirmed));
  }
  const qs = params.toString();
  return apiRequest<ModelGraphResponse>(`/api/v1/versions/${versionId}/graph${qs ? `?${qs}` : ""}`);
}

export async function getVersionNodeDetail(
  versionId: string,
  nodeId: string,
): Promise<NodeDetailResponse> {
  return apiRequest<NodeDetailResponse>(`/api/v1/versions/${versionId}/nodes/${nodeId}`);
}

export async function getGateQueue(versionId: string): Promise<GateQueueResponse> {
  return apiRequest<GateQueueResponse>(`/api/v1/versions/${versionId}/gate`);
}

export async function listVersionFacts(
  versionId: string,
  options?: { subjectId?: string },
): Promise<FactListResponse> {
  const qs = options?.subjectId ? `?subject_id=${encodeURIComponent(options.subjectId)}` : "";
  return apiRequest<FactListResponse>(`/api/v1/versions/${versionId}/facts${qs}`);
}

export async function resolveGateItem(
  gateItemId: string,
  payload: { action: GateAction; value?: unknown; note?: string | null },
): Promise<GateItemRecord> {
  return apiRequest<GateItemRecord>(`/api/v1/gate-items/${gateItemId}/resolve`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function patchFact(
  factId: string,
  value: unknown,
  note?: string | null,
): Promise<GateFactSnapshot> {
  return apiRequest<GateFactSnapshot>(`/api/v1/facts/${factId}`, {
    method: "PATCH",
    body: JSON.stringify({ value, note: note ?? null }),
  });
}

export async function bulkConfirmGate(
  versionId: string,
  payload: { min_confidence?: number; undo_token?: string },
): Promise<BulkConfirmResponse> {
  return apiRequest<BulkConfirmResponse>(`/api/v1/versions/${versionId}/gate/bulk-confirm`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function approveGate(
  versionId: string,
  skip: boolean,
): Promise<GateApproveResponse> {
  return apiRequest<GateApproveResponse>(`/api/v1/versions/${versionId}/gate/approve`, {
    method: "POST",
    body: JSON.stringify({ skip }),
  });
}

export function subscribeRunEvents(
  runId: string,
  onEvent: (event: RunStatusEvent) => void,
): () => void {
  if (typeof EventSource === "undefined") {
    return () => undefined;
  }
  const source = new EventSource(`/api/v1/runs/${runId}/events`, {
    withCredentials: true,
  });
  const handler = (raw: Event) => {
    const msg = raw as MessageEvent<string>;
    try {
      const parsed = JSON.parse(msg.data) as RunStatusEvent;
      onEvent(parsed);
    } catch {
      // Ignore malformed SSE payload
    }
  };
  source.addEventListener("run_status", handler);
  source.onerror = () => {
    source.close();
  };
  return () => {
    source.removeEventListener("run_status", handler);
    source.close();
  };
}

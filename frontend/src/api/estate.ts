import type { Severity } from "../design/types";
import { apiRequest } from "./client";

export const ESTATE_OPAQUE_NOTICE_FALLBACK =
  "Applications appear as opaque assets inside this IT Estate model; there is no application-level depth.";

export type EstateSourceKind =
  | "firewall"
  | "ad_entra"
  | "cmdb"
  | "cloud_snapshot"
  | "flow_log"
  | "iac";

export type ProvenanceOrigin = "design" | "observed";
export type EstateExportFormat = "md" | "json" | "csv";
export type EstateCoverageStatus = "covered" | "partial" | "gap" | "unknown";

export interface EstateCatalogRecord {
  node_types: string[];
  edge_types: string[];
  provenance_origins: string[];
  opaque_app_notice: string;
}

export interface CrownJewelSpecRecord {
  asset_key: string;
  name: string;
  criticality: "critical" | "high" | "medium" | "low";
  data_classes: string[];
}

export interface EstateScopeRecord {
  sites: string[];
  networks: string[];
  accounts: string[];
  environment_type: "on_prem" | "cloud" | "hybrid" | "multi_cloud";
  crown_jewels: CrownJewelSpecRecord[];
  data_classes: string[];
}

export interface EstateOriginConflictRecord {
  subject_key: string;
  fact_key: string;
  design_value: unknown;
  observed_value: unknown;
  design_source: string;
  observed_source: string;
}

export interface EstateProjectRecord {
  id: string;
  tenant_id: string;
  kind: string;
  name: string;
  purpose: string | null;
  estate_scope: EstateScopeRecord;
  approach: string;
  exposure: string | null;
  data_sensitivity: string[];
  threat_actors: string[];
  compliance: string[];
  methodology: string | null;
  taxonomies: string[];
  risk_method: string;
  archived: boolean;
  created_by: string | null;
  created_at: string;
  etag: string;
  opaque_app_notice: string;
}

export interface EstateSourceRecord {
  id: string;
  project_id: string;
  source_kind: string;
  origin: ProvenanceOrigin;
  filename: string;
  sha256: string;
  size_bytes: number | null;
  summary: Record<string, unknown>;
  created_by: string | null;
  created_at: string;
}

export interface EstateRunResultRecord {
  run_id: string;
  version_id: string;
  project_id: string;
  sources_processed: number;
  nodes_count: number;
  edges_count: number;
  facts_count: number;
  opaque_app_count: number;
  conflicts: EstateOriginConflictRecord[];
  opaque_app_notice: string;
}

export interface EstateAttackHopRecord {
  hop_index: number;
  edge_type: string;
  src_key: string;
  src_name: string;
  dst_key: string;
  dst_name: string;
  techniques: string[];
  evidence_refs: string[];
  mitigated_by: string[];
  unknown_gaps: string[];
}

export interface RankedAttackPathRecord {
  rank: number;
  path_id: string;
  score: number;
  severity: Severity;
  hop_count: number;
  privilege_gain: number;
  crown_jewel_bonus: number;
  verified_controls_count: number;
  unknown_controls_count: number;
  entry_key: string;
  target_key: string;
  target_name: string;
  path_keys: string[];
  attack_techniques: string[];
  hops: EstateAttackHopRecord[];
  summary: string;
  opaque_app_notice: string;
}

export interface EstateAttackPathsResponseRecord {
  project_id: string;
  version_id: string;
  engine: string;
  total: number;
  crown_jewel_targets: string[];
  opaque_app_count: number;
  opaque_app_notice: string;
  items: RankedAttackPathRecord[];
}

export interface EstateGraphNodeRecord {
  id: string;
  stable_key: string;
  node_type: string;
  name: string;
  layer: string | null;
  attrs: Record<string, unknown>;
  evidence_refs: string[];
}

export interface EstateGraphEdgeRecord {
  id: string;
  stable_key: string;
  edge_type: string;
  src_node_id: string;
  dst_node_id: string;
  src_key: string;
  dst_key: string;
  attrs: Record<string, unknown>;
  evidence_refs: string[];
}

export interface EstateGraphFactRecord {
  id: string;
  subject_key: string;
  key: string;
  value: unknown;
  status: string;
  searched: string[] | null;
  evidence_refs: string[];
}

export interface EstateGraphResponseRecord {
  project_id: string;
  version_id: string;
  nodes: EstateGraphNodeRecord[];
  edges: EstateGraphEdgeRecord[];
  facts: EstateGraphFactRecord[];
  conflicts: EstateOriginConflictRecord[];
  opaque_app_count: number;
  opaque_app_notice: string;
}

export interface EstateAttackCoverageItemRecord {
  technique_id: string;
  technique_name: string;
  tactic: string;
  status: EstateCoverageStatus;
  path_count: number;
  path_ids: string[];
  affected_assets: string[];
  controls_verified: string[];
  controls_gaps: string[];
  controls_unknown: string[];
  searched: string[];
  evidence_refs: string[];
}

export interface EstateCoverageMapResponseRecord {
  project_id: string;
  version_id: string;
  total_techniques: number;
  covered_count: number;
  partial_count: number;
  gap_count: number;
  unknown_count: number;
  opaque_app_count: number;
  opaque_app_notice: string;
  items: EstateAttackCoverageItemRecord[];
}

export interface EstateExportRecord {
  export_id: string;
  project_id: string;
  version_id: string;
  format: string;
  filename: string;
  media_type: string;
  sha256: string;
  size_bytes: number;
  download_url: string;
  content: string;
  opaque_app_notice: string;
}

export function fetchEstateCatalog(): Promise<EstateCatalogRecord> {
  return apiRequest<EstateCatalogRecord>("/api/v1/estate/catalog");
}

export function listEstateProjects(): Promise<{
  items: EstateProjectRecord[];
  next_cursor: string | null;
  total: number | null;
  opaque_app_notice: string;
}> {
  return apiRequest("/api/v1/estate/projects");
}

export function createEstateProject(body: {
  name: string;
  purpose?: string;
  scope: EstateScopeRecord;
}): Promise<EstateProjectRecord> {
  return apiRequest<EstateProjectRecord>("/api/v1/estate/projects", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function listEstateSources(projectId: string): Promise<{ items: EstateSourceRecord[] }> {
  return apiRequest(`/api/v1/estate/projects/${encodeURIComponent(projectId)}/sources`);
}

export function registerEstateSource(params: {
  projectId: string;
  sourceKind: EstateSourceKind;
  origin: ProvenanceOrigin;
  file: File;
}): Promise<EstateSourceRecord> {
  const form = new FormData();
  form.append("source_kind", params.sourceKind);
  form.append("origin", params.origin);
  form.append("file", params.file);
  return apiRequest<EstateSourceRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(params.projectId)}/sources`,
    {
      method: "POST",
      body: form,
    },
  );
}

export function runEstateAnalysis(
  projectId: string,
  label?: string,
): Promise<EstateRunResultRecord> {
  return apiRequest<EstateRunResultRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(projectId)}/runs`,
    {
      method: "POST",
      body: JSON.stringify(label ? { label } : {}),
    },
  );
}

export function listEstateAttackPaths(
  projectId: string,
): Promise<EstateAttackPathsResponseRecord> {
  return apiRequest<EstateAttackPathsResponseRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(projectId)}/paths`,
  );
}

export function getEstateGraph(projectId: string): Promise<EstateGraphResponseRecord> {
  return apiRequest<EstateGraphResponseRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(projectId)}/graph`,
  );
}

export function getEstateCoverageMap(projectId: string): Promise<EstateCoverageMapResponseRecord> {
  return apiRequest<EstateCoverageMapResponseRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(projectId)}/coverage-map`,
  );
}

export function createEstateExport(
  projectId: string,
  fmt: EstateExportFormat,
): Promise<EstateExportRecord> {
  return apiRequest<EstateExportRecord>(
    `/api/v1/estate/projects/${encodeURIComponent(projectId)}/exports`,
    {
      method: "POST",
      body: JSON.stringify({ format: fmt }),
    },
  );
}

export interface LinkedEstatePathSummary {
  path_id: string;
  severity: string;
  score: number;
  hop_count: number;
  path_keys: string[];
  attack_techniques: string[];
  summary: string;
}

export interface EstateAppLinkRecord {
  linked: boolean;
  app_project_id: string | null;
  estate_project_id: string | null;
  estate_project_name: string | null;
  estate_node_key: string | null;
  inherited_exposure: string | null;
  inherited_path_count: number;
  inherited_threats: LinkedEstatePathSummary[];
  controls_gaps: string[];
  opaque_app_notice: string;
}

export function getAppEstateLink(appProjectId: string): Promise<EstateAppLinkRecord> {
  return apiRequest<EstateAppLinkRecord>(
    `/api/v1/estate/app-links/${encodeURIComponent(appProjectId)}`,
  );
}

import { apiRequest } from "./client";

export type ExportFormat =
  | "csv"
  | "json"
  | "md"
  | "otm"
  | "sarif"
  | "mermaid"
  | "svg"
  | "drawio"
  | "pdf"
  | "docx"
  | "tests";

export interface Coverage360Layer {
  layer: string;
  status: "assessed" | "partial" | "not_assessed";
  hatched: boolean;
  score: number;
  target: number;
  evidence_count: number;
  fact_count: number;
  unknown_fact_count: number;
  threat_count: number;
  verified_threat_count: number;
  high_critical_count: number;
}

export interface Coverage360MatrixResponse {
  version_id: string | null;
  layers_assessed: number;
  layers_partial: number;
  layers_not_assessed: number;
  total_evidence: number;
  total_threats: number;
  not_assessed_layers: string[];
  layers: Coverage360Layer[];
}

export interface ExportCreateResponse {
  job_id: string;
  status_url: string;
  status: string;
  format: string;
}

export interface ExportStatusResponse {
  id: string;
  project_id: string;
  version_id: string;
  run_id: string | null;
  format: string;
  status: string;
  filename: string;
  media_type: string;
  sha256: string;
  size_bytes: number;
  download_url: string;
  created_at: string;
  completed_at: string | null;
}

export async function getVersionCoverage(versionId: string): Promise<Coverage360MatrixResponse> {
  return apiRequest<Coverage360MatrixResponse>(`/api/v1/versions/${versionId}/coverage`);
}

export async function createVersionExport(
  versionId: string,
  payload: {
    format: ExportFormat;
    options?: Record<string, unknown>;
  },
  idempotencyKey?: string,
): Promise<ExportCreateResponse> {
  const key =
    idempotencyKey ?? `ui-export-${String(Date.now())}-${Math.random().toString(36).slice(2, 8)}`;
  return apiRequest<ExportCreateResponse>(`/api/v1/versions/${versionId}/exports`, {
    method: "POST",
    headers: { "Idempotency-Key": key },
    body: JSON.stringify({
      format: payload.format,
      options: payload.options ?? {},
    }),
  });
}

export async function getExportStatus(exportId: string): Promise<ExportStatusResponse> {
  return apiRequest<ExportStatusResponse>(`/api/v1/exports/${exportId}`);
}

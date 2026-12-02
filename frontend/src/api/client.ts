export interface ApiErrorDetail {
  field: string;
  issue: string;
}

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details: ApiErrorDetail[];
  readonly requestId: string | undefined;

  constructor(
    message: string,
    options: {
      code: string;
      status: number;
      details?: ApiErrorDetail[];
      requestId?: string;
    },
  ) {
    super(message);
    this.name = "ApiError";
    this.code = options.code;
    this.status = options.status;
    this.details = options.details ?? [];
    this.requestId = options.requestId;
  }
}

interface RawErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    details?: ApiErrorDetail[];
    request_id?: string;
  };
}

export function readCookie(name: string): string | null {
  const prefix = `${encodeURIComponent(name)}=`;
  const parts = document.cookie.split(";");
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return null;
}

export function formatApiError(err: unknown, fallbackMessage: string): string {
  if (err instanceof ApiError) {
    if (err.details.length > 0) {
      const detailSummary = err.details.map((d) => `${d.field}: ${d.issue}`).join("; ");
      return `${err.message}. Details: ${detailSummary}`;
    }
    return `${err.message}. Check input values or retry.`;
  }
  return fallbackMessage;
}

async function performFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  const isFormData = typeof FormData !== "undefined" && init.body instanceof FormData;
  if (init.body !== undefined && !isFormData && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrf = readCookie("tmp_csrf");
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(path, {
    ...init,
    method,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let errBody: RawErrorEnvelope["error"] | undefined;
    try {
      const parsed = (await res.json()) as RawErrorEnvelope;
      errBody = parsed.error;
    } catch {
      errBody = undefined;
    }
    throw new ApiError(errBody?.message ?? `Request failed with status ${String(res.status)}`, {
      code: errBody?.code ?? "http_error",
      status: res.status,
      details: errBody?.details,
      requestId: errBody?.request_id,
    });
  }

  return res;
}

export async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await performFetch(path, init);
  return (await res.json()) as T;
}

export async function apiRequestBlob(
  path: string,
  init: RequestInit = {},
): Promise<{ blob: Blob; filename: string; sha256: string | null }> {
  const res = await performFetch(path, init);
  const disposition = res.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const filename = match?.[1] ?? "export.dat";
  const sha256 = res.headers.get("X-Content-SHA256");
  const blob = await res.blob();
  return { blob, filename, sha256 };
}

export async function apiRequestVoid(path: string, init: RequestInit = {}): Promise<void> {
  await performFetch(path, init);
}

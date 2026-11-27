import type { MeUser } from "../design/types";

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

function readCookie(name: string): string | null {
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

async function apiRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has("Content-Type")) {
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

  return (await res.json()) as T;
}

export async function fetchMe(): Promise<MeUser> {
  return apiRequest<MeUser>("/api/v1/me");
}

export async function login(payload: {
  email: string;
  password: string;
  totp_code?: string;
}): Promise<MeUser> {
  return apiRequest<MeUser>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function logout(): Promise<void> {
  await apiRequest<{ status: string }>("/api/v1/auth/logout", {
    method: "POST",
  });
}

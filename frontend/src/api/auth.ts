import type { MeUser } from "../design/types";
import { ApiError, apiRequest } from "./client";

export { ApiError };
export type { ApiErrorDetail } from "./client";

export async function fetchMe(): Promise<MeUser> {
  return apiRequest<MeUser>("/api/v1/me");
}

export interface SetupStatusResponse {
  needs_setup: boolean;
}

export async function getSetupStatus(): Promise<SetupStatusResponse> {
  return apiRequest<SetupStatusResponse>("/api/v1/auth/setup-status");
}

export async function bootstrapAdmin(payload: {
  email: string;
  password: string;
  name?: string;
  workspace_name?: string;
}): Promise<MeUser> {
  return apiRequest<MeUser>("/api/v1/auth/bootstrap", {
    method: "POST",
    body: JSON.stringify(payload),
  });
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

export interface OidcConfigResponse {
  enabled: boolean;
  provider_name: string;
  authorize_path: string;
}

export interface OidcAuthorizeResponse {
  authorization_url: string;
  state: string;
  nonce: string;
  code_challenge: string;
}

export async function getOidcConfig(): Promise<OidcConfigResponse> {
  return apiRequest<OidcConfigResponse>("/api/v1/auth/oidc/config");
}

export async function beginOidcAuthorize(tenantId?: string): Promise<OidcAuthorizeResponse> {
  const qs = tenantId ? `?tenant_id=${encodeURIComponent(tenantId)}` : "";
  return apiRequest<OidcAuthorizeResponse>(`/api/v1/auth/oidc/authorize${qs}`);
}

export async function exchangeOidcCallback(payload: {
  code: string;
  state: string;
}): Promise<MeUser> {
  return apiRequest<MeUser>("/api/v1/auth/oidc/callback", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

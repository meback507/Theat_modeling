import type { MeUser } from "../design/types";
import { ApiError, apiRequest } from "./client";

export { ApiError };
export type { ApiErrorDetail } from "./client";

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

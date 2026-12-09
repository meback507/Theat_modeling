import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

describe("Step F1 Login flow against Step 2 backend auth endpoints", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("shows login form on unauthenticated /api/v1/me and signs in into AppShell", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/me") && (!init?.method || init.method === "GET")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: "unauthenticated",
                message: "Authentication required",
                details: [],
                request_id: "req-1",
              },
            }),
            { status: 401, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/auth/login") && init?.method === "POST") {
        document.cookie = "tmp_csrf=csrf-token-123; path=/";
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "018f0000-0000-7000-8000-000000000001",
              tenant_id: "018f0000-0000-7000-8000-000000000010",
              email: "analyst@example.com",
              name: "Ada Analyst",
              role: "analyst",
              auth_method: "session",
              scopes: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/auth/logout") && init?.method === "POST") {
        return Promise.resolve(
          new Response(JSON.stringify({ status: "logged_out" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);

    const emailInput = await screen.findByLabelText(/Email/i);
    await user.type(emailInput, "analyst@example.com");
    await user.type(screen.getByLabelText(/Password/i), "correct-horse-battery");
    await user.click(screen.getByRole("button", { name: /Sign in/i }));

    await waitFor(() => {
      expect(screen.getByText(/Ada Analyst/i)).toBeInTheDocument();
    });
    expect(screen.getByRole("navigation", { name: /Primary navigation/i })).toBeInTheDocument();

    // Logout forwards X-CSRF-Token matching tmp_csrf cookie
    await user.click(screen.getByRole("button", { name: /Sign out/i }));
    await waitFor(() => {
      expect(screen.getByLabelText(/Email/i)).toBeInTheDocument();
    });

    const logoutCall = fetchMock.mock.calls.find(
      ([req]) => requestUrl(req).endsWith("/api/v1/auth/logout"),
    );
    expect(logoutCall).toBeDefined();
    const headers = new Headers(logoutCall?.[1]?.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-token-123");
  });

  it("displays structured error message on invalid credentials or rate limit", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/me")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: "unauthenticated",
                message: "Authentication required",
                details: [],
                request_id: "req-2",
              },
            }),
            { status: 401, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            error: {
              code: "rate_limited",
              message: "Too many login attempts. Try again later.",
              details: [],
              request_id: "req-3",
            },
          }),
          { status: 429, headers: { "Content-Type": "application/json" } },
        ),
      );
    });

    render(<App />);
    await user.type(await screen.findByLabelText(/Email/i), "analyst@example.com");
    await user.type(screen.getByLabelText(/Password/i), "wrong-pass");
    await user.click(screen.getByRole("button", { name: /Sign in/i }));

    expect(
      await screen.findByText(/Too many login attempts\. Try again later\./i),
    ).toBeInTheDocument();
  });

  it("renders first-time admin setup when setup-status needs_setup is true and signs in", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/me") && (!init?.method || init.method === "GET")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: {
                code: "unauthenticated",
                message: "Authentication required",
                details: [],
                request_id: "req-setup-1",
              },
            }),
            { status: 401, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/auth/setup-status")) {
        return Promise.resolve(
          new Response(JSON.stringify({ needs_setup: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/auth/bootstrap") && init?.method === "POST") {
        document.cookie = "tmp_csrf=csrf-bootstrap-1; path=/";
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "018f0000-0000-7000-8000-000000000099",
              tenant_id: "018f0000-0000-7000-8000-000000000010",
              email: "owner@example.com",
              name: "First Admin",
              role: "admin",
              auth_method: "session",
              scopes: [],
            }),
            { status: 201, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.startsWith("/api/v1/projects")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], total: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });

    const { container } = render(<App />);

    await screen.findByText(/Create Administrator Account/i);
    await user.type(screen.getByLabelText(/Admin email/i), "owner@example.com");
    await user.type(screen.getByLabelText(/Display name/i), "First Admin");
    await user.type(screen.getByLabelText(/^Password$/i), "StrongPass!123");
    await user.type(screen.getByLabelText(/Confirm password/i), "Mismatch!123");
    await user.click(screen.getByRole("button", { name: /Create admin & sign in/i }));
    await screen.findByText(/Passwords do not match/i);

    await user.clear(screen.getByLabelText(/Confirm password/i));
    await user.type(screen.getByLabelText(/Confirm password/i), "StrongPass!123");
    await user.click(screen.getByRole("button", { name: /Create admin & sign in/i }));

    await waitFor(() => {
      expect(screen.getByText(/First Admin/i)).toBeInTheDocument();
    });
    const bootstrapCall = fetchMock.mock.calls.find(
      ([req, reqInit]) =>
        requestUrl(req).endsWith("/api/v1/auth/bootstrap") && reqInit?.method === "POST",
    );
    expect(bootstrapCall).toBeDefined();

    const axeRes = await axe.run(container);
    expect(axeRes.violations).toEqual([]);
  });
});

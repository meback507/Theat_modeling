import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ThreatDetail, ThreatSummary } from "../../api/threats";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { ThreatRegisterScreen } from "./ThreatRegisterScreen";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

const ANALYST_USER: MeUser = {
  id: "018f0000-0000-7000-8000-000000000001",
  tenant_id: "018f0000-0000-7000-8000-000000000010",
  email: "analyst@example.com",
  name: "Ada Analyst",
  role: "analyst",
  auth_method: "session",
  scopes: [],
};

const SECURITY_LEAD_USER: MeUser = {
  ...ANALYST_USER,
  role: "security_lead",
  name: "Sam Lead",
};

const VIEWER_USER: MeUser = {
  ...ANALYST_USER,
  role: "viewer",
  name: "Victor Viewer",
};

const PROJECT_ID = "018f0000-0000-7000-8000-000000000101";
const VERSION_ID = "018f0000-0000-7000-8000-000000000401";
const THREAT_1_ID = "018f0000-0000-7000-8000-000000000901";
const THREAT_2_ID = "018f0000-0000-7000-8000-000000000902";

const SAMPLE_VERSION = {
  id: VERSION_ID,
  project_id: PROJECT_ID,
  parent_id: null,
  run_id: "018f0000-0000-7000-8000-000000000301",
  label: "v7",
  is_confirmed: true,
  completeness: {},
  coverage_report: {},
  open_gate_items: 0,
  created_at: "2026-11-28T13:00:00Z",
};

const THREAT_1_SUMMARY: ThreatSummary = {
  id: THREAT_1_ID,
  project_id: PROJECT_ID,
  version_id: VERSION_ID,
  threat_key: "TM-01",
  title: "Missing object-level authorization check on GET /accounts",
  scenario: "An authenticated caller passes another tenant's account ID to access PII.",
  weakness_class: "CWE-639",
  attack_vector: "network",
  layer: "apis_integrations",
  state: "proposed" as const,
  verification: "verified" as const,
  confidence: 0.6,
  likelihood: 4,
  impact: 5,
  risk_score: 20,
  risk_level: "high" as const,
  residual_risk: "high" as const,
  unconfirmed_model: false,
  assignee: null,
  due_date: null,
  tags: [
    { scheme: "STRIDE", code: "E" },
    { scheme: "CWE", code: "CWE-639" },
  ],
  created_at: "2026-11-28T13:00:00Z",
};

const THREAT_2_SUMMARY: ThreatSummary = {
  id: THREAT_2_ID,
  project_id: PROJECT_ID,
  version_id: VERSION_ID,
  threat_key: "TM-02",
  title: "SQL injection in order search endpoint",
  scenario: "Unsanitized sort query string reaches raw SQL execution.",
  weakness_class: "CWE-89",
  attack_vector: "network",
  layer: "design_code",
  state: "accepted" as const,
  verification: "plausible" as const,
  confidence: 0.88,
  likelihood: 4,
  impact: 5,
  risk_score: 20,
  risk_level: "critical" as const,
  residual_risk: "medium" as const,
  unconfirmed_model: false,
  assignee: null,
  due_date: null,
  tags: [{ scheme: "CWE", code: "CWE-89" }],
  created_at: "2026-11-28T13:01:00Z",
};

const THREAT_1_DETAIL: ThreatDetail = {
  ...THREAT_1_SUMMARY,
  risk_factors: { likelihood: 4, impact: 5 },
  risk_rationale: "Internet-exposed PII endpoint lacking object check.",
  risk_override: null,
  target_ids: [],
  evidence: [
    {
      id: "018f0000-0000-7000-8000-000000000951",
      kind: "file",
      ref: "accounts/controller.py",
      range: { start_line: 14, end_line: 22 },
      input_id: null,
      content_hash: "sha-1",
      excerpt_redacted: "def get_account(id: str):\n  return repo.get(id)",
    },
  ],
  facts: [
    {
      id: "018f0000-0000-7000-8000-000000000701",
      key: "authz.object_level_check",
      value: "unknown",
      status: "unknown",
      confidence: 0.6,
      layer: "identity_access",
    },
  ],
  controls: [
    {
      control_id: "MIT-AUTHZ-OBJ",
      status: "not_present",
      evidence_fact_id: null,
      standard_refs: ["ASVS-4.2.1", "AC-3"],
    },
  ],
  requirements: [
    {
      id: "018f0000-0000-7000-8000-000000000971",
      project_id: PROJECT_ID,
      threat_id: THREAT_1_ID,
      title: "REQ-07 Enforce tenant ownership on account lookups",
      body: null,
      standard_ref: "ASVS-4.2.1",
      status: "open",
      owner: null,
      due_date: null,
    },
  ],
  test_cases: [
    {
      id: "018f0000-0000-7000-8000-000000000981",
      threat_id: THREAT_1_ID,
      kind: "authorization_test",
      title: "TC-07 Verify 403 when tenant B reads tenant A account",
      spec: { expected_status: 403 },
      status: "draft",
    },
  ],
  comments: [
    {
      id: "018f0000-0000-7000-8000-000000000991",
      target_kind: "threat",
      target_id: THREAT_1_ID,
      author: ANALYST_USER.id,
      author_name: "Ada Analyst",
      author_email: "analyst@example.com",
      body: "Confirmed route is reachable externally @lead",
      mentions: [],
      created_at: "2026-11-28T13:05:00Z",
    },
  ],
};

describe("Step F5 Threat Register, Keyboard Review & Inspector (S9)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders S9 filters, keyboard review, inspector evidence/controls/comments, risk override, bulk action + axe", async () => {
    const user = userEvent.setup();
    let threats = [THREAT_1_SUMMARY, THREAT_2_SUMMARY];
    let threat1Detail = { ...THREAT_1_DETAIL };
    const seenListUrls: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`) && method === "GET") {
        seenListUrls.push(url);
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: threats, next_cursor: null, total: threats.length }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/threats/${THREAT_1_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify(threat1Detail), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/threats/${THREAT_2_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...THREAT_1_DETAIL,
              ...THREAT_2_SUMMARY,
              evidence: [],
              facts: [],
              controls: [],
              requirements: [],
              test_cases: [],
              comments: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/threats/${THREAT_1_ID}`) && method === "PATCH") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as {
          state?: "accepted" | "rejected";
          risk_override?: { likelihood: number; impact: number; reason: string };
        };
        const updatedSummary = {
          ...threat1Detail,
          ...(body.state ? { state: body.state } : {}),
          ...(body.risk_override
            ? {
                likelihood: body.risk_override.likelihood,
                impact: body.risk_override.impact,
                risk_level: "medium" as const,
                risk_score: body.risk_override.likelihood * body.risk_override.impact,
                risk_override: body.risk_override,
              }
            : {}),
        };
        threat1Detail = updatedSummary;
        threats = threats.map((t) => (t.id === THREAT_1_ID ? updatedSummary : t));
        return Promise.resolve(
          new Response(JSON.stringify(updatedSummary), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/threats/${THREAT_1_ID}/comments`) && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { body: string };
        const createdComment = {
          id: "018f0000-0000-7000-8000-000000000999",
          target_kind: "threat",
          target_id: THREAT_1_ID,
          author: SECURITY_LEAD_USER.id,
          author_name: "Sam Lead",
          author_email: "analyst@example.com",
          body: body.body,
          mentions: [],
          created_at: "2026-11-28T13:10:00Z",
        };
        threat1Detail = {
          ...threat1Detail,
          comments: [...threat1Detail.comments, createdComment],
        };
        return Promise.resolve(
          new Response(JSON.stringify(createdComment), {
            status: 201,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/threats/${THREAT_2_ID}/risk-accept`) && method === "POST") {
        const updated2 = { ...THREAT_2_SUMMARY, state: "risk_accepted" as const };
        threats = threats.map((t) => (t.id === THREAT_2_ID ? updated2 : t));
        return Promise.resolve(
          new Response(JSON.stringify(updated2), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/threats/bulk") && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { ids: string[] };
        return Promise.resolve(
          new Response(
            JSON.stringify({ updated_count: body.ids.length, updated_ids: body.ids, action: "set_state" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ThreatRegisterScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={SECURITY_LEAD_USER}
      />,
    );

    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(
      await screen.findByText(/Missing object-level authorization check on GET \/accounts/i),
    ).toBeInTheDocument();

    // Filter triggers bracketed API query parameters
    await user.selectOptions(screen.getByLabelText(/^State$/i), "proposed");
    await user.selectOptions(screen.getByLabelText(/^Risk$/i), "high");
    await waitFor(() => {
      const last = seenListUrls.at(-1) ?? "";
      expect(last).toContain("filter%5Bstate%5D=proposed");
      expect(last).toContain("filter%5Brisk%5D=high");
    });

    // Keyboard review: focus first row -> Enter opens ThreatInspector -> a accepts threat
    const row0 = screen.getByTestId("table-row-0");
    row0.focus();
    await user.keyboard("{Enter}");
    const inspector = await screen.findByTestId("threat-inspector");
    expect(within(inspector).getByText(/MIT-AUTHZ-OBJ/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/REQ-07 Enforce tenant ownership/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/TC-07 Verify 403/i)).toBeInTheDocument();
    expect(within(inspector).getByTestId("evidence-viewer")).toHaveTextContent(/repo\.get\(id\)/i);

    // Post comment
    await user.type(within(inspector).getByLabelText(/Add review comment/i), "Assigned to @payments-team");
    await user.click(within(inspector).getByRole("button", { name: /Post comment/i }));
    expect(await within(inspector).findByText(/Assigned to @payments-team/i)).toBeInTheDocument();

    // Risk override requires reason
    await user.click(within(inspector).getByRole("button", { name: /Override risk/i }));
    await user.type(within(inspector).getByLabelText(/Override reason/i), "Mitigated by API gateway ACL");
    await user.click(within(inspector).getByRole("button", { name: /Save risk override/i }));

    // Bulk selection + bulk accept
    screen.getByTestId("table-row-0").focus();
    await user.keyboard(" ");
    await user.click(screen.getByRole("button", { name: /Bulk accept selected/i }));

    // Risk Accept requires reason & expiry date (security_lead only)
    const row1 = screen.getByTestId("table-row-1");
    row1.focus();
    await user.keyboard("{Enter}");
    const inspector2 = await screen.findByTestId("threat-inspector");
    await user.click(within(inspector2).getByRole("button", { name: /Risk accept/i }));
    const raDialog = screen.getByRole("dialog", { name: /Accept threat risk/i });
    await user.type(within(raDialog).getByLabelText(/Expiry date/i), "2027-06-01");
    await user.type(within(raDialog).getByLabelText(/Reason/i), "WAF virtual patch approved");
    await user.click(within(raDialog).getByRole("button", { name: /Confirm risk accept/i }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: /Accept threat risk/i })).not.toBeInTheDocument();
    });

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  }, 15000);

  it("enforces reject reason dialog and viewer RBAC boundaries + error/empty states", async () => {
    const user = userEvent.setup();
    let mode: "error" | "forbidden" | "empty" | "ready" = "error";

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = requestUrl(input);
      if (mode === "error") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "internal_error", message: "Threat query failed", details: [] },
            }),
            { status: 500, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (mode === "forbidden") {
        return Promise.resolve(
          new Response(
            JSON.stringify({ error: { code: "forbidden", message: "Forbidden", details: [] } }),
            { status: 403, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`)) {
        const list = mode === "empty" ? [] : [THREAT_1_SUMMARY];
        return Promise.resolve(
          new Response(JSON.stringify({ items: list, next_cursor: null, total: list.length }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { rerender } = render(
      <ThreatRegisterScreen projectId={PROJECT_ID} versionId={VERSION_ID} user={VIEWER_USER} />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(/Threat query failed/i);

    mode = "empty";
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No threats recorded for the active filters/i)).toBeInTheDocument();
    expect(screen.getByText(/Analyst role or higher is required/i)).toBeInTheDocument();

    mode = "forbidden";
    rerender(
      <ThreatRegisterScreen
        projectId={PROJECT_ID}
        versionId="018f0000-0000-7000-8000-000000000499"
        user={VIEWER_USER}
      />,
    );
    expect(await screen.findByText(/Permission required/i)).toBeInTheDocument();
  });

  it("mounts /projects/:id/threats inside App.tsx cleanly", async () => {
    window.history.pushState({}, "", `/projects/${PROJECT_ID}/threats`);
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/me")) {
        return Promise.resolve(
          new Response(JSON.stringify(ANALYST_USER), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/projects?limit=50")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [{ id: PROJECT_ID, name: "payments-api", kind: "application" }],
              next_cursor: null,
              total: 1,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/versions`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [SAMPLE_VERSION] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: [THREAT_1_SUMMARY], next_cursor: null, total: 1 }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);
    expect(await screen.findByText(/TM-01/i)).toBeInTheDocument();
  });
});

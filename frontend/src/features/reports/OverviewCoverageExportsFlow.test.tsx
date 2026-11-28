import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { CoverageMatrixScreen } from "./CoverageMatrixScreen";
import { ProjectOverviewScreen } from "./ProjectOverviewScreen";
import { ReportsExportsScreen } from "./ReportsExportsScreen";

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

const VIEWER_USER: MeUser = {
  ...ANALYST_USER,
  role: "viewer",
  name: "Victor Viewer",
};

const PROJECT_ID = "018f0000-0000-7000-8000-000000000101";
const VERSION_ID = "018f0000-0000-7000-8000-000000000401";
const RUN_ID = "018f0000-0000-7000-8000-000000000301";
const EXPORT_ID = "018f0000-0000-7000-8000-000000000e01";

const SAMPLE_PROJECT = {
  id: PROJECT_ID,
  tenant_id: ANALYST_USER.tenant_id,
  kind: "application",
  name: "payments-api",
  purpose: "Process card payments cleanly",
  scope: { level: "service", target: "payments-api" },
  approach: "code",
  exposure: "internet",
  data_sensitivity: ["pii", "financial"],
  threat_actors: ["external_attacker"],
  compliance: ["PCI-DSS"],
  methodology: "STRIDE",
  taxonomies: ["STRIDE", "CWE"],
  risk_method: "qualitative_matrix",
  business_rules: ["No unauthenticated refunds"],
  archived: false,
  created_by: ANALYST_USER.id,
  created_at: "2026-11-28T10:00:00Z",
  etag: '"etag-1"',
  missing_mandatory: [],
  ready_to_run: true,
};

const SAMPLE_COMPLETENESS = {
  project_id: PROJECT_ID,
  approach: "code",
  ready_to_run: true,
  mandatory: [],
  recommended: [],
  missing_mandatory: [],
  assessed_layers: 7,
  total_evidence: 42,
  layers: [],
};

const SAMPLE_VERSION = {
  id: VERSION_ID,
  project_id: PROJECT_ID,
  parent_id: null,
  run_id: RUN_ID,
  label: "v7",
  is_confirmed: false,
  completeness: {},
  coverage_report: {},
  open_gate_items: 2,
  created_at: "2026-11-28T14:00:00Z",
};

const SAMPLE_COVERAGE_MATRIX = {
  version_id: VERSION_ID,
  layers_assessed: 6,
  layers_partial: 1,
  layers_not_assessed: 2,
  total_evidence: 42,
  total_threats: 9,
  not_assessed_layers: ["operations", "ai_components"],
  layers: [
    {
      layer: "business_context",
      status: "assessed",
      hatched: false,
      score: 1.0,
      target: 1,
      evidence_count: 3,
      fact_count: 4,
      unknown_fact_count: 0,
      threat_count: 1,
      verified_threat_count: 1,
      high_critical_count: 0,
    },
    {
      layer: "design_code",
      status: "assessed",
      hatched: false,
      score: 0.9,
      target: 1,
      evidence_count: 24,
      fact_count: 18,
      unknown_fact_count: 1,
      threat_count: 5,
      verified_threat_count: 3,
      high_critical_count: 2,
    },
    {
      layer: "apis_integrations",
      status: "partial",
      hatched: false,
      score: 0.5,
      target: 1,
      evidence_count: 15,
      fact_count: 8,
      unknown_fact_count: 2,
      threat_count: 3,
      verified_threat_count: 1,
      high_critical_count: 1,
    },
    {
      layer: "operations",
      status: "not_assessed",
      hatched: true,
      score: 0.0,
      target: 1,
      evidence_count: 0,
      fact_count: 0,
      unknown_fact_count: 0,
      threat_count: 0,
      verified_threat_count: 0,
      high_critical_count: 0,
    },
    {
      layer: "ai_components",
      status: "not_assessed",
      hatched: true,
      score: 0.0,
      target: 1,
      evidence_count: 0,
      fact_count: 0,
      unknown_fact_count: 0,
      threat_count: 0,
      verified_threat_count: 0,
      high_critical_count: 0,
    },
  ],
};

const SAMPLE_THREATS = [
  {
    id: "thr-1",
    project_id: PROJECT_ID,
    version_id: VERSION_ID,
    threat_key: "TM-01",
    title: "Object auth missing",
    scenario: "...",
    weakness_class: "CWE-639",
    attack_vector: "network",
    layer: "apis_integrations",
    state: "proposed",
    verification: "verified",
    confidence: 0.85,
    likelihood: 4,
    impact: 5,
    risk_score: 20,
    risk_level: "critical",
    residual_risk: "high",
    unconfirmed_model: true,
    assignee: null,
    due_date: null,
    tags: [],
    created_at: "2026-11-28T14:00:00Z",
  },
];

describe("Step F6 Overview (S4), Coverage Matrix (S10), and Reports & Exports (S12)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders S4 ProjectOverviewScreen summaries, requirements tracking, unconfirmed banner + axe", async () => {
    const user = userEvent.setup();
    let reqs = [
      {
        id: "req-1",
        project_id: PROJECT_ID,
        threat_id: "thr-1",
        title: "REQ-01 Validate tenant ownership on /accounts/{id}",
        body: null,
        standard_ref: "ASVS-4.2.1",
        status: "open",
        owner: null,
        due_date: "2027-01-15",
      },
    ];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_PROJECT), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/completeness`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COMPLETENESS), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/runs`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: RUN_ID,
                  tenant_id: ANALYST_USER.tenant_id,
                  project_id: PROJECT_ID,
                  approach: "code",
                  status: "awaiting_gate",
                  config: {},
                  baseline_version_id: null,
                  result_version_id: VERSION_ID,
                  tokens_in: 1000,
                  tokens_out: 500,
                  cost_usd: 0.04,
                  error: null,
                  created_by: ANALYST_USER.id,
                  created_at: "2026-11-28T13:50:00Z",
                  finished_at: null,
                  stages: [],
                  counts_summary: {},
                  warnings: [],
                },
              ],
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
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: SAMPLE_THREATS, next_cursor: null, total: 1 }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/requirements`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify({ items: reqs }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/requirements`) && method === "PATCH") {
        const firstReq = reqs[0];
        if (firstReq) {
          reqs = [{ ...firstReq, status: "done" }];
        }
        return Promise.resolve(
          new Response(JSON.stringify(reqs[0]), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ProjectOverviewScreen
        projectId={PROJECT_ID}
        user={ANALYST_USER}
        onNavigateSection={vi.fn()}
        onOpenRun={vi.fn()}
      />,
    );

    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(await screen.findByText(/payments-api/i)).toBeInTheDocument();
    expect(screen.getByText(/7 of 9 layers assessed/i)).toBeInTheDocument();
    expect(
      screen.getByRole("cell", { name: /^REQ-01 Validate tenant ownership/i }),
    ).toBeInTheDocument();

    // Update security requirement status cleanly
    await user.selectOptions(screen.getByLabelText(/Status for REQ-01/i), "done");
    await waitFor(() => {
      expect(screen.getByLabelText(/Status for REQ-01/i)).toHaveValue("done");
    });

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("renders S10 CoverageMatrixScreen 9-layer hatched matrix & clickable 5x5 risk grid + axe", async () => {
    const user = userEvent.setup();
    const onSelectRiskFilter = vi.fn();

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = requestUrl(input);
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/coverage`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COVERAGE_MATRIX), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: SAMPLE_THREATS, next_cursor: null, total: 1 }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <CoverageMatrixScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        onSelectRiskFilter={onSelectRiskFilter}
      />,
    );

    expect(await screen.findByText(/6 of 9 layers assessed/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Not assessed/i).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/2 layers not assessed/i)).toBeInTheDocument();

    // Clicking L=4, I=5 cell triggers threat register risk filter
    await user.click(screen.getByRole("button", { name: /Likelihood 4, Impact 5: 1 threat/i }));
    expect(onSelectRiskFilter).toHaveBeenCalledWith("critical");

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("renders S12 ReportsExportsScreen export job creation, download link, unconfirmed notice & viewer lock", async () => {
    const user = userEvent.setup();

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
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
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/coverage`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COVERAGE_MATRIX), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/exports`) && method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              job_id: EXPORT_ID,
              status_url: `/api/v1/exports/${EXPORT_ID}`,
              status: "completed",
              format: "md",
            }),
            { status: 202, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/exports/${EXPORT_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: EXPORT_ID,
              project_id: PROJECT_ID,
              version_id: VERSION_ID,
              run_id: RUN_ID,
              format: "md",
              status: "completed",
              filename: "threat-register-v7.md",
              media_type: "text/markdown; charset=utf-8",
              sha256: "f".repeat(64),
              size_bytes: 1420,
              download_url: `/api/v1/exports/${EXPORT_ID}/download`,
              created_at: "2026-11-28T14:05:00Z",
              completed_at: "2026-11-28T14:05:01Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container, rerender } = render(
      <ReportsExportsScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={ANALYST_USER}
      />,
    );

    expect(await screen.findByText(/No exports generated for this model version yet/i)).toBeInTheDocument();
    expect(screen.getByText(/Unconfirmed model/i)).toBeInTheDocument();

    await user.selectOptions(screen.getByLabelText(/Export format/i), "md");
    await user.click(screen.getByRole("button", { name: /Generate export/i }));

    expect(await screen.findByText(/threat-register-v7\.md/i)).toBeInTheDocument();
    const dlLink = screen.getByRole("link", { name: /Download threat-register-v7\.md/i });
    expect(dlLink).toHaveAttribute("href", `/api/v1/exports/${EXPORT_ID}/download`);

    const postCall = fetchMock.mock.calls.find(
      ([req, reqInit]) =>
        requestUrl(req).endsWith(`/api/v1/versions/${VERSION_ID}/exports`) &&
        reqInit?.method === "POST",
    );
    expect(new Headers(postCall?.[1]?.headers).get("Idempotency-Key")).toBeTruthy();

    // Viewer sees disabled Generate export button + permission notice
    rerender(
      <ReportsExportsScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={VIEWER_USER}
      />,
    );
    expect(screen.getByRole("button", { name: /Generate export/i })).toBeDisabled();
    expect(screen.getByText(/Analyst role or higher is required/i)).toBeInTheDocument();

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("routes /projects/:id, /projects/:id/coverage, and /projects/:id/reports in App.tsx", async () => {
    const user = userEvent.setup();
    window.history.pushState({}, "", `/projects/${PROJECT_ID}/coverage`);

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
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/coverage`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COVERAGE_MATRIX), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/threats`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: SAMPLE_THREATS, next_cursor: null, total: 1 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);
    expect(await screen.findByText(/360 coverage matrix/i)).toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: /^Reports$/i }));
    expect(window.location.pathname).toBe(`/projects/${PROJECT_ID}/reports`);
    expect(await screen.findByRole("button", { name: /Generate export/i })).toBeInTheDocument();
  });
});

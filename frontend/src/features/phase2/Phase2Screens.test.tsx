import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { ReportsExportsScreen } from "../reports/ReportsExportsScreen";
import { RunDetailScreen } from "../runs/RunDetailScreen";
import { AuditLogScreen } from "../audit/AuditLogScreen";
import { SettingsScreen } from "../settings/SettingsScreen";
import { VersionsDiffScreen } from "../versions/VersionsDiffScreen";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

const ADMIN_USER: MeUser = {
  id: "018f0000-0000-7000-8000-000000000001",
  tenant_id: "018f0000-0000-7000-8000-000000000010",
  email: "admin@example.com",
  name: "Ada Admin",
  role: "admin",
  auth_method: "session",
  scopes: [],
};

const LEAD_USER: MeUser = {
  ...ADMIN_USER,
  id: "018f0000-0000-7000-8000-000000000002",
  email: "lead@example.com",
  name: "Lina Lead",
  role: "security_lead",
};

const ANALYST_USER: MeUser = {
  ...ADMIN_USER,
  id: "018f0000-0000-7000-8000-000000000003",
  email: "analyst@example.com",
  name: "Alan Analyst",
  role: "analyst",
};

const PROJECT_ID = "018f0000-0000-7000-8000-000000000101";
const V6_ID = "018f0000-0000-7000-8000-000000000406";
const V7_ID = "018f0000-0000-7000-8000-000000000407";
const RUN_ID = "018f0000-0000-7000-8000-000000000301";
const EXPORT_ID = "018f0000-0000-7000-8000-000000000e01";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Step F7 Phase 2 screens (S11, S12 complete, S14, S15, banners)", () => {
  it("renders S11 Versions & Diff with model/threat changes, baseline start action, and zero axe violations", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/versions`)) {
        return Promise.resolve(new Response(
          JSON.stringify({
            items: [
              {
                id: V7_ID,
                project_id: PROJECT_ID,
                parent_id: V6_ID,
                run_id: RUN_ID,
                label: "v7",
                is_confirmed: true,
                completeness: {},
                coverage_report: {},
                open_gate_items: 0,
                created_at: "2026-12-01T12:00:00Z",
              },
              {
                id: V6_ID,
                project_id: PROJECT_ID,
                parent_id: null,
                run_id: "018f0000-0000-7000-8000-000000000300",
                label: "v6",
                is_confirmed: true,
                completeness: {},
                coverage_report: {},
                open_gate_items: 0,
                created_at: "2026-11-30T12:00:00Z",
              },
            ],
          }),
          { status: 200 },
        ));
      }
      if (url.includes(`/api/v1/versions/${V6_ID}/diff/${V7_ID}`)) {
        return Promise.resolve(new Response(
          JSON.stringify({
            version_a_id: V6_ID,
            version_b_id: V7_ID,
            added_nodes: [
              {
                stable_key: "ep:post:/refunds",
                node_type: "app.http_endpoint",
                name: "POST /refunds",
                layer: "apis_integrations",
                attrs: {},
                content_hash: "h1",
              },
            ],
            removed_nodes: [],
            changed_nodes: [],
            unchanged_node_keys: ["ep:get:/health"],
            added_edges: [],
            removed_edges: [],
            changed_edges: [],
            added_facts: [],
            removed_facts: [],
            changed_facts: [
              {
                subject_kind: "node",
                subject_ref: "svc:accts->payments",
                key: "authn.required",
                before: {
                  subject_kind: "node",
                  subject_ref: "svc:accts->payments",
                  key: "authn.required",
                  value: false,
                  status: "confirmed",
                  confidence: 0.9,
                  source_type: "deterministic",
                },
                after: {
                  subject_kind: "node",
                  subject_ref: "svc:accts->payments",
                  key: "authn.required",
                  value: true,
                  status: "confirmed",
                  confidence: 0.95,
                  source_type: "human",
                },
              },
            ],
            new_threats: [
              {
                threat_key: "TM-14",
                title: "Refund abuse via unthrottled endpoint",
                layer: "business_logic",
                state: "proposed",
                verification: "plausible",
                confidence: 0.85,
                risk_level: "high",
                residual_risk: "high",
                risk_score: 16,
              },
            ],
            changed_threats: [],
            resolved_threats: [
              {
                threat_key: "TM-09",
                change_kind: "resolved",
                reason: "Control verified",
                before: {
                  threat_key: "TM-09",
                  title: "Missing CSRF guard",
                  layer: "authn_session",
                  state: "accepted",
                  verification: "verified",
                  confidence: 0.9,
                  risk_level: "medium",
                  residual_risk: "medium",
                  risk_score: 9,
                },
                after: null,
              },
            ],
            reopened_threats: [],
            unchanged_threat_keys: [],
            summary: {
              nodes_added: 1,
              nodes_changed: 0,
              nodes_removed: 0,
              nodes_unchanged: 1,
              edges_added: 0,
              edges_changed: 0,
              edges_removed: 0,
              facts_added: 0,
              facts_changed: 1,
              facts_removed: 0,
              threats_new: 1,
              threats_changed: 0,
              threats_resolved: 1,
              threats_reopened: 0,
              threats_unchanged: 0,
            },
          }),
          { status: 200 },
        ));
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/runs`) && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              run_id: RUN_ID,
              status_url: `/api/v1/runs/${RUN_ID}`,
              status: "queued",
              approach: "code",
            }),
            { status: 202 },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ error: { message: "Unhandled" } }), { status: 404 }),
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const onRunStarted = vi.fn();
    const { container } = render(
      <VersionsDiffScreen
        projectId={PROJECT_ID}
        user={ANALYST_USER}
        onStartBaselineRun={onRunStarted}
      />,
    );

    await screen.findByText(/POST \/refunds/i);
    expect(screen.getByText(/Refund abuse via unthrottled endpoint/i)).toBeInTheDocument();
    expect(screen.getByText(/Missing CSRF guard/i)).toBeInTheDocument();
    expect(screen.getByText(/authn\.required/i)).toBeInTheDocument();

    const axeRes = await axe.run(container);
    expect(axeRes.violations).toEqual([]);

    await user.click(screen.getByRole("button", { name: /Set as baseline/i }));
    await waitFor(() => {
      expect(onRunStarted).toHaveBeenCalledWith(RUN_ID);
    });
  });

  it("renders S12 Complete Formats + Rules-Only Banner and RunDetail rules-only + budget banners", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith(`/api/v1/versions/${V7_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: V7_ID,
              project_id: PROJECT_ID,
              parent_id: null,
              run_id: RUN_ID,
              label: "v7",
              is_confirmed: false,
              completeness: {},
              coverage_report: {},
              open_gate_items: 1,
              created_at: "2026-12-01T12:00:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${V7_ID}/coverage`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: V7_ID,
              layers_assessed: 5,
              layers_partial: 2,
              layers_not_assessed: 2,
              total_evidence: 14,
              total_threats: 6,
              not_assessed_layers: ["secrets_kms", "client_storage_ui"],
              layers: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: RUN_ID,
              tenant_id: ADMIN_USER.tenant_id,
              project_id: PROJECT_ID,
              approach: "code",
              status: "budget_exceeded",
              config: {
                rules_only: {
                  rules_only_mode: true,
                  reason: "no_llm_provider_configured",
                  unavailable_capabilities: [
                    "llm_threat_context_generation",
                    "llm_evidence_verification",
                  ],
                },
              },
              baseline_version_id: null,
              result_version_id: V7_ID,
              tokens_in: 199500,
              tokens_out: 600,
              cost_usd: 5.01,
              error: null,
              created_by: ADMIN_USER.id,
              created_at: "2026-12-01T12:00:00Z",
              finished_at: "2026-12-01T12:02:00Z",
              stages: [],
              counts_summary: { threats_total: 6 },
              warnings: ["rules_only_mode"],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}/coverage-report`)) {
        return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
      }
      if (url.endsWith(`/api/v1/versions/${V7_ID}/exports`) && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              job_id: EXPORT_ID,
              status_url: `/api/v1/exports/${EXPORT_ID}`,
              status: "completed",
              format: "pdf",
            }),
            { status: 202 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/exports/${EXPORT_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: EXPORT_ID,
              project_id: PROJECT_ID,
              version_id: V7_ID,
              run_id: RUN_ID,
              format: "pdf",
              status: "completed",
              filename: "report-v7.pdf",
              media_type: "application/pdf",
              sha256: "a".repeat(64),
              size_bytes: 2048,
              download_url: `/api/v1/exports/${EXPORT_ID}/download`,
              created_at: "2026-12-01T12:05:00Z",
              completed_at: "2026-12-01T12:05:01Z",
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });
    vi.stubGlobal("fetch", fetchMock);

    const runRender = render(
      <RunDetailScreen
        projectId={PROJECT_ID}
        runId={RUN_ID}
        user={ANALYST_USER}
        onOpenGate={() => {}}
        onBackToInputs={() => {}}
      />,
    );
    await screen.findByText(/Run stopped because the configured token or cost budget was reached/i);
    expect(screen.getByText(/Rules-only mode active/i)).toBeInTheDocument();
    expect(screen.getByText(/llm_threat_context_generation/i)).toBeInTheDocument();

    runRender.unmount();

    const reportsRender = render(
      <ReportsExportsScreen projectId={PROJECT_ID} versionId={V7_ID} user={ANALYST_USER} />,
    );
    await screen.findByText(/Embedded export header preview/i);
    expect(screen.getByText(/Rules-only mode active/i)).toBeInTheDocument();

    const fmtSelect = screen.getByLabelText(/Export format/i);
    await user.selectOptions(fmtSelect, "pdf");
    await user.click(screen.getByRole("checkbox", { name: /Include test cases/i }));
    await user.click(screen.getByRole("button", { name: /Generate export/i }));
    await screen.findByText("report-v7.pdf");

    const axeRes = await axe.run(reportsRender.container);
    expect(axeRes.violations).toEqual([]);
  });

  it("enforces admin RBAC and manages LLM/Frameworks/Risk/Retention/Users on S14 Settings", async () => {
    const user = userEvent.setup();
    const deniedRender = render(
      <SettingsScreen user={ANALYST_USER} theme="light" onChangeTheme={() => {}} />,
    );
    expect(screen.getByText(/Administrator role required/i)).toBeInTheDocument();
    deniedRender.unmount();

    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/settings/llm") && (!init?.method || init.method === "GET")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              providers: [
                {
                  name: "primary",
                  kind: "openai_compatible",
                  api_base: "https://llm.internal/v1",
                  api_key_env: "TEST_LLM_KEY",
                  redaction_required: true,
                  configured: true,
                },
              ],
              job_classes: {
                extraction: { provider: "primary", model: "qwen-small", max_tokens: 2000, temperature: 0 },
                reasoning: { provider: "primary", model: "qwen-large", max_tokens: 6000, temperature: 0.2 },
              },
              budgets: { run_token_budget: 200000, run_cost_budget_usd: 5.0 },
              log_mode: "metadata_only",
              redaction_required: true,
              rules_only: false,
              stability_sample_size: 2,
              rules_only_mode: false,
              rules_only_reason: "llm_enabled",
              unavailable_capabilities: [],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/llm/test") && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ok: true,
              status: "ok",
              provider: "primary",
              model: "qwen-large",
              validation: "passed",
              latency_ms: 42,
              error_code: null,
              message: "LLM gateway connectivity & schema check passed.",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/llm") && init?.method === "PUT") {
        return Promise.resolve(new Response(init.body ?? "{}", { status: 200 }));
      }
      if (url.endsWith("/api/v1/settings/frameworks")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              enabled_methodologies: ["stride", "pasta"],
              default_methodology: "stride",
              enabled_taxonomies: ["cwe", "attack"],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/risk")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              method: "qualitative_matrix",
              critical_min: 20,
              high_min: 12,
              medium_min: 6,
              low_min: 3,
              override_matrix: {},
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/retention")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              inputs_days: 90,
              llm_prompts_days: 30,
              audit_log_days: 365,
              exports_days: 90,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/users")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: ADMIN_USER.id,
                  tenant_id: ADMIN_USER.tenant_id,
                  email: ADMIN_USER.email,
                  name: ADMIN_USER.name,
                  role: "admin",
                  is_active: true,
                  totp_enabled: true,
                  created_at: "2026-11-25T10:00:00Z",
                },
              ],
              next_cursor: null,
              total: 1,
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });
    vi.stubGlobal("fetch", fetchMock);

    const { container } = render(
      <SettingsScreen user={ADMIN_USER} theme="light" onChangeTheme={() => {}} />,
    );
    await screen.findByText(/https:\/\/llm\.internal\/v1/i);

    // Defaults to "primary" provider name and renders per-job-class model inputs (FR-S-1)
    expect(screen.getByLabelText<HTMLInputElement>(/^Provider name$/i).value).toBe("primary");
    await user.clear(screen.getByLabelText(/API key env var name/i));
    await user.type(screen.getByLabelText(/API key env var name/i), "bad.secret-value");
    await screen.findByText(/uppercase env var name/i);

    const extModelInput = screen.getByLabelText<HTMLInputElement>(/extraction model/i);
    await user.clear(extModelInput);
    await user.type(extModelInput, "gemini-2.5-flash");
    await user.click(screen.getByRole("button", { name: /^Save LLM settings$/i }));
    await screen.findByText(/LLM settings saved/i);

    const putCall = fetchMock.mock.calls.find(
      ([reqInput, reqInit]) => requestUrl(reqInput).endsWith("/api/v1/settings/llm") && reqInit?.method === "PUT",
    );
    expect(putCall).toBeTruthy();
    const rawPutBody = putCall?.[1]?.body;
    const putBody = JSON.parse(typeof rawPutBody === "string" ? rawPutBody : "{}") as {
      job_classes: Record<string, { model: string }>;
    };
    expect(putBody.job_classes.extraction?.model).toBe("gemini-2.5-flash");

    await user.click(screen.getByRole("button", { name: /Test connection/i }));
    await screen.findByText(/connectivity & schema check passed/i);

    await user.click(screen.getByRole("tab", { name: /Frameworks/i }));
    await screen.findByText(/Enabled methodologies/i);

    await user.click(screen.getByRole("tab", { name: /Retention/i }));
    await screen.findByLabelText(/Audit log retention \(days\)/i);

    const axeRes = await axe.run(container);
    expect(axeRes.violations).toEqual([]);
  });

  it("enforces Lead/Admin RBAC and filters/exports CSV on S15 Audit Log and routes inside App", async () => {
    const user = userEvent.setup();
    const denied = render(<AuditLogScreen user={ANALYST_USER} />);
    expect(screen.getByText(/Security Lead or Administrator role required/i)).toBeInTheDocument();
    denied.unmount();

    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/me")) {
        return Promise.resolve(new Response(JSON.stringify(LEAD_USER), { status: 200 }));
      }
      if (url.startsWith("/api/v1/projects")) {
        return Promise.resolve(new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 }));
      }
      if (url.startsWith("/api/v1/audit")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: 101,
                  actor: LEAD_USER.id,
                  action: "threat.state_changed",
                  target_kind: "threat",
                  target_id: "018f0000-0000-7000-8000-000000000999",
                  summary: { previous: "proposed", state: "accepted" },
                  at: "2026-12-02T10:42:00Z",
                },
              ],
              next_cursor: null,
              total: 1,
              format: "json",
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 404 }));
    });
    vi.stubGlobal("fetch", fetchMock);

    window.history.pushState({}, "", "/audit");
    const appRender = render(<App />);
    await screen.findByText(/threat\.state_changed/i);

    await user.type(screen.getByLabelText(/Action filter/i), "threat.state_changed");
    await user.click(screen.getByRole("button", { name: /Apply filters/i }));

    const csvLink = screen.getByRole("link", { name: /Export CSV/i });
    expect(csvLink.getAttribute("href")).toContain("format=csv");

    const axeRes = await axe.run(appRender.container);
    expect(axeRes.violations).toEqual([]);
  });
});

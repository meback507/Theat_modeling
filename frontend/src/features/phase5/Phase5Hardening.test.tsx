import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { MeUser } from "../../design/types";
import { LoginScreen } from "../auth/LoginScreen";
import { ProjectOverviewScreen } from "../reports/ProjectOverviewScreen";
import { ReportsExportsScreen } from "../reports/ReportsExportsScreen";
import { SettingsScreen } from "../settings/SettingsScreen";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

const ADMIN_USER: MeUser = {
  id: "018f0000-0000-7000-8000-000000000001",
  tenant_id: "018f0000-0000-7000-8000-000000000010",
  email: "admin@example.com",
  name: "Alice Admin",
  role: "admin",
  auth_method: "session",
  scopes: [],
};

const ANALYST_USER: MeUser = {
  ...ADMIN_USER,
  role: "analyst",
  email: "analyst@example.com",
  name: "Ada Analyst",
};

const PROJECT_ID = "018f0000-0000-7000-8000-000000000101";
const VERSION_ID = "018f0000-0000-7000-8000-000000000401";

describe("Step F11 Phase 5 UI hardening controls", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders OIDC SSO sign-in button and exchanges callback code on LoginScreen + axe", async () => {
    const user = userEvent.setup();
    const onSuccess = vi.fn();

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/auth/oidc/config")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              enabled: true,
              provider_name: "Corp Okta",
              authorize_path: "/api/v1/auth/oidc/authorize",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/auth/oidc/authorize")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              authorization_url: "https://idp.example.com/authorize?state=s1",
              state: "state-token-1234",
              nonce: "nonce-123",
              code_challenge: "challenge-123",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/auth/oidc/callback") && init?.method === "POST") {
        return Promise.resolve(
          new Response(JSON.stringify(ANALYST_USER), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(<LoginScreen onSuccess={onSuccess} />);
    const ssoBtn = await screen.findByRole("button", { name: /Sign in with Corp Okta/i });
    expect(ssoBtn).toBeInTheDocument();

    const axeRes = await axe.run(container);
    expect(axeRes.violations).toEqual([]);

    await user.click(ssoBtn);
    await waitFor(() => {
      expect(
        fetchMock.mock.calls.some(([req]) => requestUrl(req).includes("/api/v1/auth/oidc/authorize")),
      ).toBe(true);
    });
    expect(screen.getByText(/OIDC login challenge prepared/i)).toBeInTheDocument();

    // Simulate OIDC callback URL parameters auto-exchanging into authenticated session
    window.history.pushState({}, "", "/?code=auth-code-99&state=signed-state-xyz-123");
    render(<LoginScreen onSuccess={onSuccess} />);
    await waitFor(() => {
      expect(onSuccess).toHaveBeenCalledWith(ANALYST_USER);
    });
  });

  it("manages Branding, Signed Rule Packs, Per-Tenant Key Rotation, and Retention Sweep in SettingsScreen + axe", async () => {
    const user = userEvent.setup();
    let rotated = false;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      if (url.endsWith("/api/v1/settings/llm")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              providers: [],
              job_classes: {},
              budgets: { run_token_budget: 200000, run_cost_budget_usd: 5.0 },
              log_mode: "metadata_only",
              redaction_required: true,
              rules_only: false,
              stability_sample_size: 0,
              rules_only_mode: false,
              rules_only_reason: "",
              unavailable_capabilities: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/frameworks")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              enabled_methodologies: ["stride"],
              default_methodology: "stride",
              enabled_taxonomies: ["cwe"],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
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
              low_min: 1,
              override_matrix: {},
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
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
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/users")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/settings/branding") && init?.method === "PUT") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              organization_name: "Acme AppSec Team",
              report_title_prefix: "[CONFIDENTIAL]",
              header_text: "CISO Assessment",
              footer_text: "Acme Proprietary",
              classification_label: "CONFIDENTIAL",
              accent_color: "#0F172A",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/branding")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              organization_name: "Threat Modeling Platform",
              report_title_prefix: "",
              header_text: "",
              footer_text: "",
              classification_label: "",
              accent_color: "#1F4E79",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/rules/packs/signature")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              algorithm: "hmac-sha256",
              signer_id: "platform-hmac",
              combined_hash: "a".repeat(64),
              signature: "sig-hex-1234",
              packs: [
                {
                  id: "starter-stride",
                  version: "v1",
                  manifest_hash: "b".repeat(64),
                  enabled: true,
                  rule_count: 14,
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/keys/rotate") && init?.method === "POST") {
        rotated = true;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              new_key: {
                id: "018f0000-0000-7000-8000-000000000099",
                tenant_id: ADMIN_USER.tenant_id,
                key_version: 2,
                algorithm: "AES-256-GCM",
                dek_fingerprint: "fedcba9876543210",
                status: "active",
                created_by: ADMIN_USER.id,
                created_at: "2026-12-06T12:00:00Z",
                rotated_at: null,
              },
              previous_version: 1,
              totp_secrets_rotated: 3,
              rotated_at: "2026-12-06T12:00:00Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/keys")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: rotated
                ? [
                    {
                      id: "018f0000-0000-7000-8000-000000000098",
                      tenant_id: ADMIN_USER.tenant_id,
                      key_version: 1,
                      algorithm: "AES-256-GCM",
                      dek_fingerprint: "0123456789abcdef",
                      status: "retired",
                      created_by: ADMIN_USER.id,
                      created_at: "2026-12-01T00:00:00Z",
                      rotated_at: "2026-12-06T12:00:00Z",
                    },
                    {
                      id: "018f0000-0000-7000-8000-000000000099",
                      tenant_id: ADMIN_USER.tenant_id,
                      key_version: 2,
                      algorithm: "AES-256-GCM",
                      dek_fingerprint: "fedcba9876543210",
                      status: "active",
                      created_by: ADMIN_USER.id,
                      created_at: "2026-12-06T12:00:00Z",
                      rotated_at: null,
                    },
                  ]
                : [
                    {
                      id: "018f0000-0000-7000-8000-000000000098",
                      tenant_id: ADMIN_USER.tenant_id,
                      key_version: 1,
                      algorithm: "AES-256-GCM",
                      dek_fingerprint: "0123456789abcdef",
                      status: "active",
                      created_by: ADMIN_USER.id,
                      created_at: "2026-12-01T00:00:00Z",
                      rotated_at: null,
                    },
                  ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/ops/tenant-summary")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              tenant_id: ADMIN_USER.tenant_id,
              active_key_version: rotated ? 2 : 1,
              key_versions_total: rotated ? 2 : 1,
              retention_settings: { inputs_days: 90 },
              counts: { projects: 4, threats: 19, exports: 6, audit_log: 42 },
              generated_at: "2026-12-06T12:00:00Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/retention/sweep") && init?.method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              dry_run: true,
              inputs_deleted: 2,
              llm_calls_deleted: 5,
              exports_deleted: 1,
              audit_deleted: 0,
              ran_at: "2026-12-06T12:00:00Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <SettingsScreen user={ADMIN_USER} theme="light" onChangeTheme={vi.fn()} />,
    );

    const brandingTab = await screen.findByRole("tab", { name: /Branding & keys/i });
    await user.click(brandingTab);

    expect(await screen.findByText(/0123456789abcdef/i)).toBeInTheDocument();
    expect(screen.getByText(/hmac-sha256/i)).toBeInTheDocument();

    const orgInput = screen.getByLabelText(/Organization name/i);
    await user.clear(orgInput);
    await user.type(orgInput, "Acme AppSec Team");
    await user.click(screen.getByRole("button", { name: /Save branding/i }));
    expect(await screen.findByText(/Report branding updated/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Rotate tenant DEK/i }));
    expect(await screen.findByText(/fedcba9876543210/i)).toBeInTheDocument();
    expect(screen.getByText(/^retired$/i)).toBeInTheDocument();

    const axeRes = await axe.run(container);
    expect(axeRes.violations).toEqual([]);

    // Verify retention dry-run sweep trigger on Retention tab
    await user.click(screen.getByRole("tab", { name: /^Retention$/i }));
    await user.click(screen.getByRole("button", { name: /Preview sweep/i }));
    expect(await screen.findByText(/2 input\(s\)/i)).toBeInTheDocument();
  });

  it("displays Hybrid Drift + Linked IT Estate on ProjectOverview and Rule Pinning + Branding on ReportsExports + axe", async () => {
    const user = userEvent.setup();
    let pinnedHash: string | null = null;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: PROJECT_ID,
              tenant_id: ANALYST_USER.tenant_id,
              kind: "application",
              name: "billing-service",
              purpose: "Process invoices",
              scope: { level: "service" },
              approach: "shared",
              exposure: "internet",
              data_sensitivity: ["financial"],
              threat_actors: [],
              compliance: [],
              methodology: "STRIDE",
              taxonomies: ["STRIDE"],
              risk_method: "qualitative_matrix",
              business_rules: [],
              archived: false,
              created_by: ANALYST_USER.id,
              created_at: "2026-12-01T00:00:00Z",
              etag: '"etag-1"',
              missing_mandatory: [],
              ready_to_run: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/completeness`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              project_id: PROJECT_ID,
              approach: "shared",
              ready_to_run: true,
              mandatory: [],
              recommended: [],
              missing_mandatory: [],
              assessed_layers: 8,
              total_evidence: 18,
              layers: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/projects/${PROJECT_ID}/runs`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/projects/${PROJECT_ID}/versions`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: VERSION_ID,
                  project_id: PROJECT_ID,
                  parent_id: null,
                  run_id: null,
                  label: "v3",
                  is_confirmed: true,
                  completeness: {},
                  coverage_report: {},
                  open_gate_items: 0,
                  created_at: "2026-12-02T00:00:00Z",
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/projects/${PROJECT_ID}/requirements`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/threats?limit=100`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/hybrid-drift`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              drift_count: 1,
              undocumented_code_count: 1,
              unimplemented_design_count: 0,
              fact_drift_count: 0,
              flow_drift_count: 0,
              findings: [
                {
                  finding_id: "drift-1",
                  category: "undocumented_code_entry_point",
                  severity: "high",
                  subject_signature: "post_api_v1_refund",
                  code_ref: "POST /api/v1/refund",
                  design_ref: null,
                  summary: "Code endpoint POST /api/v1/refund is missing from architecture diagrams.",
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/estate/app-links/${PROJECT_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              linked: true,
              app_project_id: PROJECT_ID,
              estate_project_id: "018f0000-0000-7000-8000-000000000888",
              estate_project_name: "Enterprise Production Estate",
              estate_node_key: "app.service:billing-service",
              inherited_exposure: "internet",
              inherited_path_count: 2,
              inherited_threats: [
                {
                  path_id: "path-1",
                  severity: "high",
                  score: 8.5,
                  hop_count: 3,
                  path_keys: ["internet", "waf", "app.service:billing-service"],
                  attack_techniques: ["T1190"],
                  summary: "External ingress traverses WAF toward billing-service.",
                },
              ],
              controls_gaps: ["waf.rate_limit_absent"],
              opaque_app_notice:
                "Applications appear as opaque assets inside this IT Estate model; there is no application-level depth.",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: VERSION_ID,
              project_id: PROJECT_ID,
              parent_id: null,
              run_id: null,
              label: "v3",
              is_confirmed: true,
              completeness: {},
              coverage_report: {},
              open_gate_items: 0,
              created_at: "2026-12-02T00:00:00Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/coverage`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              layers_assessed: 8,
              layers_partial: 1,
              layers_not_assessed: 0,
              total_evidence: 18,
              total_threats: 3,
              not_assessed_layers: [],
              layers: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/rule-pack-pin`) && init?.method === "PUT") {
        pinnedHash = "c".repeat(64);
        return Promise.resolve(
          new Response(
            JSON.stringify({
              project_id: PROJECT_ID,
              pinned_combined_hash: pinnedHash,
              pinned_packs: { "starter-stride": "v1" },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${PROJECT_ID}/rule-pack-pin`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              project_id: PROJECT_ID,
              pinned_combined_hash: pinnedHash,
              pinned_packs: pinnedHash ? { "starter-stride": "v1" } : {},
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/rules/packs/signature")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              algorithm: "hmac-sha256",
              signer_id: "platform-hmac",
              combined_hash: "c".repeat(64),
              signature: "sig-ccc",
              packs: [
                {
                  id: "starter-stride",
                  version: "v1",
                  manifest_hash: "d".repeat(64),
                  enabled: true,
                  rule_count: 14,
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/settings/branding")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              organization_name: "Acme AppSec Team",
              report_title_prefix: "[INTERNAL]",
              header_text: "",
              footer_text: "Acme Proprietary",
              classification_label: "INTERNAL",
              accent_color: "#1F4E79",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const ov = render(
      <ProjectOverviewScreen
        projectId={PROJECT_ID}
        user={ANALYST_USER}
        onNavigateSection={vi.fn()}
        onOpenRun={vi.fn()}
      />,
    );
    expect(
      await screen.findByText(/Code endpoint POST \/api\/v1\/refund is missing from architecture diagrams/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/Enterprise Production Estate/i)).toBeInTheDocument();
    expect(screen.getByText(/waf\.rate_limit_absent/i)).toBeInTheDocument();
    expect((await axe.run(ov.container)).violations).toEqual([]);

    const rep = render(
      <ReportsExportsScreen projectId={PROJECT_ID} versionId={VERSION_ID} user={ANALYST_USER} />,
    );
    expect(await screen.findByText(/Acme AppSec Team/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Pin to current signed rules/i }));
    expect(await screen.findByText(/Pinned rule manifest updated/i)).toBeInTheDocument();
    expect((await axe.run(rep.container)).violations).toEqual([]);
  });
});

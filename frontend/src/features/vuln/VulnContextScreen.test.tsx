import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { VulnerabilityContextScreen } from "./VulnerabilityContextScreen";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

const ANALYST_USER: MeUser = {
  id: "01900000-0000-7000-8000-000000000003",
  tenant_id: "01900000-0000-7000-8000-000000000010",
  email: "analyst@example.com",
  name: "Alan Analyst",
  role: "analyst",
  auth_method: "session",
  scopes: [],
};

const LEAD_USER: MeUser = {
  ...ANALYST_USER,
  id: "01900000-0000-7000-8000-000000000002",
  email: "lead@example.com",
  name: "Lina Lead",
  role: "security_lead",
};

const SNAP_1 = "01900000-0000-7000-8000-00000000a001";
const SNAP_NONE = "01900000-0000-7000-8000-00000000a002";
const GROUP_SQLI = "01900000-0000-7000-8000-00000000b001";
const ASSESS_SQLI = "01900000-0000-7000-8000-00000000c001";
const DEC_PENDING = "01900000-0000-7000-8000-00000000d001";

function buildStandardFetchMock() {
  let signOffCalled = false;
  let proposalCreated = false;
  return {
    get signOffCalled() {
      return signOffCalled;
    },
    get proposalCreated() {
      return proposalCreated;
    },
    mock: vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();

      if (url.endsWith("/api/v1/me")) {
        return Promise.resolve(new Response(JSON.stringify(LEAD_USER), { status: 200 }));
      }
      if (url.includes("/api/v1/projects")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), { status: 200 }),
        );
      }
      if (url.endsWith("/api/v1/vuln/snapshots") && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: SNAP_1,
                  tenant_id: LEAD_USER.tenant_id,
                  project_id: "01900000-0000-7000-8000-000000000101",
                  source: "platform_model",
                  model_version_id: "01900000-0000-7000-8000-000000000407",
                  content_hash: "sha256:v7",
                  frozen_at: "2026-12-02T10:00:00Z",
                  node_count: 14,
                  threat_count: 5,
                  banner: null,
                },
                {
                  id: SNAP_NONE,
                  tenant_id: LEAD_USER.tenant_id,
                  project_id: null,
                  source: "none",
                  model_version_id: null,
                  content_hash: "sha256:none",
                  frozen_at: "2026-12-02T09:00:00Z",
                  node_count: 0,
                  threat_count: 0,
                  banner: "No architectural context. Ranking uses exploit data only.",
                },
              ],
              next_cursor: null,
              total: 2,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/api/v1/vuln/imports")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: "01900000-0000-7000-8000-00000000e001",
                  tenant_id: LEAD_USER.tenant_id,
                  snapshot_id: SNAP_1,
                  filename: "semgrep.sarif",
                  tool: "semgrep",
                  format: "sarif",
                  sha256: "abc",
                  counts: { raw_findings: 3, groups_touched: 1 },
                  imported_at: "2026-12-02T10:05:00Z",
                },
              ],
              next_cursor: null,
              total: 1,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes(`/api/v1/vuln/snapshots/${SNAP_1}/controls`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              snapshot_id: SNAP_1,
              items: [
                {
                  snapshot_id: SNAP_1,
                  control_key: "C-SQLI-PARAM",
                  attack_class: "CWE-89",
                  effectiveness: "blocks",
                  verified: true,
                  evidence: { fact_id: "F-101", ref: "OrderRepo.java:88" },
                },
                {
                  snapshot_id: SNAP_1,
                  control_key: "C-WAF-ASSUMED",
                  attack_class: "CWE-89",
                  effectiveness: "reduces",
                  verified: false,
                  evidence: {},
                },
              ],
              total: 2,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes(`/api/v1/vuln/snapshots/${SNAP_NONE}/controls`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ snapshot_id: SNAP_NONE, items: [], total: 0 }), {
            status: 200,
          }),
        );
      }
      if (url.includes(`/api/v1/vuln/findings/${GROUP_SQLI}`) && method === "GET") {
        const isNone = url.includes(SNAP_NONE);
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: GROUP_SQLI,
              snapshot_id: isNone ? SNAP_NONE : SNAP_1,
              root_cause_key: "code:CWE-89|src/orders/OrderRepo.java|88",
              title: "SQL injection in OrderRepo.find()",
              severity: "critical",
              tier: signOffCalled ? "track" : "act_now",
              mapped_node_id: "01900000-0000-7000-8000-00000000f001",
              mapped_node_key: "component:orders-service",
              mapped_node_name: "svc-orders",
              mapping_confidence: 0.95,
              mapping_status: "auto_mapped",
              raw_count: 3,
              tools: ["semgrep", "zap"],
              cwes: ["CWE-89"],
              findings: [
                {
                  id: "01900000-0000-7000-8000-00000000f101",
                  import_id: "01900000-0000-7000-8000-00000000e001",
                  group_id: GROUP_SQLI,
                  tool: "semgrep",
                  rule_id: "java.sqli.concat",
                  cwe: ["CWE-89"],
                  title: "SQL injection",
                  description: "Concatenated query",
                  severity: "critical",
                  location: { file: "src/orders/OrderRepo.java", start_line: 88 },
                  evidence: { kind: "sarif_result", ref: "src/orders/OrderRepo.java:88" },
                  fingerprint: "fp-1",
                },
              ],
              assessment_id: ASSESS_SQLI,
              linked_threat_key: "TM-02",
              factors: {
                reachability: { value: "reachable", evidence: ["POST /orders"] },
                exposure: { value: "internet", evidence: ["gateway"] },
                authentication: { value: "enforced", evidence: ["jwt"] },
                data_affected: { value: "restricted_pii_financial", evidence: ["orders-db"] },
                verified_controls: [
                  {
                    control_key: "C-SQLI-PARAM",
                    attack_class: "CWE-89",
                    effectiveness: "blocks",
                    evidence: { fact_id: "F-101" },
                    evidence_tokens: ["F-101", "C-SQLI-PARAM"],
                  },
                ],
                known_exploitation: { kev: false, max_epss: 0.12 },
              },
              explanation:
                "Original severity critical stays act_now due to internet-facing exposure.",
              review_again_if: ["Verified blocking control changes"],
              decisions: [
                ...(proposalCreated || !signOffCalled
                  ? [
                      {
                        id: DEC_PENDING,
                        assessment_id: ASSESS_SQLI,
                        action: "downgrade_proposed",
                        target_tier: "track",
                        reason: "Verified PreparedStatement blocks CWE-89",
                        evidence_ids: ["C-SQLI-PARAM"],
                        signed_off_by: null,
                        expires_at: "2027-01-15",
                        re_review_on_snapshot_change: true,
                        created_at: "2026-12-02T10:15:00Z",
                      },
                    ]
                  : []),
                ...(signOffCalled
                  ? [
                      {
                        id: "01900000-0000-7000-8000-00000000d002",
                        assessment_id: ASSESS_SQLI,
                        action: "downgrade_approved",
                        target_tier: "track",
                        reason: "Signed off by Security Lead",
                        evidence_ids: ["C-SQLI-PARAM"],
                        signed_off_by: LEAD_USER.id,
                        expires_at: "2027-01-15",
                        re_review_on_snapshot_change: true,
                        created_at: "2026-12-02T10:20:00Z",
                      },
                    ]
                  : []),
              ],
              re_review_required: !signOffCalled,
              architectural_context: !isNone,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("/api/v1/vuln/findings") && method === "GET") {
        const isNone = url.includes(SNAP_NONE);
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [
                {
                  id: GROUP_SQLI,
                  snapshot_id: isNone ? SNAP_NONE : SNAP_1,
                  root_cause_key: "code:CWE-89|src/orders/OrderRepo.java|88",
                  title: "SQL injection in OrderRepo.find()",
                  severity: "critical",
                  tier: signOffCalled ? "track" : "act_now",
                  mapped_node_id: "01900000-0000-7000-8000-00000000f001",
                  mapped_node_key: "component:orders-service",
                  mapped_node_name: "svc-orders",
                  mapping_confidence: 0.95,
                  mapping_status: "auto_mapped",
                  raw_count: 3,
                  tools: ["semgrep", "zap"],
                  cwes: ["CWE-89"],
                  sample_locations: [{ file: "src/orders/OrderRepo.java", start_line: 88 }],
                  re_review_required: !signOffCalled,
                  architectural_context: !isNone,
                },
              ],
              next_cursor: null,
              total: 1,
              raw_findings_total: 3,
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/vuln/assessments/${ASSESS_SQLI}/decisions`) && method === "POST") {
        proposalCreated = true;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: DEC_PENDING,
              assessment_id: ASSESS_SQLI,
              action: "downgrade_proposed",
              target_tier: "track",
              reason: "Verified PreparedStatement blocks CWE-89",
              evidence_ids: ["C-SQLI-PARAM"],
              signed_off_by: null,
              expires_at: "2027-01-15",
              re_review_on_snapshot_change: true,
              created_at: "2026-12-02T10:15:00Z",
            }),
            { status: 201 },
          ),
        );
      }
      if (url.endsWith(`/api/v1/vuln/decisions/${DEC_PENDING}/sign-off`) && method === "POST") {
        signOffCalled = true;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "01900000-0000-7000-8000-00000000d002",
              assessment_id: ASSESS_SQLI,
              action: "downgrade_approved",
              target_tier: "track",
              reason: "Verified by Security Lead",
              evidence_ids: ["C-SQLI-PARAM"],
              signed_off_by: LEAD_USER.id,
              expires_at: "2027-01-15",
              re_review_on_snapshot_change: true,
              created_at: "2026-12-02T10:20:00Z",
            }),
            { status: 200 },
          ),
        );
      }
      if (url.endsWith("/api/v1/vuln/exports") && method === "POST") {
        return Promise.resolve(
          new Response('{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}', {
            status: 200,
            headers: {
              "Content-Disposition": 'attachment; filename="vuln-01900000.openvex.json"',
              "Content-Type": "application/vnd.openvex+json",
              "X-Content-SHA256": "deadbeef",
            },
          }),
        );
      }
      return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }));
    }),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Step F8 Vulnerability Context screens (S13a-S13c)", () => {
  it("renders S13a/S13b/S13c with stale-snapshot & no-context banners, downgrade proposal, sign-off, VEX export, and zero axe violations", async () => {
    const user = userEvent.setup();
    const harness = buildStandardFetchMock();
    vi.stubGlobal("fetch", harness.mock);

    const { container } = render(<VulnerabilityContextScreen user={LEAD_USER} />);

    // Wait for S13a + S13b data + stale-snapshot banner
    await waitFor(() => {
      expect(screen.getByText(/3 raw -> 1 group/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Snapshot changed — re-review required/i)).toBeInTheDocument();
    expect(screen.getByText("semgrep.sarif")).toBeInTheDocument();
    // Original severity shown alongside Tier badge in S13b & S13c
    expect(screen.getAllByText("Critical").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Act now").length).toBeGreaterThanOrEqual(1);

    // S13c details visible
    expect(screen.getByText(/drafted by model, cannot change the tier/i)).toBeInTheDocument();
    expect(screen.getByText(/TM-02/)).toBeInTheDocument();

    // Open Propose downgrade dialog: ONLY verified control C-SQLI-PARAM is selectable
    await user.click(screen.getByRole("button", { name: /Propose downgrade/i }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText(/C-SQLI-PARAM/)).toBeInTheDocument();
    expect(screen.queryByRole("checkbox", { name: /C-WAF-ASSUMED/i })).not.toBeInTheDocument();

    await user.click(screen.getByRole("checkbox", { name: /C-SQLI-PARAM/i }));
    await user.type(screen.getByLabelText(/Reason/i), "Verified prepared statement");
    await user.click(screen.getByRole("button", { name: /Submit proposal/i }));
    await waitFor(() => {
      expect(harness.proposalCreated).toBe(true);
    });

    // Security Lead sign-off dialog approves pending downgrade
    await user.click(screen.getByRole("button", { name: /Sign off/i }));
    await user.click(screen.getByRole("button", { name: /Approve downgrade/i }));
    await waitFor(() => {
      expect(harness.signOffCalled).toBe(true);
    });

    // Switch to 'none' snapshot and confirm no-architectural-context banner
    const snapSelect = screen.getByLabelText(/Active context snapshot/i);
    await user.selectOptions(snapSelect, SNAP_NONE);
    await waitFor(() => {
      expect(
        screen.getByText(/No architectural context\. Ranking uses exploit data only\./i),
      ).toBeInTheDocument();
    });

    // Trigger VEX OpenVEX export
    await user.click(screen.getByRole("button", { name: /Export OpenVEX/i }));
    await waitFor(() => {
      expect(screen.getByText(/Downloaded vuln-01900000\.openvex\.json/i)).toBeInTheDocument();
    });

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it("blocks non-security-lead from signing off and renders feature-disabled / RBAC / error states cleanly", async () => {
    const harness = buildStandardFetchMock();
    vi.stubGlobal("fetch", harness.mock);

    const first = render(<VulnerabilityContextScreen user={ANALYST_USER} />);
    await waitFor(() => {
      expect(screen.getByText(/Requires security_lead role for sign-off/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /^Sign off$/i })).not.toBeInTheDocument();
    first.unmount();

    // Feature flag disabled -> clear message rather than crash
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "not_found", message: "Vulnerability Context feature is not enabled" },
            }),
            { status: 404 },
          ),
        ),
      ),
    );
    const second = render(<VulnerabilityContextScreen user={ANALYST_USER} />);
    await waitFor(() => {
      expect(screen.getByText(/Vulnerability Context feature is disabled/i)).toBeInTheDocument();
    });
    second.unmount();

    // App route /vuln renders inside AppShell
    window.history.pushState({}, "", "/vuln");
    vi.stubGlobal("fetch", harness.mock);
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: /Vulnerability Context/i })).toBeInTheDocument();
    });
  });
});

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { EstateScreen } from "./EstateScreen";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

const OPAQUE_NOTICE =
  "Applications appear as opaque assets inside this IT Estate model; there is no application-level depth.";

const LEAD_USER: MeUser = {
  id: "01900000-0000-7000-8000-000000000002",
  tenant_id: "01900000-0000-7000-8000-000000000010",
  email: "lead@example.com",
  name: "Lina Lead",
  role: "security_lead",
  auth_method: "session",
  scopes: [],
};

const VIEWER_USER: MeUser = {
  ...LEAD_USER,
  id: "01900000-0000-7000-8000-000000000004",
  email: "viewer@example.com",
  name: "Vik Viewer",
  role: "viewer",
};

const PROJ_ID = "01900000-0000-7000-8000-00000000e101";
const VER_ID = "01900000-0000-7000-8000-00000000e201";

function buildEstateFetchMock() {
  let sourceUploaded = false;
  let runTriggered = false;
  let exportCreated = false;
  let projectCreated = false;

  const projectRecord = {
    id: PROJ_ID,
    tenant_id: LEAD_USER.tenant_id,
    kind: "estate",
    name: "Acme Hybrid IT Estate",
    purpose: "Enterprise network and identity path model",
    estate_scope: {
      sites: ["iad-dc1"],
      networks: ["10.50.0.0/16"],
      accounts: ["aws:prod-core"],
      environment_type: "hybrid",
      crown_jewels: [
        {
          asset_key: "server:core-ledger",
          name: "Core Ledger DB",
          criticality: "critical",
          data_classes: ["pci", "pii"],
        },
      ],
      data_classes: ["pci", "pii"],
    },
    approach: "hybrid",
    exposure: "internet",
    data_sensitivity: ["pci", "pii"],
    threat_actors: [],
    compliance: ["ISO-27001"],
    methodology: "STRIDE",
    taxonomies: ["ATT&CK"],
    risk_method: "native",
    archived: false,
    created_by: LEAD_USER.id,
    created_at: "2026-12-06T10:00:00Z",
    etag: "etag-estate-1",
    opaque_app_notice: OPAQUE_NOTICE,
  };

  const mock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
    const url = requestUrl(input);
    const method = (init?.method ?? "GET").toUpperCase();

    if (url.endsWith("/api/v1/me")) {
      return Promise.resolve(new Response(JSON.stringify(LEAD_USER), { status: 200 }));
    }
    if (url.endsWith("/api/v1/projects?limit=50") && method === "GET") {
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), { status: 200 }),
      );
    }
    if (url.endsWith("/api/v1/estate/catalog") && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            node_types: ["server", "firewall", "privileged_account", "application_asset"],
            edge_types: ["reachability", "permission_trust", "admin_access", "data_flow"],
            provenance_origins: ["design", "observed"],
            opaque_app_notice: OPAQUE_NOTICE,
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith("/api/v1/estate/projects") && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: [projectRecord],
            next_cursor: null,
            total: 1,
            opaque_app_notice: OPAQUE_NOTICE,
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith("/api/v1/estate/projects") && method === "POST") {
      projectCreated = true;
      return Promise.resolve(new Response(JSON.stringify(projectRecord), { status: 201 }));
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/sources`) && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            items: [
              {
                id: "01900000-0000-7000-8000-00000000s001",
                project_id: PROJ_ID,
                source_kind: "firewall",
                origin: "design",
                filename: "edge-fw.csv",
                sha256: "abc123",
                size_bytes: 210,
                summary: { nodes: 3, edges: 2 },
                created_by: LEAD_USER.id,
                created_at: "2026-12-06T10:01:00Z",
              },
              {
                id: "01900000-0000-7000-8000-00000000s002",
                project_id: PROJ_ID,
                source_kind: "ad_entra",
                origin: "observed",
                filename: "entra.json",
                sha256: "def456",
                size_bytes: 512,
                summary: { nodes: 2, edges: 1 },
                created_by: LEAD_USER.id,
                created_at: "2026-12-06T10:02:00Z",
              },
            ],
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/sources`) && method === "POST") {
      sourceUploaded = true;
      return Promise.resolve(
        new Response(
          JSON.stringify({
            id: "01900000-0000-7000-8000-00000000s003",
            project_id: PROJ_ID,
            source_kind: "cmdb",
            origin: "observed",
            filename: "cmdb.csv",
            sha256: "789ghi",
            size_bytes: 180,
            summary: { nodes: 2, edges: 1 },
            created_by: LEAD_USER.id,
            created_at: "2026-12-06T10:03:00Z",
          }),
          { status: 201 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/runs`) && method === "POST") {
      runTriggered = true;
      return Promise.resolve(
        new Response(
          JSON.stringify({
            run_id: "01900000-0000-7000-8000-00000000r001",
            version_id: VER_ID,
            project_id: PROJ_ID,
            sources_processed: 2,
            nodes_count: 5,
            edges_count: 4,
            facts_count: 4,
            opaque_app_count: 1,
            conflicts: [
              {
                subject_key: "server:bastion",
                fact_key: "network.ssh_exposed",
                design_value: false,
                observed_value: true,
                design_source: "firewall",
                observed_source: "flow_log",
              },
            ],
            opaque_app_notice: OPAQUE_NOTICE,
          }),
          { status: 201 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/paths`) && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            project_id: PROJ_ID,
            version_id: VER_ID,
            engine: "postgresql_recursive_cte",
            total: 1,
            crown_jewel_targets: ["server:core-ledger"],
            opaque_app_count: 1,
            opaque_app_notice: OPAQUE_NOTICE,
            items: [
              {
                rank: 1,
                path_id: "path-inet-fw_tier0_ledger",
                score: 88.0,
                severity: "critical",
                hop_count: 3,
                privilege_gain: 30.0,
                crown_jewel_bonus: 40.0,
                verified_controls_count: 1,
                unknown_controls_count: 1,
                entry_key: "firewall:inet-fw",
                target_key: "server:core-ledger",
                target_name: "Core Ledger DB",
                path_keys: [
                  "firewall:inet-fw",
                  "server:bastion",
                  "privileged_account:tier0-admin",
                  "server:core-ledger",
                ],
                attack_techniques: ["T1190 Exploit Public-Facing Application", "T1078.002 Domain Accounts"],
                hops: [
                  {
                    hop_index: 1,
                    edge_type: "reachability",
                    src_key: "firewall:inet-fw",
                    src_name: "Internet Gateway",
                    dst_key: "server:bastion",
                    dst_name: "Bastion Host",
                    techniques: ["T1190 Exploit Public-Facing Application"],
                    evidence_refs: ["edge-fw.csv"],
                    mitigated_by: ["network.firewall_deny_present=true"],
                    unknown_gaps: [],
                  },
                  {
                    hop_index: 2,
                    edge_type: "admin_access",
                    src_key: "server:bastion",
                    src_name: "Bastion Host",
                    dst_key: "privileged_account:tier0-admin",
                    dst_name: "Tier0 Admin",
                    techniques: ["T1078.002 Domain Accounts"],
                    evidence_refs: ["entra.json"],
                    mitigated_by: [],
                    unknown_gaps: ["authn.mfa_enforced=false"],
                  },
                  {
                    hop_index: 3,
                    edge_type: "reachability",
                    src_key: "privileged_account:tier0-admin",
                    src_name: "Tier0 Admin",
                    dst_key: "server:core-ledger",
                    dst_name: "Core Ledger DB",
                    techniques: ["T1570 Lateral Tool Transfer"],
                    evidence_refs: ["cmdb.csv"],
                    mitigated_by: [],
                    unknown_gaps: ["endpoint.edr_present (unknown)"],
                  },
                ],
                summary: "Internet Gateway -> Bastion Host -> Tier0 Admin -> Core Ledger DB",
                opaque_app_notice: OPAQUE_NOTICE,
              },
            ],
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/graph`) && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            project_id: PROJ_ID,
            version_id: VER_ID,
            nodes: [
              {
                id: "node-1",
                stable_key: "firewall:inet-fw",
                node_type: "firewall",
                name: "Internet Gateway",
                layer: "deployment_env",
                attrs: { origin: "design" },
                evidence_refs: ["edge-fw.csv"],
              },
              {
                id: "node-2",
                stable_key: "application_asset:portal-web",
                node_type: "application_asset",
                name: "Customer Portal",
                layer: "deployment_env",
                attrs: { opaque: true, origin: "observed" },
                evidence_refs: ["cmdb.csv"],
              },
              {
                id: "node-3",
                stable_key: "server:core-ledger",
                node_type: "server",
                name: "Core Ledger DB",
                layer: "data",
                attrs: { crown_jewel: true, criticality: "critical", origin: "observed" },
                evidence_refs: ["cmdb.csv"],
              },
            ],
            edges: [
              {
                id: "edge-1",
                stable_key: "reachability:firewall:inet-fw->application_asset:portal-web",
                edge_type: "reachability",
                src_node_id: "node-1",
                dst_node_id: "node-2",
                src_key: "firewall:inet-fw",
                dst_key: "application_asset:portal-web",
                attrs: { protocol: "tcp", port: 443, origin: "design" },
                evidence_refs: ["edge-fw.csv"],
              },
            ],
            facts: [
              {
                id: "fact-1",
                subject_key: "server:bastion",
                key: "network.ssh_exposed",
                value: {
                  value: true,
                  origin: "observed",
                  source_kind: "flow_log",
                  conflict: true,
                  design_value: false,
                },
                status: "proposed",
                searched: null,
                evidence_refs: ["flow.csv"],
              },
              {
                id: "fact-2",
                subject_key: "application_asset:portal-web",
                key: "endpoint.edr_present",
                value: { unknown: true, origin: "observed", source_kind: "cmdb" },
                status: "unknown",
                searched: ["cmdb_agent_inventory"],
                evidence_refs: [],
              },
            ],
            conflicts: [
              {
                subject_key: "server:bastion",
                fact_key: "network.ssh_exposed",
                design_value: false,
                observed_value: true,
                design_source: "firewall",
                observed_source: "flow_log",
              },
            ],
            opaque_app_count: 1,
            opaque_app_notice: OPAQUE_NOTICE,
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/coverage-map`) && method === "GET") {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            project_id: PROJ_ID,
            version_id: VER_ID,
            total_techniques: 2,
            covered_count: 0,
            partial_count: 0,
            gap_count: 1,
            unknown_count: 1,
            opaque_app_count: 1,
            opaque_app_notice: OPAQUE_NOTICE,
            items: [
              {
                technique_id: "T1078.002",
                technique_name: "Domain Accounts",
                tactic: "Privilege Escalation",
                status: "gap",
                path_count: 1,
                path_ids: ["path-inet-fw_tier0_ledger"],
                affected_assets: ["privileged_account:tier0-admin"],
                controls_verified: [],
                controls_gaps: ["privileged_account:tier0-admin:authn.mfa_enforced=false"],
                controls_unknown: [],
                searched: ["ad_entra_conditional_access"],
                evidence_refs: ["entra.json"],
              },
              {
                technique_id: "T1570",
                technique_name: "Lateral Tool Transfer",
                tactic: "Lateral Movement",
                status: "unknown",
                path_count: 1,
                path_ids: ["path-inet-fw_tier0_ledger"],
                affected_assets: ["server:core-ledger"],
                controls_verified: [],
                controls_gaps: [],
                controls_unknown: ["server:core-ledger:endpoint.edr_present (unknown)"],
                searched: ["cmdb_agent_inventory"],
                evidence_refs: ["cmdb.csv"],
              },
            ],
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith(`/api/v1/estate/projects/${PROJ_ID}/exports`) && method === "POST") {
      exportCreated = true;
      return Promise.resolve(
        new Response(
          JSON.stringify({
            export_id: "01900000-0000-7000-8000-00000000x001",
            project_id: PROJ_ID,
            version_id: VER_ID,
            format: "md",
            filename: `estate-attack-paths-${VER_ID}.md`,
            media_type: "text/markdown; charset=utf-8",
            sha256: "deadbeef1234",
            size_bytes: 256,
            download_url: `/api/v1/estate/projects/${PROJ_ID}/exports/01900000-0000-7000-8000-00000000x001/download`,
            content: `# IT Estate Report\n\n> ${OPAQUE_NOTICE}\n\n## 1. Ranked Attack Paths\n| 1 | 88.00 | critical | Bastion -> Tier0 Admin -> Core Ledger DB |`,
            opaque_app_notice: OPAQUE_NOTICE,
          }),
          { status: 201 },
        ),
      );
    }

    return Promise.resolve(new Response(JSON.stringify({ error: { code: "not_found" } }), { status: 404 }));
  });

  return {
    mock,
    get sourceUploaded() {
      return sourceUploaded;
    },
    get runTriggered() {
      return runTriggered;
    },
    get exportCreated() {
      return exportCreated;
    },
    get projectCreated() {
      return projectCreated;
    },
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.pushState({}, "", "/");
});

describe("Step F10 IT Estate workspace (S16)", () => {
  it("renders all 6 S16 tabs with opaque disclaimer, design-vs-observed conflicts, source upload/run, ranked paths, coverage map, and zero axe violations", async () => {
    const user = userEvent.setup();
    const harness = buildEstateFetchMock();
    vi.stubGlobal("fetch", harness.mock);

    const { container } = render(<EstateScreen user={LEAD_USER} />);

    // Wait for project + overview data
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: /IT Estate/i })).toBeInTheDocument();
    });
    expect(screen.getByText(OPAQUE_NOTICE)).toBeInTheDocument();
    expect(screen.getByText("Acme Hybrid IT Estate")).toBeInTheDocument();
    expect(screen.getByText(/Core Ledger DB/)).toBeInTheDocument();

    // Conflict summary visible on Overview tab
    expect(screen.getByText(/network\.ssh_exposed/)).toBeInTheDocument();

    // 1. Sources tab: list sources, upload a source, and trigger analysis run
    await user.click(screen.getByRole("tab", { name: /^Sources$/i }));
    await waitFor(() => {
      expect(screen.getByText("edge-fw.csv")).toBeInTheDocument();
    });
    expect(screen.getByText("entra.json")).toBeInTheDocument();

    const fileInput = screen.getByLabelText(/Estate source file/i);
    const cmdbFile = new File(["asset_id,asset_type\ncore-ledger,server\n"], "cmdb.csv", {
      type: "text/csv",
    });
    await user.upload(fileInput, cmdbFile);
    await user.click(screen.getByRole("button", { name: /Upload source/i }));
    await waitFor(() => {
      expect(harness.sourceUploaded).toBe(true);
    });

    await user.click(screen.getByRole("button", { name: /Run estate analysis/i }));
    await waitFor(() => {
      expect(harness.runTriggered).toBe(true);
    });

    // 2. Graph tab: shows opaque asset notice & design-vs-observed badges & unknown searched[]
    await user.click(screen.getByRole("tab", { name: /^Graph$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Customer Portal/)).toBeInTheDocument();
    });
    expect(screen.getByText(/Opaque \(no code depth\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Conflict: design/i)).toBeInTheDocument();
    expect(screen.getByText(/cmdb_agent_inventory/)).toBeInTheDocument();

    // 3. Attack paths tab: ranked paths primary output + hop inspector
    await user.click(screen.getByRole("tab", { name: /^Attack paths$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Internet Gateway -> Bastion Host -> Tier0 Admin -> Core Ledger DB/)).toBeInTheDocument();
    });
    expect(screen.getAllByText("Critical").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText(/T1078\.002 Domain Accounts/).length).toBeGreaterThanOrEqual(1);

    // 4. Coverage map tab: ATT&CK gap & unknown searched[]
    await user.click(screen.getByRole("tab", { name: /^Coverage map$/i }));
    await waitFor(() => {
      expect(screen.getByText("T1078.002")).toBeInTheDocument();
    });
    expect(screen.getByText(/authn\.mfa_enforced=false/)).toBeInTheDocument();
    expect(screen.getByText(/cmdb_agent_inventory/)).toBeInTheDocument();

    // 5. Reports tab: generate ranked-path export
    await user.click(screen.getByRole("tab", { name: /^Reports$/i }));
    await user.click(screen.getByRole("button", { name: /Generate export/i }));
    await waitFor(() => {
      expect(harness.exportCreated).toBe(true);
    });
    expect(screen.getAllByText(/estate-attack-paths-/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("link", { name: /Download MD/i })).toBeInTheDocument();

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it("handles feature-disabled (404), permission-denied (403), error, empty state + create, viewer read-only, and App nav feature-flag gating", async () => {
    const user = userEvent.setup();

    // 1. Disabled -> 404 screen state
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(JSON.stringify({ error: { code: "not_found", message: "Disabled" } }), {
            status: 404,
          }),
        ),
      ),
    );
    const disabledRender = render(<EstateScreen user={LEAD_USER} />);
    await waitFor(() => {
      expect(screen.getByTestId("estate-disabled")).toBeInTheDocument();
    });
    disabledRender.unmount();

    // 2. Permission denied -> 403 PermissionDeniedState
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(JSON.stringify({ error: { code: "forbidden", message: "Denied" } }), {
            status: 403,
          }),
        ),
      ),
    );
    const forbiddenRender = render(<EstateScreen user={VIEWER_USER} />);
    await waitFor(() => {
      expect(screen.getByText(/Permission required/i)).toBeInTheDocument();
    });
    forbiddenRender.unmount();

    // 3. Server error -> ErrorState
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(JSON.stringify({ error: { code: "internal", message: "DB unavailable" } }), {
            status: 500,
          }),
        ),
      ),
    );
    const errRender = render(<EstateScreen user={LEAD_USER} />);
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/DB unavailable/i);
    });
    errRender.unmount();

    // 4. Empty projects -> EmptyState + New Estate Project modal
    const harness = buildEstateFetchMock();
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = requestUrl(input);
        const method = (init?.method ?? "GET").toUpperCase();
        if (url.endsWith("/api/v1/estate/projects") && method === "GET") {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                items: [],
                next_cursor: null,
                total: 0,
                opaque_app_notice: OPAQUE_NOTICE,
              }),
              { status: 200 },
            ),
          );
        }
        return harness.mock(input, init);
      }),
    );
    const emptyRender = render(<EstateScreen user={LEAD_USER} />);
    await waitFor(() => {
      expect(screen.getByText(/No IT Estate projects exist yet/i)).toBeInTheDocument();
    });
    const newBtns = screen.getAllByRole("button", { name: /New estate project/i });
    const firstNewBtn = newBtns[0];
    expect(firstNewBtn).toBeDefined();
    if (!firstNewBtn) throw new Error("Missing New estate project button");
    await user.click(firstNewBtn);
    await user.type(screen.getByLabelText(/Estate project name/i), "New Corp Estate");
    await user.click(screen.getByRole("button", { name: /Create estate project/i }));
    await waitFor(() => {
      expect(harness.projectCreated).toBe(true);
    });
    emptyRender.unmount();

    // 4b. Viewer role cannot mutate estate projects/sources/runs
    vi.stubGlobal("fetch", harness.mock);
    const viewerRender = render(<EstateScreen user={VIEWER_USER} />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /New estate project/i })).toBeDisabled();
    });
    viewerRender.unmount();

    // 5. App nav gating: hidden when /api/v1/estate/catalog returns 404
    window.history.pushState({}, "", "/projects");
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL) => {
        const url = requestUrl(input);
        if (url.endsWith("/api/v1/me")) {
          return Promise.resolve(new Response(JSON.stringify(LEAD_USER), { status: 200 }));
        }
        if (url.includes("/api/v1/projects")) {
          return Promise.resolve(
            new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
              status: 200,
            }),
          );
        }
        return Promise.resolve(new Response(JSON.stringify({ error: { code: "not_found" } }), { status: 404 }));
      }),
    );
    const appOff = render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /^Projects$/i })).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /^IT Estate$/i })).not.toBeInTheDocument();
    appOff.unmount();

    // 6. App nav visible & /estate route active when /api/v1/estate/catalog returns 200
    window.history.pushState({}, "", "/estate");
    vi.stubGlobal("fetch", harness.mock);
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /^IT Estate$/i })).toBeInTheDocument();
      expect(screen.getByRole("heading", { name: /IT Estate/i })).toBeInTheDocument();
    });
  });
});

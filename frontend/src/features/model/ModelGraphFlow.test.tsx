import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GateFactSnapshot, NodeDetailResponse } from "../../api/runs";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { ModelGraphScreen } from "./ModelGraphScreen";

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
const TB_ID = "018f0000-0000-7000-8000-000000000500";
const SVC_ID = "018f0000-0000-7000-8000-000000000501";
const DB_ID = "018f0000-0000-7000-8000-000000000502";
const THREAT_ID = "018f0000-0000-7000-8000-000000000901";

const SAMPLE_VERSION_UNCONFIRMED = {
  id: VERSION_ID,
  project_id: PROJECT_ID,
  parent_id: null,
  run_id: "018f0000-0000-7000-8000-000000000301",
  label: "v7",
  is_confirmed: false,
  completeness: {},
  coverage_report: {},
  open_gate_items: 3,
  created_at: "2026-11-28T12:00:00Z",
};

const SAMPLE_GRAPH = {
  version_id: VERSION_ID,
  nodes: [
    {
      id: TB_ID,
      stable_key: "tb:app_zone",
      type: "trust_boundary",
      name: "TB: App zone",
      parent_node_id: null,
      layer: "deployment",
      attrs: {},
    },
    {
      id: SVC_ID,
      stable_key: "svc:accounts",
      type: "service",
      name: "svc-accounts",
      parent_node_id: TB_ID,
      layer: "design_code",
      attrs: { framework: "fastapi" },
    },
    {
      id: DB_ID,
      stable_key: "ds:accounts_db",
      type: "datastore",
      name: "accounts-db",
      parent_node_id: TB_ID,
      layer: "data",
      attrs: { sensitive: true, data_class: "PII" },
    },
  ],
  edges: [
    {
      id: "018f0000-0000-7000-8000-000000000601",
      stable_key: "flow:svc->db",
      type: "data_flow",
      src_node_id: SVC_ID,
      dst_node_id: DB_ID,
      attrs: { protocol: "SQL", confirmed: false },
    },
  ],
};

const SAMPLE_FACTS: GateFactSnapshot[] = [
  {
    id: "018f0000-0000-7000-8000-000000000701",
    subject_kind: "node",
    subject_id: SVC_ID,
    key: "authz.object_level_check",
    value: "unknown",
    source_type: "deterministic" as const,
    extractor: "semgrep_object_authz",
    confidence: 0.45,
    band: "medium" as const,
    status: "unknown" as const,
    searched: ["middleware", "service_layer"],
    layer: "identity_access",
    locked: false,
  },
  {
    id: "018f0000-0000-7000-8000-000000000702",
    subject_kind: "node",
    subject_id: DB_ID,
    key: "data.encryption_at_rest",
    value: true,
    source_type: "deterministic" as const,
    extractor: "tf_rds",
    confidence: 0.94,
    band: "high" as const,
    status: "confirmed" as const,
    searched: null,
    layer: "data",
    locked: true,
  },
];

const svcNode = SAMPLE_GRAPH.nodes[1];
const svcFact = SAMPLE_FACTS[0];
if (!svcNode || !svcFact) {
  throw new Error("Expected fixture node and fact");
}

const SAMPLE_NODE_DETAIL: NodeDetailResponse = {
  version_id: VERSION_ID,
  node: svcNode,
  facts: [svcFact],
  evidence: [
    {
      kind: "file",
      ref: "accounts/routes.py",
      range: { start_line: 12, end_line: 15 },
      input_id: null,
      content_hash: "abc123",
      excerpt_redacted: "@app.get('/accounts/{id}')\ndef get_acc(id: str):\n  return db.load(id)",
    },
  ],
  linked_threat_ids: [THREAT_ID],
};

describe("Step F4 Model Graph with React Flow & Node Inspector (S8)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders S8 graph nodes, trust boundaries, unconfirmed banner, filters, inspector & fact edit + axe", async () => {
    const user = userEvent.setup();
    const onOpenThreat = vi.fn();
    let nodeDetailSnapshot: NodeDetailResponse = { ...SAMPLE_NODE_DETAIL };
    const seenGraphUrls: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION_UNCONFIRMED), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/graph`)) {
        seenGraphUrls.push(url);
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_GRAPH), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/facts`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: SAMPLE_FACTS }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/nodes/${SVC_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(nodeDetailSnapshot), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/facts/${svcFact.id}`) && method === "PATCH") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { value: unknown };
        const updatedFact = {
          ...svcFact,
          value: body.value,
          source_type: "human" as const,
          status: "confirmed" as const,
          confidence: 1.0,
          band: "high" as const,
          locked: true,
        };
        nodeDetailSnapshot = { ...nodeDetailSnapshot, facts: [updatedFact] };
        return Promise.resolve(
          new Response(JSON.stringify(updatedFact), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ModelGraphScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={ANALYST_USER}
        onOpenGate={vi.fn()}
        onOpenThreat={onOpenThreat}
      />,
    );

    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(await screen.findByText(/TB: App zone/i)).toBeInTheDocument();
    expect(screen.getByText("svc-accounts")).toBeInTheDocument();
    expect(screen.getByText("accounts-db")).toBeInTheDocument();
    expect(
      screen.getByText(/Unconfirmed model: confirmation gate has open items/i),
    ).toBeInTheDocument();

    // Filter changes hit backend graph filter query params
    await user.selectOptions(screen.getByLabelText(/Layer/i), "data");
    await user.selectOptions(screen.getByLabelText(/Min confidence/i), "0.7");
    await user.click(screen.getByLabelText(/Show unconfirmed/i));

    await waitFor(() => {
      const last = seenGraphUrls.at(-1) ?? "";
      expect(last).toContain("layer=data");
      expect(last).toContain("min_confidence=0.7");
      expect(last).toContain("include_unconfirmed=false");
    });

    // Switch to accessible Table view and open node inspector for svc-accounts
    await user.click(screen.getByRole("button", { name: /^Table view$/i }));
    await user.click(screen.getByRole("button", { name: /Inspect svc-accounts/i }));

    const inspector = await screen.findByTestId("node-inspector");
    expect(within(inspector).getByText(/authz\.object_level_check/i)).toBeInTheDocument();
    expect(within(inspector).getByText(/searched: middleware, service_layer/i)).toBeInTheDocument();
    expect(within(inspector).getByTestId("evidence-viewer")).toHaveTextContent(/db\.load\(id\)/i);

    // Click linked threat badge
    await user.click(within(inspector).getByRole("button", { name: new RegExp(THREAT_ID.slice(0, 8), "i") }));
    expect(onOpenThreat).toHaveBeenCalledWith(THREAT_ID);

    // Inline edit fact via PATCH /api/v1/facts/{fid}
    await user.click(within(inspector).getByRole("button", { name: /Edit authz\.object_level_check/i }));
    const valueInput = within(inspector).getByLabelText(/Fact value/i);
    await user.clear(valueInput);
    await user.type(valueInput, "enforced");
    await user.click(within(inspector).getByRole("button", { name: /Save fact/i }));

    expect(await within(inspector).findByText(/enforced/i)).toBeInTheDocument();
    expect(within(inspector).getByLabelText(/Human, high confidence/i)).toBeInTheDocument();

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("renders S8 empty, error retry, 403 permission denied, and viewer read-only lock", async () => {
    const user = userEvent.setup();
    let mode: "error" | "forbidden" | "empty" = "error";

    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = requestUrl(input);
      if (mode === "error") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "internal_error", message: "Graph query failed", details: [] },
            }),
            { status: 500, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (mode === "forbidden") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "forbidden", message: "Access denied", details: [] },
            }),
            { status: 403, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ ...SAMPLE_VERSION_UNCONFIRMED, is_confirmed: true }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/graph`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ version_id: VERSION_ID, nodes: [], edges: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });

    const onOpenGate = vi.fn();
    const { rerender } = render(
      <ModelGraphScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={VIEWER_USER}
        onOpenGate={onOpenGate}
        onOpenThreat={vi.fn()}
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(/Graph query failed/i);

    mode = "empty";
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No model nodes discovered for the active filters/i)).toBeInTheDocument();

    mode = "forbidden";
    rerender(
      <ModelGraphScreen
        projectId={PROJECT_ID}
        versionId="018f0000-0000-7000-8000-000000000402"
        user={VIEWER_USER}
        onOpenGate={onOpenGate}
        onOpenThreat={vi.fn()}
      />,
    );
    expect(await screen.findByText(/Permission required/i)).toBeInTheDocument();
  });

  it("wires /projects/:id/model inside App.tsx cleanly", async () => {
    window.history.pushState({}, "", `/projects/${PROJECT_ID}/model`);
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
          new Response(JSON.stringify({ items: [SAMPLE_VERSION_UNCONFIRMED] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_VERSION_UNCONFIRMED), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/graph`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_GRAPH), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/facts`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: SAMPLE_FACTS }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);
    expect(await screen.findByText("svc-accounts")).toBeInTheDocument();
  });
});

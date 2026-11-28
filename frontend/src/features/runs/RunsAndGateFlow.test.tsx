import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { GateItemRecord } from "../../api/runs";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { ConfirmationGateScreen } from "./ConfirmationGateScreen";
import { RunDetailScreen } from "./RunDetailScreen";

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
const RUN_ID = "018f0000-0000-7000-8000-000000000301";
const VERSION_ID = "018f0000-0000-7000-8000-000000000401";
const NODE_ID = "018f0000-0000-7000-8000-000000000501";

const SAMPLE_RUN = {
  id: RUN_ID,
  tenant_id: ANALYST_USER.tenant_id,
  project_id: PROJECT_ID,
  approach: "code",
  status: "awaiting_gate",
  config: {},
  baseline_version_id: null,
  result_version_id: VERSION_ID,
  tokens_in: 24500,
  tokens_out: 13620,
  cost_usd: 0.41,
  error: null,
  created_by: ANALYST_USER.id,
  created_at: "2026-11-28T11:00:00Z",
  finished_at: null,
  stages: [
    {
      id: "stg-1",
      run_id: RUN_ID,
      stage: "acquire",
      status: "completed",
      input_hash: "abc",
      started_at: "2026-11-28T11:00:01Z",
      ended_at: "2026-11-28T11:00:05Z",
      counts: { files: 128 },
      tokens_in: 0,
      tokens_out: 0,
      cost_usd: 0,
      warnings: [],
    },
    {
      id: "stg-2",
      run_id: RUN_ID,
      stage: "gap_fill",
      status: "failed",
      input_hash: "def",
      started_at: "2026-11-28T11:00:06Z",
      ended_at: "2026-11-28T11:00:09Z",
      counts: { slices: 4 },
      tokens_in: 1200,
      tokens_out: 300,
      cost_usd: 0.05,
      warnings: ["llm_timeout: Read timed out on slice 4"],
    },
  ],
  counts_summary: { entry_points: 12, facts: 64 },
  warnings: ["2 slices left unresolved due to LLM timeout"],
};

const SAMPLE_COVERAGE = {
  run_id: RUN_ID,
  version_id: VERSION_ID,
  adapter_pct: 75.0,
  generic_pct: 16.7,
  llm_pct: 8.3,
  unresolved_pct: 0.0,
  total_entry_points: 12,
  raw: {},
};

const GATE_ITEMS: GateItemRecord[] = [
  {
    id: "018f0000-0000-7000-8000-000000000701",
    run_id: RUN_ID,
    version_id: VERSION_ID,
    fact_id: "018f0000-0000-7000-8000-000000000801",
    node_id: NODE_ID,
    reason: "internet_facing_entry_point: authz.object_level_check unknown",
    priority: 0.9,
    state: "open",
    resolved_by: null,
    resolved_at: null,
    fact: {
      id: "018f0000-0000-7000-8000-000000000801",
      subject_kind: "node",
      subject_id: NODE_ID,
      key: "authz.object_level_check",
      value: "unknown",
      source_type: "deterministic",
      extractor: "semgrep_object_authz",
      confidence: 0.35,
      band: "low",
      status: "unknown",
      searched: ["middleware", "annotations", "service layer"],
      layer: "identity_access",
      locked: false,
    },
    node: {
      id: NODE_ID,
      stable_key: "ep:GET:/accounts/{id}",
      type: "api_endpoint",
      name: "GET /accounts/{id}",
      parent_node_id: null,
      layer: "apis_integrations",
      attrs: { exposed: true },
    },
    evidence: [
      {
        kind: "file",
        ref: "src/accounts/controller.py",
        range: { start_line: 2, end_line: 4 },
        input_id: "018f0000-0000-7000-8000-000000000901",
        content_hash: "deadbeef",
        excerpt_redacted:
          "1 @router.get('/accounts/{account_id}')\n2 def get_account(account_id: str):\n3     return repo.find_by_id(account_id)\n4 # no ownership check observed",
      },
    ],
  },
  {
    id: "018f0000-0000-7000-8000-000000000702",
    run_id: RUN_ID,
    version_id: VERSION_ID,
    fact_id: "018f0000-0000-7000-8000-000000000802",
    node_id: NODE_ID,
    reason: "trust_boundary: high confidence TLS assumption",
    priority: 0.12,
    state: "open",
    resolved_by: null,
    resolved_at: null,
    fact: {
      id: "018f0000-0000-7000-8000-000000000802",
      subject_kind: "node",
      subject_id: NODE_ID,
      key: "transport.tls_required",
      value: true,
      source_type: "deterministic",
      extractor: "nginx_tls",
      confidence: 0.92,
      band: "high",
      status: "proposed",
      searched: null,
      layer: "deployment",
      locked: false,
    },
    node: {
      id: NODE_ID,
      stable_key: "ep:GET:/accounts/{id}",
      type: "api_endpoint",
      name: "GET /accounts/{id}",
      parent_node_id: null,
      layer: "apis_integrations",
      attrs: { exposed: true },
    },
    evidence: [],
  },
];

describe("Step F3 Run Detail (S6), Confirmation Gate (S7), and Monaco EvidenceViewer", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders S6 RunDetailScreen stages, metrics, coverage report, retry-stage and open gate + axe", async () => {
    const user = userEvent.setup();
    const onOpenGate = vi.fn();
    let runSnapshot = SAMPLE_RUN;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/runs/${RUN_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify(runSnapshot), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}/coverage-report`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COVERAGE), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}/retry-stage`) && method === "POST") {
        runSnapshot = {
          ...runSnapshot,
          stages: runSnapshot.stages.map((s) =>
            s.stage === "gap_fill" ? { ...s, status: "queued" } : s,
          ),
        };
        return Promise.resolve(
          new Response(JSON.stringify(runSnapshot), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <RunDetailScreen
        projectId={PROJECT_ID}
        runId={RUN_ID}
        user={ANALYST_USER}
        onOpenGate={onOpenGate}
        onBackToInputs={vi.fn()}
      />,
    );

    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(await screen.findByText(/38,120 tokens/i)).toBeInTheDocument();
    expect(screen.getByText(/\$0\.41/i)).toBeInTheDocument();
    expect(screen.getByText(/adapter 75\.0%/i)).toBeInTheDocument();
    expect(screen.getByText(/llm_timeout/i)).toBeInTheDocument();

    // Retry failed stage
    await user.click(screen.getByRole("button", { name: /Retry stage gap_fill/i }));
    await waitFor(() => {
      expect(screen.getByText(/queued/i)).toBeInTheDocument();
    });

    // Open gate for result_version_id
    await user.click(screen.getByRole("button", { name: /Open gate/i }));
    expect(onOpenGate).toHaveBeenCalledWith(VERSION_ID);

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("renders S6 error retry, empty stages, cancel action, and viewer read-only banner", async () => {
    const user = userEvent.setup();
    let failFirst = true;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (failFirst) {
        failFirst = false;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "internal_error", message: "Run worker unreachable", details: [] },
            }),
            { status: 500, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}`) && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...SAMPLE_RUN,
              status: "running",
              result_version_id: null,
              stages: [],
              warnings: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}/coverage-report`)) {
        return Promise.resolve(
          new Response("Not Found", { status: 404 }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(
      <RunDetailScreen
        projectId={PROJECT_ID}
        runId={RUN_ID}
        user={VIEWER_USER}
        onOpenGate={vi.fn()}
        onBackToInputs={vi.fn()}
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(/Run worker unreachable/i);
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No pipeline stages recorded yet/i)).toBeInTheDocument();
    expect(screen.getByText(/Analyst role or higher is required/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Cancel run/i })).toBeDisabled();
  });

  it("supports S7 ConfirmationGateScreen keyboard review, Monaco evidence viewer, bulk confirm undo and skip warning", async () => {
    const user = userEvent.setup();
    const onApproved = vi.fn();
    let queueItems: GateItemRecord[] = GATE_ITEMS.map((item) => ({ ...item }));

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/gate`) && method === "GET") {
        const openCount = queueItems.filter((i) => i.state === "open").length;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              is_confirmed: false,
              open_count: openCount,
              total_count: queueItems.length,
              items: queueItems,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/facts`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: GATE_ITEMS.map((g) => g.fact).filter((f) => f !== null),
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes("/api/v1/gate-items/") && url.endsWith("/resolve") && method === "POST") {
        const itemId = url.split("/gate-items/")[1]?.split("/")[0];
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { action: string; value?: unknown };
        queueItems = queueItems.map((it) =>
          it.id === itemId
            ? {
                ...it,
                state: body.action === "confirm" ? "confirmed" : body.action,
                fact: it.fact
                  ? {
                      ...it.fact,
                      source_type: "human",
                      status:
                        body.action === "reject"
                          ? "rejected"
                          : body.action === "unknown"
                            ? "unknown"
                            : "confirmed",
                      locked: true,
                      value: body.value !== undefined ? body.value : it.fact.value,
                    }
                  : null,
              }
            : it,
        );
        const updated = queueItems.find((it) => it.id === itemId);
        return Promise.resolve(
          new Response(JSON.stringify(updated), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/gate/bulk-confirm`) && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { min_confidence?: number; undo_token?: string };
        const secondOrig = GATE_ITEMS[1];
        if (body.undo_token && secondOrig) {
          queueItems = queueItems.map((it, idx) =>
            idx === 1 ? { ...secondOrig } : it,
          );
          return Promise.resolve(
            new Response(
              JSON.stringify({
                version_id: VERSION_ID,
                confirmed_count: 0,
                undone_count: 1,
                undo_token: null,
                expires_at: null,
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            ),
          );
        }
        queueItems = queueItems.map((it) =>
          it.fact && it.fact.confidence >= (body.min_confidence ?? 0.85)
            ? { ...it, state: "confirmed" }
            : it,
        );
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              confirmed_count: 1,
              undone_count: 0,
              undo_token: "undo-abc-123",
              expires_at: "2026-11-28T11:20:00Z",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/gate/approve`) && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { skip: boolean };
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              run_id: RUN_ID,
              is_confirmed: !body.skip,
              unconfirmed_model: body.skip,
              skipped: body.skip,
              dispatched_post_gate: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ConfirmationGateScreen
        projectId={PROJECT_ID}
        versionId={VERSION_ID}
        user={ANALYST_USER}
        onBack={vi.fn()}
        onApproved={onApproved}
      />,
    );

    expect(await screen.findByText(/2 open of 2/i)).toBeInTheDocument();
    // Side-by-side evidence + searched[] list + highlighted range visible
    expect(screen.getByText(/searched: middleware, annotations, service layer/i)).toBeInTheDocument();
    expect(screen.getByTestId("evidence-viewer")).toHaveTextContent(/find_by_id\(account_id\)/i);

    // Keyboard j moves focus/selection to second queue item, k moves back
    const queue = screen.getByRole("region", { name: /Review queue/i });
    const firstQueueBtn = within(queue).getAllByRole("button")[0];
    firstQueueBtn?.focus();
    await user.keyboard("j");
    expect(screen.getByText(/Selected fact: transport\.tls_required/i)).toBeInTheDocument();
    await user.keyboard("k");
    expect(screen.getByText(/Selected fact: authz\.object_level_check/i)).toBeInTheDocument();

    // Confirm active item via button -> open count decrements
    await user.click(screen.getByRole("button", { name: /^Confirm$/i }));
    expect(await screen.findByText(/1 open of 2/i)).toBeInTheDocument();

    // Bulk confirm high confidence -> offers undo token -> click Undo
    await user.click(screen.getByRole("button", { name: /Bulk confirm high confidence/i }));
    expect(await screen.findByText(/0 open of 2/i)).toBeInTheDocument();
    const undoBtn = await screen.findByRole("button", { name: /Undo bulk confirm/i });
    await user.click(undoBtn);
    expect(await screen.findByText(/1 open of 2/i)).toBeInTheDocument();

    // Skip gate requires confirmation dialog warning about "unconfirmed model"
    await user.click(screen.getByRole("button", { name: /Skip gate/i }));
    const skipDialog = screen.getByRole("dialog", { name: /Skip confirmation gate/i });
    expect(skipDialog).toHaveTextContent(/unconfirmed model/i);
    await user.type(within(skipDialog).getByLabelText(/Reason/i), "Time-boxed triage preview");
    await user.click(within(skipDialog).getByRole("button", { name: /Confirm skip gate/i }));

    await waitFor(() => {
      expect(onApproved).toHaveBeenCalledWith(
        expect.objectContaining({ unconfirmed_model: true, skipped: true }),
      );
    });

    const approveCall = fetchMock.mock.calls.find(
      ([req, reqInit]) =>
        requestUrl(req).endsWith(`/api/v1/versions/${VERSION_ID}/gate/approve`) &&
        reqInit?.method === "POST",
    );
    expect(approveCall).toBeDefined();

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("navigates AppShell /projects/:id/runs/:runId -> Open gate -> /projects/:id/gate", async () => {
    const user = userEvent.setup();
    window.history.pushState({}, "", `/projects/${PROJECT_ID}/runs/${RUN_ID}`);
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
      if (url.endsWith(`/api/v1/runs/${RUN_ID}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_RUN), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/runs/${RUN_ID}/coverage-report`)) {
        return Promise.resolve(
          new Response(JSON.stringify(SAMPLE_COVERAGE), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/versions/${VERSION_ID}/gate`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              version_id: VERSION_ID,
              is_confirmed: false,
              open_count: 1,
              total_count: 1,
              items: [GATE_ITEMS[0]],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/versions/${VERSION_ID}/facts`)) {
        const firstGate = GATE_ITEMS[0];
        return Promise.resolve(
          new Response(JSON.stringify({ items: firstGate?.fact ? [firstGate.fact] : [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);
    const openGateBtn = await screen.findByRole("button", { name: /Open gate/i });
    await user.click(openGateBtn);
    await waitFor(() => {
      expect(window.location.pathname).toBe(`/projects/${PROJECT_ID}/gate`);
    });
    expect(await screen.findByText(/1 open of 1/i)).toBeInTheDocument();
  });
});

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../../App";
import type { MeUser } from "../../design/types";
import { NewProjectWizard } from "./NewProjectWizard";
import { ProjectInputsScreen } from "./ProjectInputsScreen";
import { ProjectsListScreen } from "./ProjectsListScreen";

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

const LEAD_USER: MeUser = {
  ...ANALYST_USER,
  role: "security_lead",
  name: "Sam Lead",
};

const VIEWER_USER: MeUser = {
  ...ANALYST_USER,
  role: "viewer",
  name: "Victor Viewer",
};

const BASE_PROJECT = {
  id: "018f0000-0000-7000-8000-000000000101",
  tenant_id: ANALYST_USER.tenant_id,
  kind: "application",
  name: "payments-api",
  purpose: "Process card and ACH settlements",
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
  missing_mandatory: [
    {
      key: "code_source",
      label: "Source repository or zip archive",
      accepted_kinds: ["repo", "zip"],
    },
  ],
  ready_to_run: false,
};

const READY_PROJECT = {
  ...BASE_PROJECT,
  id: "018f0000-0000-7000-8000-000000000102",
  name: "checkout-ui",
  kind: "estate",
  approach: "artifact",
  etag: '"etag-2"',
  missing_mandatory: [],
  ready_to_run: true,
};

const ARCHIVED_PROJECT = {
  ...BASE_PROJECT,
  id: "018f0000-0000-7000-8000-000000000103",
  name: "legacy-soap",
  archived: true,
  etag: '"etag-3"',
};

const SAMPLE_COMPLETENESS_MISSING = {
  project_id: BASE_PROJECT.id,
  approach: "code",
  ready_to_run: false,
  mandatory: [
    {
      key: "code_source",
      label: "Source repository or zip archive",
      accepted_kinds: ["repo", "zip"],
      satisfied: false,
      matched_input_ids: [],
    },
  ],
  recommended: [
    {
      key: "openapi",
      label: "OpenAPI or GraphQL schema",
      accepted_kinds: ["openapi"],
      satisfied: false,
      matched_input_ids: [],
    },
  ],
  missing_mandatory: [
    {
      key: "code_source",
      label: "Source repository or zip archive",
      accepted_kinds: ["repo", "zip"],
    },
  ],
  assessed_layers: 1,
  total_evidence: 1,
  layers: [
    { layer: "business_context", score: 1, evidence_count: 1, assessed: true, status: "assessed" },
    { layer: "design_code", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "data", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "identity_access", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "apis_integrations", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "supply_chain", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "deployment", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "operations", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
    { layer: "ai_components", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
  ],
};

describe("Step F2 Projects list, wizard, inputs and gap questions (S2, S3, S5)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders S2 ProjectsListScreen states, filters, duplicate/archive and passes axe", async () => {
    const user = userEvent.setup();
    let projects = [BASE_PROJECT, READY_PROJECT, ARCHIVED_PROJECT];
    const onOpenProject = vi.fn();
    const onNewProject = vi.fn();

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.includes("/api/v1/projects") && method === "GET") {
        const parsed = new URL(url, "http://localhost");
        const includeArchived = parsed.searchParams.get("include_archived") === "true";
        const visible = includeArchived ? projects : projects.filter((p) => !p.archived);
        return Promise.resolve(
          new Response(
            JSON.stringify({ items: visible, next_cursor: null, total: visible.length }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/api/v1/projects") && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { name: string };
        const copy = {
          ...BASE_PROJECT,
          id: "018f0000-0000-7000-8000-000000000199",
          name: body.name,
        };
        projects = [copy, ...projects];
        return Promise.resolve(
          new Response(JSON.stringify(copy), {
            status: 201,
            headers: { "Content-Type": "application/json", ETag: copy.etag },
          }),
        );
      }
      if (url.includes("/api/v1/projects/") && method === "DELETE") {
        const targetId = url.split("/").pop();
        projects = projects.map((p) => (p.id === targetId ? { ...p, archived: true } : p));
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ProjectsListScreen
        user={LEAD_USER}
        onOpenProject={onOpenProject}
        onNewProject={onNewProject}
      />,
    );

    expect(screen.getByTestId("state-loading")).toBeInTheDocument();
    expect(await screen.findByText("payments-api")).toBeInTheDocument();
    expect(screen.getByText("checkout-ui")).toBeInTheDocument();
    expect(screen.queryByText("legacy-soap")).not.toBeInTheDocument();

    // Filter by kind = estate
    await user.selectOptions(screen.getByLabelText(/Kind/i), "estate");
    expect(screen.queryByText("payments-api")).not.toBeInTheDocument();
    expect(screen.getByText("checkout-ui")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Kind/i), "all");

    // Toggle status to include archived
    await user.selectOptions(screen.getByLabelText(/Status/i), "all");
    expect(await screen.findByText("legacy-soap")).toBeInTheDocument();

    // Saved view preset
    await user.selectOptions(screen.getByLabelText(/Saved view/i), "ready_to_run");
    expect(screen.getByText("checkout-ui")).toBeInTheDocument();
    expect(screen.queryByText("payments-api")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Saved view/i), "default");

    // Duplicate creates copy
    await user.click(screen.getByRole("button", { name: /Duplicate payments-api/i }));
    expect(await screen.findByText(/payments-api \(copy\)/i)).toBeInTheDocument();

    // Archive requires ConfirmDialog with reason
    await user.click(screen.getByRole("button", { name: /Archive checkout-ui/i }));
    const dialog = screen.getByRole("dialog", { name: /Archive project/i });
    const confirmBtn = within(dialog).getByRole("button", { name: /Confirm archive/i });
    expect(confirmBtn).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Reason/i), "Decommissioned gateway");
    await user.click(confirmBtn);
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: /Archive project/i })).not.toBeInTheDocument();
    });

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("renders S2 empty, error with retry, and viewer permission boundary", async () => {
    const user = userEvent.setup();
    let failNext = true;

    vi.spyOn(globalThis, "fetch").mockImplementation(() => {
      if (failNext) {
        failNext = false;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              error: { code: "internal_error", message: "Database timeout", details: [] },
            }),
            { status: 500, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    });

    render(
      <ProjectsListScreen
        user={VIEWER_USER}
        onOpenProject={vi.fn()}
        onNewProject={vi.fn()}
      />,
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(/Database timeout/i);
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    expect(await screen.findByText(/No projects exist in this workspace yet/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Create project/i })).toBeDisabled();
    expect(screen.getByText(/Analyst role or higher is required/i)).toBeInTheDocument();
  });

  it("blocks S3 NewProjectWizard Continue on missing mandatory inputs until satisfied (FR-P-2)", async () => {
    const user = userEvent.setup();
    let projectCreated = false;
    let inputsList: Array<Record<string, unknown>> = [];
    let capturedRepoRef: string | undefined;
    const onComplete = vi.fn();

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/api/v1/projects") && method === "POST") {
        projectCreated = true;
        return Promise.resolve(
          new Response(JSON.stringify(BASE_PROJECT), {
            status: 201,
            headers: { "Content-Type": "application/json", ETag: BASE_PROJECT.etag },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/inputs`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify({ items: inputsList }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/completeness`)) {
        const comp =
          inputsList.length > 0
            ? {
                ...SAMPLE_COMPLETENESS_MISSING,
                ready_to_run: true,
                missing_mandatory: [],
                mandatory: [
                  {
                    ...SAMPLE_COMPLETENESS_MISSING.mandatory[0],
                    satisfied: true,
                    matched_input_ids: ["018f0000-0000-7000-8000-000000000501"],
                  },
                ],
              }
            : SAMPLE_COMPLETENESS_MISSING;
        return Promise.resolve(
          new Response(JSON.stringify(comp), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/inputs`) && method === "POST") {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { ref?: string };
        capturedRepoRef = body.ref;
        const createdInput = {
          id: "018f0000-0000-7000-8000-000000000501",
          project_id: BASE_PROJECT.id,
          kind: "repo",
          approach: "code",
          sha256: "a".repeat(64),
          size_bytes: null,
          storage_uri: "repo://https://github.com/example/payments",
          meta: { url: "https://github.com/example/payments", ref: body.ref ?? "HEAD" },
          created_by: ANALYST_USER.id,
          created_at: "2026-11-28T10:02:00Z",
          deduplicated: false,
        };
        inputsList = [createdInput];
        return Promise.resolve(
          new Response(JSON.stringify(createdInput), {
            status: 201,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}`) && method === "PATCH") {
        return Promise.resolve(
          new Response(JSON.stringify({ ...BASE_PROJECT, ready_to_run: true, missing_mandatory: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: '"etag-updated"' },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/business-rules`) && method === "PUT") {
        return Promise.resolve(
          new Response(JSON.stringify({ rules: ["Never log PANs"], etag: '"etag-br"' }), {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: '"etag-br"' },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <NewProjectWizard user={ANALYST_USER} onCancel={vi.fn()} onCompleted={onComplete} />,
    );

    // Step 1: Basics
    await user.type(screen.getByLabelText(/Project name/i), "payments-api");
    await user.type(screen.getByLabelText(/Business purpose/i), "Card settlement API");
    await user.click(screen.getByRole("button", { name: /^Continue$/i }));

    // Step 2: Approach
    expect(screen.getByRole("heading", { name: /Approach & methodology/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Continue$/i }));
    await waitFor(() => {
      expect(projectCreated).toBe(true);
    });

    // Step 3: Inputs - Continue blocked with missing mandatory banner!
    expect(
      await screen.findByText(/Run blocked until mandatory inputs are provided/i),
    ).toBeInTheDocument();
    const continueBtn = screen.getByRole("button", { name: /^Continue$/i });
    expect(continueBtn).toBeDisabled();

    // Add repo input -> unblocks Continue
    await user.type(screen.getByLabelText(/Repository URL/i), "https://github.com/example/payments");
    await user.click(screen.getByRole("button", { name: /Add repository/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /^Continue$/i })).toBeEnabled();
    });
    expect(capturedRepoRef).toBe("HEAD");
    await user.click(screen.getByRole("button", { name: /^Continue$/i }));

    // Step 4: Context + Business rules
    expect(screen.getByRole("heading", { name: /Environment & business context/i })).toBeInTheDocument();
    await user.type(screen.getByLabelText(/New business invariant/i), "Never log PANs");
    await user.click(screen.getByRole("button", { name: /Add invariant/i }));
    await user.click(screen.getByRole("button", { name: /^Continue$/i }));

    // Step 5: Review
    expect(screen.getByRole("heading", { name: /Review & confirm project/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Finish setup/i }));
    await waitFor(() => {
      expect(onComplete).toHaveBeenCalledWith(BASE_PROJECT.id);
    });

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("supports S5 ProjectInputsScreen input upload, gap question answering, 9-layer completeness and run start", async () => {
    const user = userEvent.setup();
    const onRunStarted = vi.fn();
    let inputsList: Array<Record<string, unknown>> = [];
    let openQuestions = [
      {
        id: "018f0000-0000-7000-8000-000000000601",
        project_id: BASE_PROJECT.id,
        version_id: null,
        question_text: "Does payments-api terminate TLS at the ingress gateway?",
        answer_type: "boolean",
        choices: [],
        maps_to_fact_key: "transport.tls_terminated",
        subject_kind: "node",
        subject_id: null,
        status: "open",
        answer_value: null,
        fact_id: null,
        created_at: "2026-11-28T10:00:00Z",
        answered_at: null,
      },
      {
        id: "018f0000-0000-7000-8000-000000000602",
        project_id: BASE_PROJECT.id,
        version_id: null,
        question_text: "Which identity provider authenticates external callers?",
        answer_type: "choice",
        choices: ["OAuth2 / OIDC", "mTLS", "API Key"],
        maps_to_fact_key: "authn.provider",
        subject_kind: "node",
        subject_id: null,
        status: "open",
        answer_value: null,
        fact_id: null,
        created_at: "2026-11-28T10:00:00Z",
        answered_at: null,
      },
    ];
    let answeredQuestions: Array<Record<string, unknown>> = [];

    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}`) && method === "GET") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...BASE_PROJECT,
              ready_to_run: inputsList.length > 0,
              missing_mandatory: inputsList.length > 0 ? [] : BASE_PROJECT.missing_mandatory,
            }),
            { status: 200, headers: { "Content-Type": "application/json", ETag: BASE_PROJECT.etag } },
          ),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/inputs`) && method === "GET") {
        return Promise.resolve(
          new Response(JSON.stringify({ items: inputsList }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/completeness`)) {
        const ready = inputsList.length > 0;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...SAMPLE_COMPLETENESS_MISSING,
              ready_to_run: ready,
              missing_mandatory: ready ? [] : SAMPLE_COMPLETENESS_MISSING.missing_mandatory,
              assessed_layers: ready ? 3 : 1,
              total_evidence: ready ? 5 : 1,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/projects/${BASE_PROJECT.id}/questions?status=open`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: openQuestions }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes(`/api/v1/projects/${BASE_PROJECT.id}/questions?status=answered`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: answeredQuestions }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/inputs`) && method === "POST") {
        const added = {
          id: "018f0000-0000-7000-8000-000000000701",
          project_id: BASE_PROJECT.id,
          kind: "zip",
          approach: "code",
          sha256: "b".repeat(64),
          size_bytes: 2048,
          storage_uri: "file:///artifacts/payments.zip",
          meta: { filename: "payments.zip" },
          created_by: ANALYST_USER.id,
          created_at: "2026-11-28T10:05:00Z",
          deduplicated: false,
        };
        inputsList = [added];
        return Promise.resolve(
          new Response(JSON.stringify(added), {
            status: 201,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes("/questions/") && url.endsWith("/answer") && method === "POST") {
        const qid = url.split("/questions/")[1]?.split("/")[0];
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { answer: unknown };
        const q = openQuestions.find((item) => item.id === qid);
        const updated = {
          ...q,
          status: "answered",
          answer_value: body.answer,
          fact_id: "018f0000-0000-7000-8000-000000000901",
          answered_at: "2026-11-28T10:06:00Z",
        };
        openQuestions = openQuestions.filter((item) => item.id !== qid);
        answeredQuestions = [updated, ...answeredQuestions];
        return Promise.resolve(
          new Response(JSON.stringify(updated), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${BASE_PROJECT.id}/runs`) && method === "POST") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              run_id: "018f0000-0000-7000-8000-000000000801",
              status_url: "/api/v1/runs/018f0000-0000-7000-8000-000000000801",
              status: "queued",
              approach: "code",
            }),
            { status: 202, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    const { container } = render(
      <ProjectInputsScreen
        projectId={BASE_PROJECT.id}
        user={ANALYST_USER}
        onRunStarted={onRunStarted}
      />,
    );

    expect(await screen.findByText(/1 of 9 layers assessed/i)).toBeInTheDocument();
    expect(screen.getByText(/No inputs uploaded or connected yet/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start run/i })).toBeDisabled();

    // Switch input kind to zip and upload file
    await user.selectOptions(screen.getByLabelText(/Add input type/i), "zip");
    const fileInput = screen.getByLabelText(/Select archive file/i);
    const zipFile = new File(["PK\x03\x04demo"], "payments.zip", { type: "application/zip" });
    await user.upload(fileInput, zipFile);
    await user.click(screen.getByRole("button", { name: /Upload input/i }));

    expect(await screen.findByText(/payments\.zip/i)).toBeInTheDocument();
    expect(await screen.findByText(/3 of 9 layers assessed/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Start run/i })).toBeEnabled();

    // Answer boolean gap question -> becomes locked human-sourced answer
    const q1Card = screen
      .getByText(/Does payments-api terminate TLS at the ingress gateway\?/i)
      .closest("article");
    expect(q1Card).not.toBeNull();
    if (q1Card) {
      await user.click(within(q1Card).getByRole("radio", { name: /^Yes$/i }));
      await user.click(within(q1Card).getByRole("button", { name: /Save answer/i }));
    }
    expect(await screen.findByLabelText(/Human, high confidence/i)).toBeInTheDocument();
    expect(screen.getByText(/Locked: true/i)).toBeInTheDocument();

    // Start run
    await user.click(screen.getByRole("button", { name: /Start run/i }));
    await waitFor(() => {
      expect(onRunStarted).toHaveBeenCalledWith("018f0000-0000-7000-8000-000000000801");
    });

    const runCall = fetchMock.mock.calls.find(
      ([req, reqInit]) =>
        requestUrl(req).endsWith(`/api/v1/projects/${BASE_PROJECT.id}/runs`) &&
        reqInit?.method === "POST",
    );
    expect(new Headers(runCall?.[1]?.headers).get("Idempotency-Key")).toBeTruthy();

    const axeResults = await axe.run(container, {
      rules: { "color-contrast": { enabled: false } },
    });
    expect(axeResults.violations).toEqual([]);
  });

  it("navigates authenticated AppShell routes /projects -> /projects/new -> /projects/:id/inputs", async () => {
    const user = userEvent.setup();
    window.history.pushState({}, "", "/projects");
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
      if (url.endsWith(`/api/v1/projects/${READY_PROJECT.id}`)) {
        return Promise.resolve(
          new Response(JSON.stringify(READY_PROJECT), {
            status: 200,
            headers: { "Content-Type": "application/json", ETag: READY_PROJECT.etag },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${READY_PROJECT.id}/inputs`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.endsWith(`/api/v1/projects/${READY_PROJECT.id}/completeness`)) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              ...SAMPLE_COMPLETENESS_MISSING,
              project_id: READY_PROJECT.id,
              ready_to_run: true,
              missing_mandatory: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes(`/api/v1/projects/${READY_PROJECT.id}/questions`)) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/v1/projects")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: [READY_PROJECT], next_cursor: null, total: 1 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    });

    render(<App />);
    const openBtn = await screen.findByRole("button", { name: /Open checkout-ui/i });
    await user.click(openBtn);
    expect(window.location.pathname).toBe(`/projects/${READY_PROJECT.id}/inputs`);
    expect(await screen.findByText(/Inputs & context · checkout-ui/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Projects$/i }));
    expect(window.location.pathname).toBe("/projects");
    await user.click(await screen.findByRole("button", { name: /New project/i }));
    expect(window.location.pathname).toBe("/projects/new");
    expect(screen.getByRole("heading", { name: /New threat model project/i })).toBeInTheDocument();
  });
});

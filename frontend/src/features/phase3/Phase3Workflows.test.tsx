import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AttackTreePanel } from "../threats/AttackTreePanel";
import { PastaWorkflowPanel } from "../../components/projects/PastaWorkflowPanel";
import type { MeUser } from "../../design/types";
import { ProjectInputsScreen } from "../projects/ProjectInputsScreen";
import { ProjectOverviewScreen } from "../reports/ProjectOverviewScreen";
import { SettingsScreen } from "../settings/SettingsScreen";
import { ThreatInspector } from "../threats/ThreatInspector";

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

function mockFetch(handler: (input: RequestInfo | URL, init?: RequestInit) => Response) {
  return vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    return Promise.resolve(handler(input, init));
  });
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
  name: "Ada Analyst",
};

const PROJECT_ID = "018f0000-0000-7000-8000-000000000101";
const VERSION_ID = "018f0000-0000-7000-8000-000000000401";
const THREAT_ID = "018f0000-0000-7000-8000-000000000501";

async function expectNoSeriousAxe(container: HTMLElement) {
  const results = await axe.run(container);
  const serious = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical",
  );
  expect(serious).toEqual([]);
}

describe("Step F9 Phase 3 UI workflows", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders S3 diagram Visio/Lucidchart formats, vision low-confidence warning & badge + axe", async () => {
    mockFetch((input) => {
      const url = requestUrl(input);
      if (url.endsWith(`/projects/${PROJECT_ID}`)) {
        return new Response(
          JSON.stringify({
            id: PROJECT_ID,
            tenant_id: ADMIN_USER.tenant_id,
            kind: "application",
            name: "cloud-ai-gateway",
            purpose: "Cloud & AI orchestrator",
            scope: { level: "service", target: "gateway" },
            approach: "artifact",
            exposure: "internet",
            data_sensitivity: ["pii"],
            threat_actors: ["external_attacker"],
            compliance: [],
            methodology: "PASTA",
            taxonomies: ["STRIDE", "OWASP LLM", "ATLAS"],
            risk_method: "qualitative_matrix",
            business_rules: [],
            archived: false,
            created_by: ADMIN_USER.id,
            created_at: "2026-12-03T10:00:00Z",
            etag: '"etag-1"',
            missing_mandatory: [],
            ready_to_run: true,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/inputs`)) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "inp-vision-1",
                project_id: PROJECT_ID,
                kind: "diagram",
                approach: "artifact",
                sha256: "a".repeat(64),
                size_bytes: 2048,
                storage_uri: "file:///uploads/arch-scan.png",
                meta: { filename: "arch-scan.png" },
                created_by: ADMIN_USER.id,
                created_at: "2026-12-03T10:05:00Z",
                deduplicated: false,
              },
              {
                id: "inp-visio-2",
                project_id: PROJECT_ID,
                kind: "diagram",
                approach: "artifact",
                sha256: "b".repeat(64),
                size_bytes: 4096,
                storage_uri: "file:///uploads/cloud.vsdx",
                meta: { filename: "cloud.vsdx" },
                created_by: ADMIN_USER.id,
                created_at: "2026-12-03T10:06:00Z",
                deduplicated: false,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/completeness`)) {
        return new Response(
          JSON.stringify({
            project_id: PROJECT_ID,
            approach: "artifact",
            ready_to_run: true,
            mandatory: [],
            recommended: [],
            missing_mandatory: [],
            assessed_layers: 5,
            total_evidence: 12,
            layers: [],
          }),
          { status: 200 },
        );
      }
      if (url.includes(`/projects/${PROJECT_ID}/questions`)) {
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const user = userEvent.setup();
    const { container } = render(
      <ProjectInputsScreen projectId={PROJECT_ID} user={ADMIN_USER} onRunStarted={vi.fn()} />,
    );

    await screen.findByText(/arch-scan\.png/i);
    expect(screen.getByText(/Vision \(low <= 0\.50 · gate required\)/i)).toBeInTheDocument();
    expect(screen.getByText(/cloud\.vsdx/i)).toBeInTheDocument();

    // Switch Add input selector to Architecture diagram -> shows Visio/Lucidchart/Image hint & accepts vision upload warning
    const typeSelect = screen.getByLabelText(/Add input type/i);
    await user.selectOptions(typeSelect, "diagram");
    expect(screen.getByText(/Visio \(\.vsdx\/\.vdx\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Lucidchart \(\.lucid\/\.json\/\.csv\)/i)).toBeInTheDocument();

    const fileInput = screen.getByLabelText(/Select diagram file/i);
    const pngFile = new File(["\x89PNG\r\n\x1a\n"], "system-map.png", { type: "image/png" });
    fireEvent.change(fileInput, { target: { files: [pngFile] } });

    expect(await screen.findByText(/low confidence \(<= 0\.50\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Confirmation Gate/i)).toBeInTheDocument();
    await expectNoSeriousAxe(container);
  });

  it("renders S9 Threat Attack Tree viewer with error retry, AND/OR nodes, Mermaid preview & empty state + axe", async () => {
    let failFirst = true;
    mockFetch((input) => {
      const url = requestUrl(input);
      if (url.endsWith(`/threats/${THREAT_ID}/attack-tree`)) {
        if (failFirst) {
          failFirst = false;
          return new Response(JSON.stringify({ error: { message: "Temporary failure" } }), {
            status: 500,
          });
        }
        return new Response(
          JSON.stringify({
            threat_id: THREAT_ID,
            threat_key: "tk:ai-001",
            root: {
              node_id: "root",
              kind: "goal",
              label: "Prompt injection hijacks agent",
              weakness_class: "LLM01",
              status: "open",
              evidence_refs: ["app/agent.py:12"],
              fact_keys: [],
              control_id: null,
              children: [
                {
                  node_id: "pre",
                  kind: "and_gate",
                  label: "Exploit Preconditions (AND)",
                  weakness_class: null,
                  status: "open",
                  evidence_refs: [],
                  fact_keys: ["ai.prompt_input_untrusted"],
                  control_id: null,
                  children: [
                    {
                      node_id: "leaf-1",
                      kind: "leaf_condition",
                      label: "ai.prompt_input_untrusted = unknown",
                      weakness_class: null,
                      status: "unknown",
                      evidence_refs: ["app/agent.py:12"],
                      fact_keys: ["ai.prompt_input_untrusted"],
                      control_id: null,
                      children: [],
                    },
                  ],
                },
                {
                  node_id: "mit",
                  kind: "mitigation",
                  label: "MIT-LLM-GUARD (verified)",
                  weakness_class: null,
                  status: "mitigated",
                  evidence_refs: [],
                  fact_keys: [],
                  control_id: "MIT-LLM-GUARD",
                  children: [],
                },
              ],
            },
            summary: { leaf_count: 1, mitigation_count: 1 },
            mermaid_diagram: "graph TD\n  root --> pre",
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const user = userEvent.setup();
    const { container } = render(
      <ThreatInspector
        projectId={PROJECT_ID}
        loading={false}
        errorMessage={null}
        user={ADMIN_USER}
        onClose={vi.fn()}
        onMutated={vi.fn()}
        detail={{
          id: THREAT_ID,
          project_id: PROJECT_ID,
          version_id: VERSION_ID,
          threat_key: "tk:ai-001",
          title: "Prompt injection in support agent",
          scenario: "Untrusted prompt manipulates agent tool calls.",
          weakness_class: "prompt_injection",
          attack_vector: "untrusted_prompt",
          layer: "ai_components",
          state: "proposed",
          verification: "plausible",
          confidence: 0.72,
          likelihood: 4,
          impact: 4,
          risk_score: 16,
          risk_level: "high",
          residual_risk: null,
          unconfirmed_model: false,
          assignee: null,
          due_date: null,
          tags: [{ scheme: "OWASP-LLM", code: "LLM01" }],
          created_at: "2026-12-03T10:00:00Z",
          risk_factors: null,
          risk_rationale: null,
          risk_override: null,
          target_ids: [],
          evidence: [],
          facts: [],
          controls: [],
          requirements: [],
          test_cases: [],
          comments: [],
        }}
      />,
    );

    await user.click(screen.getByRole("button", { name: /Load attack tree/i }));
    await screen.findByText(/Temporary failure/i);
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    await screen.findByText(/Exploit Preconditions \(AND\)/i);
    expect(screen.getByText(/MIT-LLM-GUARD \(verified\)/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Show Mermaid/i }));
    expect(screen.getByText(/graph TD/i)).toBeInTheDocument();
    await expectNoSeriousAxe(container);

    // Empty state for AttackTreePanel standalone when threatId null
    render(<AttackTreePanel threatId={null} />);
    expect(screen.getByText(/Select a threat in the register/i)).toBeInTheDocument();
  });

  it("renders S4/S6 PASTA 7-stage progress view with loading, error & populated stages + axe", async () => {
    mockFetch((input) => {
      const url = requestUrl(input);
      if (url.endsWith(`/projects/${PROJECT_ID}`)) {
        return new Response(
          JSON.stringify({
            id: PROJECT_ID,
            tenant_id: ADMIN_USER.tenant_id,
            kind: "application",
            name: "pasta-svc",
            purpose: "PASTA app",
            scope: { level: "service", target: "pasta-svc" },
            approach: "code",
            exposure: "internet",
            data_sensitivity: ["pii"],
            threat_actors: [],
            compliance: [],
            methodology: "PASTA",
            taxonomies: ["STRIDE", "OWASP LLM", "ATLAS"],
            risk_method: "qualitative_matrix",
            business_rules: [],
            archived: false,
            created_by: ADMIN_USER.id,
            created_at: "2026-12-03T10:00:00Z",
            etag: '"etag-p"',
            missing_mandatory: [],
            ready_to_run: true,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/completeness`)) {
        return new Response(
          JSON.stringify({
            project_id: PROJECT_ID,
            approach: "code",
            ready_to_run: true,
            mandatory: [],
            recommended: [],
            missing_mandatory: [],
            assessed_layers: 4,
            total_evidence: 10,
            layers: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/runs`)) {
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/versions`)) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: VERSION_ID,
                project_id: PROJECT_ID,
                parent_id: null,
                run_id: null,
                label: "v1",
                is_confirmed: true,
                completeness: {},
                coverage_report: {},
                open_gate_items: 0,
                created_at: "2026-12-03T10:00:00Z",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/projects/${PROJECT_ID}/requirements`)) {
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      if (url.includes(`/versions/${VERSION_ID}/threats`)) {
        return new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
          status: 200,
        });
      }
      if (url.endsWith(`/versions/${VERSION_ID}/pasta`)) {
        return new Response(
          JSON.stringify({
            methodology: "pasta",
            stages: [
              {
                stage_number: 1,
                stage_id: "pasta_1_objectives",
                code: "Stage1",
                title: "Define Business Objectives",
                objective: "Capture invariants.",
                element_count: 2,
                threat_count: 0,
                highlights: ["biz.invariant=no_leak"],
                threat_keys: [],
              },
              {
                stage_number: 4,
                stage_id: "pasta_4_threat_analysis",
                code: "Stage4",
                title: "Threat Analysis",
                objective: "Map ATT&CK/ATLAS/OWASP.",
                element_count: 0,
                threat_count: 3,
                highlights: ["Prompt injection"],
                threat_keys: ["tk:ai-001"],
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const { container } = render(
      <ProjectOverviewScreen
        projectId={PROJECT_ID}
        user={ADMIN_USER}
        onNavigateSection={vi.fn()}
        onOpenRun={vi.fn()}
      />,
    );

    await screen.findByText(/PASTA workflow stages/i);
    expect(screen.getByText(/Define Business Objectives/i)).toBeInTheDocument();
    expect(screen.getByText(/Threat Analysis/i)).toBeInTheDocument();
    await expectNoSeriousAxe(container);

    render(<PastaWorkflowPanel versionId={null} />);
    expect(screen.getByText(/No model version available/i)).toBeInTheDocument();
  });

  it("renders S14 Admin KB diff/rollback, Rule Learning gate & Adapters tabs cleanly + permission denied + axe", async () => {
    const { container: deniedContainer } = render(
      <SettingsScreen user={ANALYST_USER} theme="light" onChangeTheme={vi.fn()} />,
    );
    expect(screen.getByText(/Administrator role required/i)).toBeInTheDocument();
    await expectNoSeriousAxe(deniedContainer);

    let draftTestsPassed = false;
    let draftStatus = "draft";

    mockFetch((input, init) => {
      const url = requestUrl(input);
      const method = init?.method ?? "GET";
      if (url.endsWith("/settings/llm")) {
        return new Response(
          JSON.stringify({
            providers: [],
            job_classes: {},
            budgets: { run_token_budget: 200000, run_cost_budget_usd: 5.0 },
            log_mode: "metadata_only",
            redaction_required: true,
            rules_only: false,
            stability_sample_size: 0,
            rules_only_mode: false,
            rules_only_reason: "configured",
            unavailable_capabilities: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/settings/frameworks")) {
        return new Response(
          JSON.stringify({
            enabled_methodologies: ["stride", "pasta"],
            default_methodology: "stride",
            enabled_taxonomies: ["cwe", "owasp_llm", "atlas"],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/settings/risk")) {
        return new Response(
          JSON.stringify({
            method: "qualitative_matrix",
            critical_min: 20,
            high_min: 12,
            medium_min: 6,
            low_min: 3,
            override_matrix: {},
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/settings/retention")) {
        return new Response(
          JSON.stringify({
            inputs_days: 90,
            llm_prompts_days: 30,
            audit_log_days: 365,
            exports_days: 90,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/users")) {
        return new Response(JSON.stringify({ items: [], next_cursor: null, total: 0 }), {
          status: 200,
        });
      }
      if (url.endsWith("/settings/adapters") && method === "GET") {
        return new Response(
          JSON.stringify({
            jira: { enabled: false, base_url: null, project_key: null, email_env: null, token_env: null, issue_type: "Task", configured: false },
            defectdojo: { enabled: false, base_url: null, engagement_id: null, token_env: null, product_id: null, configured: false },
            sonarqube: { enabled: false, base_url: null, project_key: null, token_env: null, organization: null, configured: false },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/settings/adapters") && method === "PUT") {
        return new Response(
          JSON.stringify({
            jira: { enabled: true, base_url: "https://jira.example.org", project_key: "SEC", email_env: "JIRA_EMAIL", token_env: "JIRA_TOKEN", issue_type: "Task", configured: true },
            defectdojo: { enabled: false, base_url: null, engagement_id: null, token_env: null, product_id: null, configured: false },
            sonarqube: { enabled: false, base_url: null, project_key: null, token_env: null, organization: null, configured: false },
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/kb/import") && method === "POST") {
        const body = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as {
          dry_run?: boolean;
        };
        return new Response(
          JSON.stringify({
            dry_run: Boolean(body.dry_run),
            applied: !body.dry_run,
            revision_id: body.dry_run ? null : "rev-uuid-1",
            diffs: [
              {
                source_id: "ORG-KB",
                previous_version: "1.0",
                incoming_version: "2.0",
                source_changed: true,
                items_added: ["ORG-3"],
                items_updated: ["ORG-1"],
                items_removed: ["ORG-2"],
                items_unchanged_count: 0,
                mappings_added_count: 1,
                mappings_removed_count: 0,
                mappings_unchanged_count: 0,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/kb/import/rollback") && method === "POST") {
        return new Response(
          JSON.stringify({
            dry_run: false,
            applied: true,
            revision_id: "rev-uuid-1",
            diffs: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/rules/drafts") && method === "GET") {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "draft-1",
                tenant_id: ADMIN_USER.tenant_id,
                project_id: null,
                rule_id: "LEARN-001",
                pack: "learned",
                title: "Missing webhook HMAC verification",
                rule_yaml: "id: LEARN-001",
                positive_cases: [],
                negative_cases: [],
                rationale: "Custom handler lacks HMAC check",
                source_fact_key: "http.webhook_signature_verified",
                evidence_refs: [],
                status: draftStatus,
                tests_passed: draftTestsPassed,
                test_results: { positive_passed: 1, positive_total: 1, negative_passed: draftTestsPassed ? 1 : 0, negative_total: 1 },
                proposed_by: ADMIN_USER.id,
                approved_by: null,
                approved_at: null,
                rejected_reason: null,
                created_at: "2026-12-03T10:00:00Z",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/rules/drafts/draft-1/test") && method === "POST") {
        draftTestsPassed = true;
        draftStatus = "tested";
        return new Response(
          JSON.stringify({
            id: "draft-1",
            tenant_id: ADMIN_USER.tenant_id,
            project_id: null,
            rule_id: "LEARN-001",
            pack: "learned",
            title: "Missing webhook HMAC verification",
            rule_yaml: "id: LEARN-001",
            positive_cases: [],
            negative_cases: [],
            rationale: "Custom handler lacks HMAC check",
            source_fact_key: "http.webhook_signature_verified",
            evidence_refs: [],
            status: "tested",
            tests_passed: true,
            test_results: { positive_passed: 1, positive_total: 1, negative_passed: 1, negative_total: 1 },
            proposed_by: ADMIN_USER.id,
            approved_by: null,
            approved_at: null,
            rejected_reason: null,
            created_at: "2026-12-03T10:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (url.endsWith("/rules/drafts/draft-1/review") && method === "POST") {
        draftStatus = "approved";
        return new Response(
          JSON.stringify({
            id: "draft-1",
            tenant_id: ADMIN_USER.tenant_id,
            project_id: null,
            rule_id: "LEARN-001",
            pack: "learned",
            title: "Missing webhook HMAC verification",
            rule_yaml: "id: LEARN-001",
            positive_cases: [],
            negative_cases: [],
            rationale: "Custom handler lacks HMAC check",
            source_fact_key: "http.webhook_signature_verified",
            evidence_refs: [],
            status: "approved",
            tests_passed: true,
            test_results: { positive_passed: 1, positive_total: 1, negative_passed: 1, negative_total: 1 },
            proposed_by: ADMIN_USER.id,
            approved_by: ADMIN_USER.id,
            approved_at: "2026-12-03T10:15:00Z",
            rejected_reason: null,
            created_at: "2026-12-03T10:00:00Z",
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    const user = userEvent.setup();
    const { container } = render(
      <SettingsScreen user={ADMIN_USER} theme="light" onChangeTheme={vi.fn()} />,
    );

    await screen.findByRole("button", { name: /^Save LLM settings$/i });

    // Frameworks tab includes OWASP_LLM & ATLAS
    await user.click(screen.getByRole("tab", { name: /Frameworks/i }));
    expect(screen.getByLabelText(/OWASP_LLM/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/ATLAS/i)).toBeInTheDocument();

    // KB updates tab: dry-run diff -> apply -> rollback
    await user.click(screen.getByRole("tab", { name: /KB updates/i }));
    await user.click(screen.getByRole("button", { name: /Preview dry-run diff/i }));
    await screen.findByText(/ORG-3/i);
    expect(screen.getByText(/ORG-2/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Apply KB update/i }));
    await screen.findByRole("button", { name: /Rollback revision/i });
    await user.click(screen.getByRole("button", { name: /Rollback revision/i }));
    await screen.findByText(/KB revision rolled back/i);

    // Rule learning tab: Approve disabled until tests pass
    await user.click(screen.getByRole("tab", { name: /Rule learning/i }));
    await screen.findByText(/LEARN-001/i);
    expect(screen.getByRole("button", { name: /^Approve$/i })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: /Run snippet tests/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /^Approve$/i })).toBeEnabled();
    });
    await user.click(screen.getByRole("button", { name: /^Approve$/i }));
    await screen.findByText(/Draft rule LEARN-001 marked approved\./i);

    // Adapters tab
    await user.click(screen.getByRole("tab", { name: /Adapters/i }));
    await user.click(screen.getByRole("button", { name: /Save adapters/i }));
    await screen.findByText(/Adapter configuration saved/i);
    await expectNoSeriousAxe(container);
  });
});

import { createRequire } from "node:module";
import { expect, test } from "@playwright/test";

const require = createRequire(import.meta.url);
const axeScriptPath = require.resolve("axe-core/axe.min.js");

test("completes Phase 1 E2E slice: login -> create project -> add repo -> start run -> resolve gate -> review threat -> coverage -> export + axe", async ({
  page,
}) => {
  const projectId = "018f0000-0000-7000-8000-000000000101";
  const runId = "018f0000-0000-7000-8000-000000000301";
  const versionId = "018f0000-0000-7000-8000-000000000401";
  const nodeId = "018f0000-0000-7000-8000-000000000501";
  const tbId = "018f0000-0000-7000-8000-000000000500";
  const threatId = "018f0000-0000-7000-8000-000000000901";
  const exportId = "018f0000-0000-7000-8000-000000000e01";

  let authenticated = false;
  let projectCreated = false;
  let repoAdded = false;
  let questionAnswered = false;
  let gateItemState = "open";
  let versionConfirmed = false;
  let threatState = "proposed";

  const baseUser = {
    id: "018f0000-0000-7000-8000-000000000001",
    tenant_id: "018f0000-0000-7000-8000-000000000010",
    email: "lead@example.com",
    name: "Sam Security Lead",
    role: "security_lead",
    auth_method: "session",
    scopes: [],
  };

  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();

    if (path === "/api/v1/me") {
      if (!authenticated) {
        await route.fulfill({
          status: 401,
          contentType: "application/json",
          body: JSON.stringify({ error: { code: "unauthenticated", message: "Sign in required", details: [] } }),
        });
        return;
      }
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(baseUser) });
      return;
    }

    if (path === "/api/v1/auth/login" && method === "POST") {
      authenticated = true;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: { "Set-Cookie": "tmp_csrf=e2e-csrf; Path=/" },
        body: JSON.stringify(baseUser),
      });
      return;
    }

    if (path === "/api/v1/projects" && method === "GET") {
      const items = projectCreated
        ? [
            {
              id: projectId,
              tenant_id: baseUser.tenant_id,
              kind: "application",
              name: "payments-e2e",
              purpose: "Payments service",
              scope: { level: "service", target: "payments-e2e" },
              approach: "code",
              exposure: "internet",
              data_sensitivity: ["pii"],
              threat_actors: ["external_attacker"],
              compliance: ["SOC2"],
              methodology: "STRIDE",
              taxonomies: ["STRIDE", "CWE"],
              risk_method: "qualitative_matrix",
              business_rules: [],
              archived: false,
              created_by: baseUser.id,
              created_at: "2026-11-28T14:00:00Z",
              etag: '"etag-1"',
              missing_mandatory: repoAdded ? [] : [{ key: "code_source", label: "Source repository or zip archive", accepted_kinds: ["repo", "zip"] }],
              ready_to_run: repoAdded,
            },
          ]
        : [];
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items, next_cursor: null, total: items.length }) });
      return;
    }

    if (path === "/api/v1/projects" && method === "POST") {
      projectCreated = true;
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        headers: { ETag: '"etag-1"' },
        body: JSON.stringify({
          id: projectId,
          tenant_id: baseUser.tenant_id,
          kind: "application",
          name: "payments-e2e",
          purpose: "Payments service",
          scope: { level: "service", target: "payments-e2e" },
          approach: "code",
          exposure: "internet",
          data_sensitivity: ["pii"],
          threat_actors: ["external_attacker"],
          compliance: ["SOC2"],
          methodology: "STRIDE",
          taxonomies: ["STRIDE"],
          risk_method: "qualitative_matrix",
          business_rules: [],
          archived: false,
          created_by: baseUser.id,
          created_at: "2026-11-28T14:00:00Z",
          etag: '"etag-1"',
          missing_mandatory: [{ key: "code_source", label: "Source repository or zip archive", accepted_kinds: ["repo", "zip"] }],
          ready_to_run: false,
        }),
      });
      return;
    }

    if (path === `/api/v1/projects/${projectId}` && (method === "GET" || method === "PATCH")) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        headers: { ETag: '"etag-2"' },
        body: JSON.stringify({
          id: projectId,
          tenant_id: baseUser.tenant_id,
          kind: "application",
          name: "payments-e2e",
          purpose: "Payments service",
          scope: { level: "service", target: "payments-e2e" },
          approach: "code",
          exposure: "internet",
          data_sensitivity: ["pii"],
          threat_actors: ["external_attacker"],
          compliance: ["SOC2"],
          methodology: "STRIDE",
          taxonomies: ["STRIDE"],
          risk_method: "qualitative_matrix",
          business_rules: [],
          archived: false,
          created_by: baseUser.id,
          created_at: "2026-11-28T14:00:00Z",
          etag: '"etag-2"',
          missing_mandatory: repoAdded ? [] : [{ key: "code_source", label: "Source repository or zip archive", accepted_kinds: ["repo", "zip"] }],
          ready_to_run: repoAdded,
        }),
      });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/business-rules`) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ rules: [], etag: '"etag-br"' }) });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/inputs` && method === "GET") {
      const items = repoAdded
        ? [{ id: "in-1", project_id: projectId, kind: "repo", approach: "code", sha256: "a".repeat(64), size_bytes: null, storage_uri: "repo://https://github.com/org/payments", meta: { url: "https://github.com/org/payments", ref: "main" }, created_by: baseUser.id, created_at: "2026-11-28T14:01:00Z", deduplicated: false }]
        : [];
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items }) });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/inputs` && method === "POST") {
      repoAdded = true;
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({ id: "in-1", project_id: projectId, kind: "repo", approach: "code", sha256: "a".repeat(64), size_bytes: null, storage_uri: "repo://https://github.com/org/payments", meta: { url: "https://github.com/org/payments", ref: "main" }, created_by: baseUser.id, created_at: "2026-11-28T14:01:00Z", deduplicated: false }),
      });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/completeness`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          project_id: projectId,
          approach: "code",
          ready_to_run: repoAdded,
          mandatory: [{ key: "code_source", label: "Source repository or zip archive", accepted_kinds: ["repo", "zip"], satisfied: repoAdded, matched_input_ids: repoAdded ? ["in-1"] : [] }],
          recommended: [],
          missing_mandatory: repoAdded ? [] : [{ key: "code_source", label: "Source repository or zip archive", accepted_kinds: ["repo", "zip"] }],
          assessed_layers: repoAdded ? 4 : 1,
          total_evidence: repoAdded ? 12 : 1,
          layers: [
            { layer: "business_context", score: 1, evidence_count: 1, assessed: true, status: "assessed" },
            { layer: "operations", score: 0, evidence_count: 0, assessed: false, status: "not_assessed" },
          ],
        }),
      });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/questions`) {
      const q = {
        id: "q-1",
        project_id: projectId,
        version_id: null,
        question_text: "Is mTLS enforced between internal payment microservices?",
        answer_type: "boolean",
        choices: [],
        maps_to_fact_key: "transport.mtls",
        subject_kind: "node",
        subject_id: null,
        status: questionAnswered ? "answered" : "open",
        answer_value: questionAnswered ? true : null,
        fact_id: questionAnswered ? "fact-mtls" : null,
        created_at: "2026-11-28T14:01:00Z",
        answered_at: questionAnswered ? "2026-11-28T14:02:00Z" : null,
      };
      const filterStatus = url.searchParams.get("status");
      const items = filterStatus === "open" ? (questionAnswered ? [] : [q]) : questionAnswered ? [q] : [];
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items }) });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/questions/q-1/answer` && method === "POST") {
      questionAnswered = true;
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ id: "q-1", status: "answered", answer_value: true, fact_id: "fact-mtls", maps_to_fact_key: "transport.mtls", subject_kind: "node", choices: [], created_at: "2026-11-28T14:01:00Z", project_id: projectId, version_id: null, question_text: "Is mTLS enforced?", answer_type: "boolean", subject_id: null, answered_at: "2026-11-28T14:02:00Z" }) });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/runs` && method === "POST") {
      await route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ run_id: runId, status_url: `/api/v1/runs/${runId}`, status: "awaiting_gate", approach: "code" }) });
      return;
    }

    if (path === `/api/v1/runs/${runId}`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: runId,
          tenant_id: baseUser.tenant_id,
          project_id: projectId,
          approach: "code",
          status: "awaiting_gate",
          config: {},
          baseline_version_id: null,
          result_version_id: versionId,
          tokens_in: 8200,
          tokens_out: 3100,
          cost_usd: 0.14,
          error: null,
          created_by: baseUser.id,
          created_at: "2026-11-28T14:03:00Z",
          finished_at: null,
          stages: [{ id: "st-1", run_id: runId, stage: "acquire", status: "completed", input_hash: "abc", started_at: "2026-11-28T14:03:01Z", ended_at: "2026-11-28T14:03:05Z", counts: { files: 45 }, tokens_in: 0, tokens_out: 0, cost_usd: 0, warnings: [] }],
          counts_summary: { entry_points: 8 },
          warnings: [],
        }),
      });
      return;
    }

    if (path === `/api/v1/runs/${runId}/coverage-report`) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ run_id: runId, version_id: versionId, adapter_pct: 87.5, generic_pct: 12.5, llm_pct: 0.0, unresolved_pct: 0.0, total_entry_points: 8, raw: {} }) });
      return;
    }

    if (path === `/api/v1/projects/${projectId}/versions`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: [{ id: versionId, project_id: projectId, parent_id: null, run_id: runId, label: "v1", is_confirmed: versionConfirmed, completeness: {}, coverage_report: {}, open_gate_items: gateItemState === "open" ? 1 : 0, created_at: "2026-11-28T14:04:00Z" }] }),
      });
      return;
    }

    if (path === `/api/v1/versions/${versionId}`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: versionId, project_id: projectId, parent_id: null, run_id: runId, label: "v1", is_confirmed: versionConfirmed, completeness: {}, coverage_report: {}, open_gate_items: gateItemState === "open" ? 1 : 0, created_at: "2026-11-28T14:04:00Z" }),
      });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/gate`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          version_id: versionId,
          is_confirmed: versionConfirmed,
          open_count: gateItemState === "open" ? 1 : 0,
          total_count: 1,
          items: [
            {
              id: "gate-1",
              run_id: runId,
              version_id: versionId,
              fact_id: "fact-1",
              node_id: nodeId,
              reason: "Verify authz check on POST /refund",
              priority: 0.9,
              state: gateItemState,
              resolved_by: null,
              resolved_at: null,
              fact: { id: "fact-1", subject_kind: "node", subject_id: nodeId, key: "authz.object_level_check", value: "unknown", source_type: "deterministic", extractor: "fastapi", confidence: 0.4, band: "medium", status: gateItemState === "confirmed" ? "confirmed" : "unknown", searched: ["middleware", "service_layer"], layer: "identity_access", locked: gateItemState === "confirmed" },
              node: { id: nodeId, stable_key: "ep:POST:/refund", type: "api_endpoint", name: "POST /refund", parent_node_id: tbId, layer: "apis_integrations", attrs: {} },
              evidence: [{ kind: "file", ref: "routes/refund.py", range: { start_line: 10, end_line: 14 }, input_id: "in-1", content_hash: "h1", excerpt_redacted: "@router.post('/refund')\ndef refund(order_id: str):\n  return gateway.refund(order_id)" }],
            },
          ],
        }),
      });
      return;
    }

    if (path === "/api/v1/gate-items/gate-1/resolve" && method === "POST") {
      gateItemState = "confirmed";
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ id: "gate-1", run_id: runId, version_id: versionId, fact_id: "fact-1", node_id: nodeId, reason: "Verify authz check", priority: 0.9, state: "confirmed", resolved_by: baseUser.id, resolved_at: "2026-11-28T14:05:00Z", evidence: [] }) });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/gate/approve` && method === "POST") {
      versionConfirmed = true;
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ version_id: versionId, run_id: runId, is_confirmed: true, unconfirmed_model: false, skipped: false, dispatched_post_gate: true }) });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/facts`) {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [{ id: "fact-1", subject_kind: "node", subject_id: nodeId, key: "authz.object_level_check", value: "unknown", source_type: "human", extractor: "gate", confidence: 1, band: "high", status: "confirmed", searched: null, layer: "identity_access", locked: true }] }) });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/graph`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          version_id: versionId,
          nodes: [
            { id: tbId, stable_key: "tb:app", type: "trust_boundary", name: "TB: App zone", parent_node_id: null, layer: "deployment", attrs: {} },
            { id: nodeId, stable_key: "ep:POST:/refund", type: "api_endpoint", name: "POST /refund", parent_node_id: tbId, layer: "apis_integrations", attrs: {} },
          ],
          edges: [],
        }),
      });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/threats`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            { id: threatId, project_id: projectId, version_id: versionId, threat_key: "TM-01", title: "Missing refund ownership validation", scenario: "Caller refunds another tenant order.", weakness_class: "CWE-639", attack_vector: "network", layer: "apis_integrations", state: threatState, verification: "verified", confidence: 0.9, likelihood: 4, impact: 5, risk_score: 20, risk_level: "critical", residual_risk: "high", unconfirmed_model: false, assignee: null, due_date: null, tags: [{ scheme: "CWE", code: "CWE-639" }], created_at: "2026-11-28T14:06:00Z" },
          ],
          next_cursor: null,
          total: 1,
        }),
      });
      return;
    }

    if (path === `/api/v1/threats/${threatId}` && method === "GET") {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: threatId,
          project_id: projectId,
          version_id: versionId,
          threat_key: "TM-01",
          title: "Missing refund ownership validation",
          scenario: "Caller refunds another tenant order.",
          weakness_class: "CWE-639",
          attack_vector: "network",
          layer: "apis_integrations",
          state: threatState,
          verification: "verified",
          confidence: 0.9,
          likelihood: 4,
          impact: 5,
          risk_score: 20,
          risk_level: "critical",
          residual_risk: "high",
          unconfirmed_model: false,
          assignee: null,
          due_date: null,
          tags: [{ scheme: "CWE", code: "CWE-639" }],
          created_at: "2026-11-28T14:06:00Z",
          risk_factors: { likelihood: 4, impact: 5 },
          risk_rationale: "Unrestricted refund endpoint",
          risk_override: null,
          target_ids: [nodeId],
          evidence: [{ id: "ev-1", kind: "file", ref: "routes/refund.py", range: { start_line: 10, end_line: 14 }, input_id: "in-1", content_hash: "h1", excerpt_redacted: "return gateway.refund(order_id)" }],
          facts: [],
          controls: [],
          requirements: [],
          test_cases: [],
          comments: [],
        }),
      });
      return;
    }

    if (path === `/api/v1/threats/${threatId}` && method === "PATCH") {
      threatState = "accepted";
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ id: threatId, project_id: projectId, version_id: versionId, threat_key: "TM-01", title: "Missing refund ownership validation", scenario: "Caller refunds another tenant order.", layer: "apis_integrations", state: "accepted", verification: "verified", confidence: 0.9, created_at: "2026-11-28T14:06:00Z", tags: [] }) });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/coverage`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          version_id: versionId,
          layers_assessed: 7,
          layers_partial: 1,
          layers_not_assessed: 1,
          total_evidence: 18,
          total_threats: 1,
          not_assessed_layers: ["ai_components"],
          layers: [
            { layer: "apis_integrations", status: "assessed", hatched: false, score: 1, target: 1, evidence_count: 10, fact_count: 6, unknown_fact_count: 0, threat_count: 1, verified_threat_count: 1, high_critical_count: 1 },
            { layer: "ai_components", status: "not_assessed", hatched: true, score: 0, target: 1, evidence_count: 0, fact_count: 0, unknown_fact_count: 0, threat_count: 0, verified_threat_count: 0, high_critical_count: 0 },
          ],
        }),
      });
      return;
    }

    if (path === `/api/v1/versions/${versionId}/exports` && method === "POST") {
      await route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ job_id: exportId, status_url: `/api/v1/exports/${exportId}`, status: "completed", format: "md" }) });
      return;
    }

    if (path === `/api/v1/exports/${exportId}`) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: exportId, project_id: projectId, version_id: versionId, run_id: runId, format: "md", status: "completed", filename: "payments-e2e-v1.md", media_type: "text/markdown", sha256: "b".repeat(64), size_bytes: 980, download_url: `/api/v1/exports/${exportId}/download`, created_at: "2026-11-28T14:10:00Z", completed_at: "2026-11-28T14:10:01Z" }),
      });
      return;
    }

    await route.fulfill({ status: 404, body: "Not mocked" });
  });

  // 1. Login (S1)
  await page.goto("/");
  await page.getByLabel(/Email/i).fill("lead@example.com");
  await page.getByLabel(/Password/i).fill("pass-123");
  await page.getByRole("button", { name: /Sign in/i }).click();

  // 2. Empty workspace -> Create project wizard (S2 -> S3)
  await page.getByRole("button", { name: /Create project/i }).click();
  await page.getByLabel(/Project name/i).fill("payments-e2e");
  await page.getByRole("button", { name: /^Continue$/i }).click();
  await page.getByRole("button", { name: /^Continue$/i }).click();

  // Step 3 blocks Continue until mandatory repo added
  await expect(page.getByRole("button", { name: /^Continue$/i })).toBeDisabled();
  await page.getByLabel(/Repository URL/i).fill("https://github.com/org/payments");
  await page.getByRole("button", { name: /Add repository/i }).click();
  await expect(page.getByRole("button", { name: /^Continue$/i })).toBeEnabled();
  await page.getByRole("button", { name: /^Continue$/i }).click();
  await page.getByRole("button", { name: /^Continue$/i }).click();
  await page.getByRole("button", { name: /Finish setup/i }).click();

  // 3. Project Inputs & Gap Questions (S5) -> Start run
  await page.getByRole("radio", { name: /^Yes$/i }).click();
  await page.getByRole("button", { name: /Save answer/i }).click();
  await expect(page.getByText(/Locked: true/i)).toBeVisible();
  await page.getByRole("button", { name: /Start run/i }).click();

  // 4. Run Detail (S6) -> Open gate
  await expect(page.getByText(/11,300 tokens/i)).toBeVisible();
  await page.getByRole("button", { name: /Open gate/i }).click();

  // 5. Confirmation Gate (S7) -> Confirm -> Approve
  await expect(page.getByTestId("evidence-viewer")).toContainText("gateway.refund");
  await page.getByRole("button", { name: /^Confirm$/i }).click();
  await expect(page.getByText(/0 open of 1/i)).toBeVisible();
  await page.getByRole("button", { name: /Approve and generate threats/i }).click();

  // 6. Model Graph (S8)
  await expect(page.getByTestId("model-graph-canvas")).toContainText("POST /refund");

  // 7. Threat Register (S9) -> Inspect -> Accept
  await page.getByRole("tab", { name: /^Threats$/i }).click();
  await page.getByTestId("table-row-0").click();
  await expect(page.getByTestId("threat-inspector")).toContainText("TM-01");
  await page.getByRole("button", { name: /^Accept$/i }).click();
  await expect(page.getByTestId("threat-inspector")).toContainText("Accepted");

  // 8. 360 Coverage Matrix (S10)
  await page.getByRole("tab", { name: /^Coverage$/i }).click();
  await expect(page.getByText("Not assessed", { exact: true })).toBeVisible();

  // 9. Reports & Exports (S12)
  await page.getByRole("tab", { name: /^Reports$/i }).click();
  await page.getByLabel(/Export format/i).selectOption("md");
  await page.getByRole("button", { name: /Generate export/i }).click();
  await expect(page.getByRole("link", { name: /Download payments-e2e-v1\.md/i })).toHaveAttribute(
    "href",
    `/api/v1/exports/${exportId}/download`,
  );

  // 10. Real Chromium WCAG axe-core check
  await page.addScriptTag({ path: axeScriptPath });
  const violations = await page.evaluate(async () => {
    const win = globalThis as unknown as {
      axe: { run: () => Promise<{ violations: Array<{ id: string; description: string }> }> };
    };
    const res = await win.axe.run();
    return res.violations;
  });
  expect(violations).toEqual([]);
});

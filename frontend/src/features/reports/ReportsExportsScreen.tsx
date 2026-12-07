import { Download, FileOutput } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  Coverage360MatrixResponse,
  ExportFormat,
  ExportStatusResponse,
} from "../../api/outputs";
import {
  createVersionExport,
  getExportStatus,
  getVersionCoverage,
} from "../../api/outputs";
import type { ModelVersionSummary, RunRecord } from "../../api/runs";
import { getRun, getVersionSummary } from "../../api/runs";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, CheckboxField, SelectField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";
import { ReportsBrandingAndPinPanel } from "../phase5/Phase5ProjectPanels";

type ReportsLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      version: ModelVersionSummary;
      coverage: Coverage360MatrixResponse;
      run: RunRecord | null;
    };

export function ReportsExportsScreen({
  projectId,
  versionId,
  user,
}: {
  projectId: string;
  versionId: string;
  user: MeUser;
}) {
  const [state, setState] = useState<ReportsLoadState>({ status: "loading" });
  const [format, setFormat] = useState<ExportFormat>("csv");
  const [includeCoverage, setIncludeCoverage] = useState(true);
  const [includeAssumptions, setIncludeAssumptions] = useState(true);
  const [includeEvidence, setIncludeEvidence] = useState(true);
  const [includeTestCases, setIncludeTestCases] = useState(false);
  const [template, setTemplate] = useState("default");

  const [generating, setGenerating] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [exportsList, setExportsList] = useState<ExportStatusResponse[]>([]);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchMeta = useCallback(async (): Promise<ReportsLoadState> => {
    try {
      const [version, coverage] = await Promise.all([
        getVersionSummary(versionId),
        getVersionCoverage(versionId),
      ]);
      let run: RunRecord | null = null;
      if (version.run_id) {
        try {
          run = await getRun(version.run_id);
        } catch {
          run = null;
        }
      }
      return { status: "ready", version, coverage, run };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load version metadata for exports. Retry."),
      };
    }
  }, [versionId]);

  const reload = useCallback(async () => {
    const next = await fetchMeta();
    setState(next);
  }, [fetchMeta]);

  useEffect(() => {
    let cancelled = false;
    void fetchMeta().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchMeta]);

  const handleGenerate = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!canWrite) return;
    setGenerating(true);
    setActionError(null);
    try {
      const job = await createVersionExport(versionId, {
        format,
        options: {
          include_coverage: includeCoverage,
          include_assumptions: includeAssumptions,
          include_evidence: includeEvidence,
          include_test_cases: includeTestCases,
          template,
        },
      });
      const status = await getExportStatus(job.job_id);
      setExportsList((prev) => [status, ...prev.filter((item) => item.id !== status.id)]);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to generate export artifact."));
    } finally {
      setGenerating(false);
    }
  };

  if (state.status === "loading") {
    return <Skeleton rows={5} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to generate or view exports for this project"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void reload();
        }}
      />
    );
  }

  const { version, coverage, run } = state;
  const rulesOnlyCfg =
    run && typeof run.config.rules_only === "object" && run.config.rules_only !== null
      ? (run.config.rules_only as { rules_only_mode?: boolean; unavailable_capabilities?: string[] })
      : null;
  const isRulesOnly =
    Boolean(rulesOnlyCfg?.rules_only_mode) || Boolean(run?.warnings.includes("rules_only_mode"));
  const unavailableCaps = rulesOnlyCfg?.unavailable_capabilities ?? [
    "llm_report_executive_summary",
    "llm_requirement_and_test_enrichment",
  ];

  return (
    <section aria-label="Reports and exports" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Reports & exports</h2>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            Project {projectId.slice(0, 8)} · Model {version.label ?? version.id.slice(0, 8)} · Run{" "}
            {version.run_id ? version.run_id.slice(0, 8) : "manual"}
          </span>
        </div>
      </div>

      {!version.is_confirmed ? (
        <Banner
          variant="warn"
          banner={{
            type: "unconfirmed-model",
            message:
              'Unconfirmed model: generated files will embed the explicit "unconfirmed model" banner and header warning.',
          }}
        />
      ) : null}

      {isRulesOnly ? (
        <Banner
          variant="warn"
          banner={{
            type: "rules-only-mode",
            message: `Rules-only mode active: deterministic sections included. Unavailable LLM capabilities: ${unavailableCaps.join(", ")}.`,
          }}
        />
      ) : null}

      {run?.status === "budget_exceeded" ? (
        <Banner
          variant="warn"
          banner={{
            type: "budget-exceeded",
            message: "Source pipeline run stopped at budget cap; exported artifacts reflect partial findings.",
          }}
        />
      ) : null}

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to generate new threat register exports.",
          }}
        />
      ) : null}

      {actionError ? <ErrorState message={actionError} /> : null}

      <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <div className="mb-2 flex items-center justify-between gap-2">
          <h3 className="m-0 text-sm font-semibold text-ink">Embedded export header preview</h3>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {coverage.layers_assessed} of 9 layers assessed · {coverage.total_threats} threats
          </span>
        </div>
        <p className="tmp-mono-tabular m-0 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-2 text-xs text-ink-2">
          version={version.id.slice(0, 8)} | run_id={version.run_id?.slice(0, 8) ?? "n/a"} |
          completeness={coverage.layers_assessed}/9 layers | model_status=
          {version.is_confirmed ? "confirmed" : "unconfirmed_model"}
        </p>
      </div>

      <ReportsBrandingAndPinPanel projectId={projectId} canWrite={canWrite} />

      <form
        onSubmit={(ev) => {
          void handleGenerate(ev);
        }}
        className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
      >
        <div className="grid gap-3 md:grid-cols-2">
          <SelectField
            label="Export format"
            value={format}
            onChange={(e) => {
              setFormat(e.target.value as ExportFormat);
            }}
            options={[
              { value: "pdf", label: "PDF executive & threat report (.pdf)" },
              { value: "docx", label: "Word report (.docx)" },
              { value: "md", label: "Markdown threat report (.md)" },
              { value: "otm", label: "Open Threat Model 0.2.0 (.otm)" },
              { value: "sarif", label: "SARIF 2.1.0 code review (.sarif)" },
              { value: "svg", label: "Data-Flow Diagram SVG (.svg)" },
              { value: "mermaid", label: "Data-Flow Diagram Mermaid (.mmd)" },
              { value: "drawio", label: "Data-Flow Diagram draw.io (.drawio)" },
              { value: "tests", label: "Grouped verification tests (.zip)" },
              { value: "csv", label: "CSV spreadsheet register (.csv)" },
              { value: "json", label: "JSON structured bundle (.json)" },
            ]}
          />
          <SelectField
            label="Template"
            value={template}
            onChange={(e) => {
              setTemplate(e.target.value);
            }}
            options={[{ value: "default", label: "Standard platform template" }]}
          />
        </div>

        <div className="flex flex-wrap gap-4">
          <CheckboxField
            label="Include 360 coverage"
            checked={includeCoverage}
            onChange={(e) => {
              setIncludeCoverage(e.target.checked);
            }}
          />
          <CheckboxField
            label="Include assumptions"
            checked={includeAssumptions}
            onChange={(e) => {
              setIncludeAssumptions(e.target.checked);
            }}
          />
          <CheckboxField
            label="Include evidence pointers"
            checked={includeEvidence}
            onChange={(e) => {
              setIncludeEvidence(e.target.checked);
            }}
          />
          <CheckboxField
            label="Include test cases"
            checked={includeTestCases}
            onChange={(e) => {
              setIncludeTestCases(e.target.checked);
            }}
          />
        </div>

        <div className="flex justify-end">
          <Button type="submit" variant="primary" disabled={!canWrite || generating}>
            <FileOutput size={14} aria-hidden="true" />
            <span>{generating ? "Generating export..." : "Generate export"}</span>
          </Button>
        </div>
      </form>

      <div className="flex flex-col gap-2">
        <h3 className="m-0 text-sm font-semibold text-ink">Recent exports</h3>
        {exportsList.length === 0 ? (
          <EmptyState
            sentence="No exports generated for this model version yet. Select CSV, JSON, or Markdown above to generate an audited export."
            actionLabel="Prepare Markdown export"
            actionDisabled={!canWrite}
            onAction={() => {
              setFormat("md");
            }}
          />
        ) : (
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">
                    Filename
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Format
                  </th>
                  <th scope="col" className="px-3 py-2">
                    SHA-256
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Size
                  </th>
                  <th scope="col" className="px-3 py-2 text-right">
                    Download
                  </th>
                </tr>
              </thead>
              <tbody>
                {exportsList.map((exp) => (
                  <tr key={exp.id} className="border-b border-rule last:border-b-0">
                    <td className="px-3 py-2 font-medium text-ink">{exp.filename}</td>
                    <td className="px-3 py-2 uppercase text-ink-2">{exp.format}</td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {exp.sha256.slice(0, 12)}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {exp.size_bytes.toLocaleString()} B
                    </td>
                    <td className="px-3 py-2 text-right">
                      <a
                        href={exp.download_url}
                        aria-label={`Download ${exp.filename}`}
                        className="inline-flex min-h-6 items-center gap-1 rounded-[var(--radius-control)] border border-rule bg-surface-subtle px-2 py-1 text-xs font-medium text-ink no-underline hover:border-accent hover:bg-accent-weak"
                      >
                        <Download size={12} aria-hidden="true" />
                        <span>Download</span>
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

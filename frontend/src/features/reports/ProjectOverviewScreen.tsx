import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { CompletenessResponse, ProjectRecord } from "../../api/projects";
import { getProject, getProjectCompleteness } from "../../api/projects";
import type { ModelVersionSummary, RunRecord } from "../../api/runs";
import { listProjectRuns, listProjectVersions } from "../../api/runs";
import type { RequirementRecord, ThreatSummary } from "../../api/threats";
import {
  listProjectRequirements,
  listVersionThreats,
  patchProjectRequirement,
} from "../../api/threats";
import { SeverityBadge } from "../../components/badges/RiskBadges";
import { PastaWorkflowPanel } from "../../components/projects/PastaWorkflowPanel";
import { HybridDriftAndEstatePanels } from "../phase5/Phase5ProjectPanels";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, SelectField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";

type OverviewLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      project: ProjectRecord;
      completeness: CompletenessResponse;
      latestRun: RunRecord | null;
      latestVersion: ModelVersionSummary | null;
      threats: ThreatSummary[];
      requirements: RequirementRecord[];
    };

export function ProjectOverviewScreen({
  projectId,
  user,
  onNavigateSection,
  onOpenRun,
}: {
  projectId: string;
  user: MeUser;
  onNavigateSection: (section: "inputs" | "gate" | "model" | "threats" | "coverage" | "reports") => void;
  onOpenRun: (runId: string) => void;
}) {
  const [state, setState] = useState<OverviewLoadState>({ status: "loading" });
  const [actionError, setActionError] = useState<string | null>(null);
  const [showPastaOverlay, setShowPastaOverlay] = useState(false);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchOverview = useCallback(async (): Promise<OverviewLoadState> => {
    try {
      const [project, completeness, runsResp, versionsResp, reqsResp] = await Promise.all([
        getProject(projectId),
        getProjectCompleteness(projectId),
        listProjectRuns(projectId),
        listProjectVersions(projectId),
        listProjectRequirements(projectId),
      ]);
      const latestRun = runsResp.items[0] ?? null;
      const latestVersion = versionsResp.items[0] ?? null;
      let threats: ThreatSummary[] = [];
      if (latestVersion) {
        const tResp = await listVersionThreats(latestVersion.id, { limit: 100 });
        threats = tResp.items;
      }
      return {
        status: "ready",
        project,
        completeness,
        latestRun,
        latestVersion,
        threats,
        requirements: reqsResp.items,
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load project overview. Retry."),
      };
    }
  }, [projectId]);

  const reload = useCallback(async () => {
    const next = await fetchOverview();
    setState(next);
  }, [fetchOverview]);

  useEffect(() => {
    let cancelled = false;
    void fetchOverview().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchOverview]);

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this project overview"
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

  const { project, completeness, latestRun, latestVersion, threats, requirements } = state;
  const criticalCount = threats.filter((t) => t.risk_level === "critical").length;
  const highCount = threats.filter((t) => t.risk_level === "high").length;

  const handleReqStatus = async (reqId: string, nextStatus: "open" | "in_progress" | "done" | "wont_fix") => {
    setActionError(null);
    try {
      await patchProjectRequirement(projectId, { requirement_id: reqId, status: nextStatus });
      await reload();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to update security requirement status."));
    }
  };

  const isPastaProject = project.methodology?.toUpperCase() === "PASTA";

  return (
    <section aria-label="Project overview" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">{project.name}</h2>
          <p className="m-0 text-xs text-ink-2">
            {project.purpose ?? "No business purpose recorded."} · Approach:{" "}
            <span className="capitalize font-medium text-ink">{project.approach}</span>
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              onNavigateSection("inputs");
            }}
          >
            Inputs & run
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              onNavigateSection("threats");
            }}
          >
            Threats
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              onNavigateSection("coverage");
            }}
          >
            360 coverage
          </Button>
          <Button
            size="sm"
            variant="primary"
            onClick={() => {
              onNavigateSection("reports");
            }}
          >
            Reports & exports
          </Button>
          {latestVersion && !isPastaProject ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setShowPastaOverlay((v) => !v);
              }}
            >
              {showPastaOverlay ? "Hide PASTA view" : "PASTA 7-stage view"}
            </Button>
          ) : null}
        </div>
      </div>

      {latestVersion && !latestVersion.is_confirmed ? (
        <Banner
          variant="warn"
          banner={{
            type: "unconfirmed-model",
            message: `Unconfirmed model: ${String(latestVersion.open_gate_items)} confirmation gate item(s) open on ${latestVersion.label ?? latestVersion.id.slice(0, 8)}.`,
            actionLabel: "Open gate",
            onAction: () => {
              onNavigateSection("gate");
            },
          }}
        />
      ) : null}

      {actionError ? <ErrorState message={actionError} /> : null}

      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">360 completeness</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            {completeness.assessed_layers} of 9 layers assessed
          </div>
          <div className="tmp-mono-tabular text-xs text-ink-2">
            {completeness.total_evidence} evidence items
          </div>
        </div>

        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Latest pipeline run</div>
          {latestRun ? (
            <div className="mt-1 flex items-center justify-between gap-2">
              <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-1.5 py-0.5 text-xs font-medium text-ink">
                {latestRun.status}
              </span>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  onOpenRun(latestRun.id);
                }}
              >
                Inspect run
              </Button>
            </div>
          ) : (
            <div className="mt-1 text-xs text-ink-2">No runs executed yet</div>
          )}
        </div>

        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Threat summary ({threats.length} total)</div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            {criticalCount > 0 ? <SeverityBadge severity="critical" /> : null}
            <span className="tmp-mono-tabular text-xs text-ink">
              {criticalCount} critical · {highCount} high
            </span>
          </div>
        </div>

        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Security requirements</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            {requirements.length} tracked
          </div>
          <div className="tmp-mono-tabular text-xs text-ink-2">
            {requirements.filter((r) => r.status === "done").length} completed
          </div>
        </div>
      </div>

      <HybridDriftAndEstatePanels projectId={projectId} versionId={latestVersion?.id ?? null} />

      <div className="flex flex-col gap-2">
        <h3 className="m-0 text-sm font-semibold text-ink">Security requirements tracker</h3>
        {requirements.length === 0 ? (
          <EmptyState
            sentence="No security requirements linked yet. Open Threat register to attach actionable requirements."
            actionLabel="Open threats"
            onAction={() => {
              onNavigateSection("threats");
            }}
          />
        ) : (
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">
                    Requirement
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Standard ref
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Due date
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Status
                  </th>
                </tr>
              </thead>
              <tbody>
                {requirements.map((req) => (
                  <tr key={req.id} className="border-b border-rule last:border-b-0">
                    <td className="px-3 py-2 font-medium text-ink">{req.title}</td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {req.standard_ref ?? "—"}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {req.due_date ?? "—"}
                    </td>
                    <td className="px-3 py-2">
                      <SelectField
                        label={`Status for ${req.title}`}
                        hideLabel
                        disabled={!canWrite}
                        value={req.status}
                        onChange={(e) => {
                          void handleReqStatus(
                            req.id,
                            e.target.value as "open" | "in_progress" | "done" | "wont_fix",
                          );
                        }}
                        options={[
                          { value: "open", label: "Open" },
                          { value: "in_progress", label: "In progress" },
                          { value: "done", label: "Done" },
                          { value: "wont_fix", label: "Won't fix" },
                        ]}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {latestVersion && (isPastaProject || showPastaOverlay) ? (
        <PastaWorkflowPanel versionId={latestVersion.id} methodology={project.methodology} />
      ) : null}
    </section>
  );
}

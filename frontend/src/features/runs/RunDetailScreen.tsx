import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  LockOpen,
  RotateCcw,
  Square,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { CoverageReportRecord, RunRecord, RunStageRecord } from "../../api/runs";
import {
  cancelRun,
  getRun,
  getRunCoverageReport,
  retryRunStage,
  subscribeRunEvents,
} from "../../api/runs";
import {
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";

type LoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | { status: "ready"; run: RunRecord; coverage: CoverageReportRecord | null };

const ACTIVE_RUN_STATUSES = new Set([
  "queued",
  "acquiring",
  "extracting",
  "modeling",
  "running",
  "verifying",
  "scoring",
  "generating_threats",
]);

function StageStatusGlyph({ status }: { status: string }) {
  if (status === "completed") {
    return <CheckCircle2 size={15} aria-hidden="true" className="text-sev-low shrink-0" />;
  }
  if (status === "failed" || status === "blocked_llm" || status === "cancelled") {
    return <AlertCircle size={15} aria-hidden="true" className="text-sev-critical shrink-0" />;
  }
  if (status === "running" || status === "queued" || status === "awaiting_gate") {
    return <Activity size={15} aria-hidden="true" className="text-accent shrink-0" />;
  }
  return <Clock size={15} aria-hidden="true" className="text-ink-2 shrink-0" />;
}

function formatDuration(stage: RunStageRecord): string {
  if (!stage.started_at || !stage.ended_at) return "—";
  const ms = new Date(stage.ended_at).getTime() - new Date(stage.started_at).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const sec = Math.max(0, Math.round(ms / 1000));
  return sec >= 60 ? `${String(Math.floor(sec / 60))}m ${String(sec % 60)}s` : `${String(sec)}s`;
}

export function RunDetailScreen({
  projectId,
  runId,
  user,
  onOpenGate,
  onBackToInputs,
}: {
  projectId: string;
  runId: string;
  user: MeUser;
  onOpenGate: (versionId: string) => void;
  onBackToInputs: () => void;
}) {
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [cancelConfirmOpen, setCancelConfirmOpen] = useState(false);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchRunBundle = useCallback(async (): Promise<LoadState> => {
    try {
      const run = await getRun(runId);
      let coverage: CoverageReportRecord | null = null;
      try {
        coverage = await getRunCoverageReport(runId);
      } catch {
        coverage = null;
      }
      return { status: "ready", run, coverage };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load run telemetry. Check connectivity and retry."),
      };
    }
  }, [runId]);

  const reload = useCallback(async () => {
    const next = await fetchRunBundle();
    setState(next);
  }, [fetchRunBundle]);

  useEffect(() => {
    let cancelled = false;
    void fetchRunBundle().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchRunBundle]);

  const activeRunStatus = state.status === "ready" ? state.run.status : null;
  useEffect(() => {
    if (!activeRunStatus || !ACTIVE_RUN_STATUSES.has(activeRunStatus)) {
      return;
    }
    return subscribeRunEvents(runId, () => {
      void reload();
    });
  }, [runId, activeRunStatus, reload]);

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this pipeline run"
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

  const { run, coverage } = state;
  const totalTokens = run.tokens_in + run.tokens_out;
  const isCancellable = ACTIVE_RUN_STATUSES.has(run.status) || run.status === "awaiting_gate";
  const rulesOnlyCfg =
    typeof run.config.rules_only === "object" && run.config.rules_only !== null
      ? (run.config.rules_only as { rules_only_mode?: boolean; unavailable_capabilities?: string[] })
      : null;
  const isRulesOnly =
    Boolean(rulesOnlyCfg?.rules_only_mode) || run.warnings.includes("rules_only_mode");
  const unavailableCaps = rulesOnlyCfg?.unavailable_capabilities ?? [
    "llm_threat_context_generation",
    "llm_evidence_verification",
  ];

  const handleRetryStage = async (stageName: string) => {
    setBusyAction(`retry:${stageName}`);
    setActionError(null);
    try {
      const updated = await retryRunStage(run.id, stageName);
      setState((prev) => (prev.status === "ready" ? { ...prev, run: updated } : prev));
    } catch (err) {
      setActionError(formatApiError(err, `Failed to retry stage ${stageName}.`));
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmCancel = async () => {
    setCancelConfirmOpen(false);
    setBusyAction("cancel");
    setActionError(null);
    try {
      const cancelled = await cancelRun(run.id);
      setState((prev) => (prev.status === "ready" ? { ...prev, run: cancelled } : prev));
    } catch (err) {
      setActionError(formatApiError(err, "Failed to cancel pipeline run."));
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <section aria-label="Pipeline run detail" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="m-0 text-base font-semibold text-ink">
              Run <span className="tmp-mono-tabular">{run.id.slice(0, 8)}</span>
            </h2>
            <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs font-medium text-ink">
              {run.status}
            </span>
            <span className="text-xs text-ink-2 capitalize">Approach: {run.approach}</span>
          </div>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            Project {projectId.slice(0, 8)} · Started {run.created_at.slice(0, 19).replace("T", " ")} UTC
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={onBackToInputs}>
            <ArrowLeft size={14} aria-hidden="true" />
            <span>Back to inputs</span>
          </Button>
          {isCancellable ? (
            <Button
              size="sm"
              variant="secondary"
              disabled={!canWrite || busyAction !== null}
              onClick={() => {
                setCancelConfirmOpen(true);
              }}
            >
              <Square size={13} aria-hidden="true" />
              <span>Cancel run</span>
            </Button>
          ) : null}
          {run.result_version_id ? (
            <Button
              size="sm"
              variant="primary"
              onClick={() => {
                if (run.result_version_id) {
                  onOpenGate(run.result_version_id);
                }
              }}
            >
              <LockOpen size={14} aria-hidden="true" />
              <span>Open gate</span>
            </Button>
          ) : null}
        </div>
      </div>

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to cancel runs or retry failed stages.",
          }}
        />
      ) : null}

      {isRulesOnly ? (
        <Banner
          variant="warn"
          banner={{
            type: "rules-only-mode",
            message: `Rules-only mode active (deterministic rules only). Unavailable capabilities: ${unavailableCaps.join(", ")}.`,
          }}
        />
      ) : null}

      {run.status === "budget_exceeded" || run.warnings.includes("budget_exceeded") ? (
        <Banner
          variant="warn"
          banner={{
            type: "budget-exceeded",
            message: "Run stopped because the configured token or cost budget was reached.",
          }}
        />
      ) : null}

      {actionError ? (
        <ErrorState
          message={actionError}
          onRetry={() => {
            setActionError(null);
          }}
        />
      ) : null}

      {run.error?.message ? (
        <ErrorState
          message={`${run.error.code ?? "run_failed"}: ${run.error.message}`}
          onRetry={() => {
            void reload();
          }}
        />
      ) : null}

      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Token usage</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            {totalTokens.toLocaleString()} tokens
          </div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Estimated LLM cost</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            ${run.cost_usd.toFixed(2)} USD
          </div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Warnings</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            {run.warnings.length} warnings
          </div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Entry points discovered</div>
          <div className="tmp-mono-tabular text-sm font-semibold text-ink">
            {coverage ? `${String(coverage.total_entry_points)} entry points` : `${String(run.counts_summary["entry_points"] ?? 0)} entry points`}
          </div>
        </div>
      </div>

      {coverage ? (
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface px-3 py-2 text-xs text-ink-2">
          <span className="font-semibold text-ink">Coverage report: </span>
          <span className="tmp-mono-tabular">
            adapter {coverage.adapter_pct.toFixed(1)}%, generic {coverage.generic_pct.toFixed(1)}%, llm{" "}
            {coverage.llm_pct.toFixed(1)}%, unresolved {coverage.unresolved_pct.toFixed(1)}%
          </span>
        </div>
      ) : null}

      {run.warnings.length > 0 ? (
        <div className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-sev-medium bg-warn-bg p-3 text-xs text-warn-ink">
          <div className="flex items-center gap-1.5 font-semibold">
            <AlertTriangle size={14} aria-hidden="true" />
            <span>Run warnings</span>
          </div>
          <ul className="m-0 list-disc pl-5">
            {run.warnings.map((w, idx) => (
              <li key={`${w}-${String(idx)}`}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="flex flex-col gap-2">
        <h3 className="m-0 text-sm font-semibold text-ink">Pipeline stages</h3>
        {run.stages.length === 0 ? (
          <EmptyState
            sentence="No pipeline stages recorded yet. Wait for worker execution or go back to project inputs."
            actionLabel="Refresh run status"
            onAction={() => {
              void reload();
            }}
          />
        ) : (
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">
                    Stage
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Status
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Duration
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Output counts / Notes
                  </th>
                  <th scope="col" className="px-3 py-2 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {run.stages.map((stage) => {
                  const countsText = Object.entries(stage.counts)
                    .map(([k, v]) => `${k}: ${String(v)}`)
                    .join(", ");
                  const canRetry = stage.status === "failed" || stage.status === "blocked_llm";
                  return (
                    <tr key={stage.id} className="border-b border-rule last:border-b-0">
                      <td className="px-3 py-2 font-medium text-ink">
                        <div className="flex items-center gap-2">
                          <StageStatusGlyph status={stage.status} />
                          <span>{stage.stage}</span>
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-1.5 py-0.5 text-xs text-ink-2">
                          {stage.status}
                        </span>
                      </td>
                      <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                        {formatDuration(stage)}
                      </td>
                      <td className="px-3 py-2 text-xs text-ink-2">
                        {countsText ? <span className="tmp-mono-tabular">{countsText}</span> : "—"}
                        {stage.warnings.length > 0 ? (
                          <div className="mt-0.5 text-sev-high">{stage.warnings.join("; ")}</div>
                        ) : null}
                      </td>
                      <td className="px-3 py-2 text-right">
                        {canRetry ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            aria-label={`Retry stage ${stage.stage}`}
                            disabled={!canWrite || busyAction !== null}
                            onClick={() => {
                              void handleRetryStage(stage.stage);
                            }}
                          >
                            <RotateCcw size={13} aria-hidden="true" />
                            <span>Retry stage</span>
                          </Button>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmDialog
        open={cancelConfirmOpen}
        title="Cancel active run"
        changeSummary="Stop remaining pipeline stages and preserve partial model artifacts captured so far."
        confirmLabel="Confirm cancel run"
        onCancel={() => {
          setCancelConfirmOpen(false);
        }}
        onConfirm={() => {
          void handleConfirmCancel();
        }}
      />
    </section>
  );
}

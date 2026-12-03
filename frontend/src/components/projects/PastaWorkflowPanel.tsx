import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { PastaWorkflowResponse } from "../../api/threats";
import { getVersionPastaWorkflow } from "../../api/threats";
import {
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../feedback/Feedback";

export function PastaWorkflowPanel({
  versionId,
  methodology,
}: {
  versionId: string | null;
  methodology?: string | null;
}) {
  const [state, setState] = useState<
    | { status: "idle" }
    | { status: "loading" }
    | { status: "forbidden"; message: string }
    | { status: "error"; message: string }
    | { status: "ready"; plan: PastaWorkflowResponse }
  >({ status: versionId ? "loading" : "idle" });

  const fetchPasta = useCallback(
    async (
      vid: string,
    ): Promise<
      | { status: "forbidden"; message: string }
      | { status: "error"; message: string }
      | { status: "ready"; plan: PastaWorkflowResponse }
    > => {
      try {
        const plan = await getVersionPastaWorkflow(vid);
        return { status: "ready", plan };
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          return { status: "forbidden", message: err.message };
        }
        return {
          status: "error",
          message: formatApiError(err, "Unable to load PASTA 7-stage breakdown."),
        };
      }
    },
    [],
  );

  useEffect(() => {
    if (!versionId) return;
    let cancelled = false;
    void fetchPasta(versionId).then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchPasta, versionId]);

  if (!versionId) {
    return (
      <EmptyState
        sentence="No model version available yet. Run an analysis to populate PASTA Stages 1–7."
        actionLabel="Awaiting run"
        actionDisabled
      />
    );
  }

  if (state.status === "loading" || state.status === "idle") {
    return <Skeleton rows={4} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Project Member"
        actionDescription="to inspect PASTA staged progress for this model version"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void fetchPasta(versionId).then(setState);
        }}
      />
    );
  }

  if (state.plan.stages.length === 0) {
    return (
      <EmptyState
        sentence="No PASTA workflow stages reported for this version."
        actionLabel="Reload stages"
        onAction={() => {
          setState({ status: "loading" });
          void fetchPasta(versionId).then(setState);
        }}
      />
    );
  }

  return (
    <section
      aria-label="PASTA workflow stages"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="m-0 text-sm font-semibold text-ink">
            PASTA workflow stages (1–7)
          </h3>
          <span className="text-xs text-ink-2">
            Active methodology: {(methodology ?? state.plan.methodology).toUpperCase()}
          </span>
        </div>
      </div>

      <div className="grid gap-2 md:grid-cols-2">
        {state.plan.stages.map((stage) => (
          <div
            key={stage.stage_id}
            className="flex flex-col gap-1 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-ink">
                {stage.code}: {stage.title}
              </span>
              <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface px-1.5 py-0.5 text-[11px] text-ink-2">
                {stage.element_count} el · {stage.threat_count} threats
              </span>
            </div>
            <p className="m-0 text-xs text-ink-2">{stage.objective}</p>
            {stage.highlights.length > 0 ? (
              <div className="tmp-mono-tabular text-[11px] text-ink">
                Highlights: {stage.highlights.slice(0, 3).join("; ")}
              </div>
            ) : null}
          </div>
        ))}
      </div>
    </section>
  );
}

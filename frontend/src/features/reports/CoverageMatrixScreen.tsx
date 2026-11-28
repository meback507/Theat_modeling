import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { Coverage360MatrixResponse } from "../../api/outputs";
import { getVersionCoverage } from "../../api/outputs";
import type { ModelVersionSummary } from "../../api/runs";
import { getVersionSummary } from "../../api/runs";
import type { ThreatSummary } from "../../api/threats";
import { listVersionThreats } from "../../api/threats";
import { SeverityBadge } from "../../components/badges/RiskBadges";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { UnknownPattern } from "../../components/trust/ProvenanceGlyph";
import type { Severity } from "../../design/types";

type CoverageLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      version: ModelVersionSummary;
      matrix: Coverage360MatrixResponse;
      threats: ThreatSummary[];
    };

const LAYER_LABELS: Record<string, string> = {
  business_context: "Business context",
  design_code: "Design & code",
  data: "Data",
  identity_access: "Identity & access",
  apis_integrations: "APIs & integrations",
  supply_chain: "Supply chain",
  deployment: "Deployment environment",
  operations: "Operations",
  ai_components: "AI components",
};

function severityForProduct(product: number): Severity {
  if (product >= 20) return "critical";
  if (product >= 12) return "high";
  if (product >= 6) return "medium";
  if (product >= 3) return "low";
  return "info";
}

function highestRiskInLayer(highCritical: number, threatCount: number): Severity | null {
  if (highCritical > 0) return "high";
  if (threatCount > 0) return "medium";
  return null;
}

export function CoverageMatrixScreen({
  projectId,
  versionId,
  onSelectRiskFilter,
}: {
  projectId: string;
  versionId: string;
  onSelectRiskFilter: (risk: Severity) => void;
}) {
  const [state, setState] = useState<CoverageLoadState>({ status: "loading" });

  const fetchCoverage = useCallback(async (): Promise<CoverageLoadState> => {
    try {
      const [version, matrix, threatsResp] = await Promise.all([
        getVersionSummary(versionId),
        getVersionCoverage(versionId),
        listVersionThreats(versionId, { limit: 200 }),
      ]);
      return {
        status: "ready",
        version,
        matrix,
        threats: threatsResp.items,
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to compute 360 coverage matrix. Retry."),
      };
    }
  }, [versionId]);

  const reload = useCallback(async () => {
    const next = await fetchCoverage();
    setState(next);
  }, [fetchCoverage]);

  useEffect(() => {
    let cancelled = false;
    void fetchCoverage().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchCoverage]);

  const riskGridCounts = useMemo(() => {
    const counts = new Map<string, number>();
    if (state.status !== "ready") return counts;
    for (const threat of state.threats) {
      if (threat.likelihood && threat.impact) {
        const key = `${String(threat.likelihood)}x${String(threat.impact)}`;
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
    }
    return counts;
  }, [state]);

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this project's 360 coverage matrix"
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

  const { version, matrix } = state;

  return (
    <section aria-label="360 Coverage matrix and risk matrix" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="m-0 text-base font-semibold text-ink">360 coverage matrix</h2>
          <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs font-medium text-ink">
            {matrix.layers_assessed} of 9 layers assessed · {matrix.total_evidence} evidence ·{" "}
            {matrix.total_threats} threats
          </span>
        </div>
        <span className="tmp-mono-tabular text-xs text-ink-2">
          Project {projectId.slice(0, 8)} · Model {version.label ?? version.id.slice(0, 8)}
        </span>
      </div>

      {!version.is_confirmed ? (
        <Banner
          variant="warn"
          banner={{
            type: "unconfirmed-model",
            message: "Unconfirmed model: coverage includes assumptions from an unconfirmed version.",
          }}
        />
      ) : null}

      {matrix.layers_not_assessed > 0 ? (
        <Banner
          variant="info"
          banner={{
            type: "no-architectural-context",
            message: `${String(matrix.layers_not_assessed)} layers not assessed yet (${matrix.not_assessed_layers.join(", ")}). Add architectural or operational inputs to assess them.`,
          }}
        />
      ) : null}

      {matrix.layers.length === 0 ? (
        <EmptyState
          sentence="No 360 coverage layers computed for this model version yet."
          actionLabel="Refresh coverage"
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
                  Layer
                </th>
                <th scope="col" className="px-3 py-2">
                  Assessment status
                </th>
                <th scope="col" className="px-3 py-2">
                  Evidence
                </th>
                <th scope="col" className="px-3 py-2">
                  Threats
                </th>
                <th scope="col" className="px-3 py-2">
                  Highest risk
                </th>
              </tr>
            </thead>
            <tbody>
              {matrix.layers.map((layer) => {
                const highest = highestRiskInLayer(layer.high_critical_count, layer.threat_count);
                return (
                  <tr key={layer.layer} className="border-b border-rule last:border-b-0">
                    <td className="px-3 py-2 font-medium text-ink">
                      {LAYER_LABELS[layer.layer] ?? layer.layer}
                    </td>
                    <td className="px-3 py-2">
                      {layer.hatched || layer.status === "not_assessed" ? (
                        <UnknownPattern label="Not assessed" />
                      ) : layer.status === "partial" ? (
                        <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-2 py-0.5 text-xs font-medium text-warn-ink">
                          Partial
                        </span>
                      ) : (
                        <span className="rounded-[var(--radius-badge)] border border-sev-low bg-ok-bg px-2 py-0.5 text-xs font-medium text-ok-ink">
                          Assessed
                        </span>
                      )}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-ink-2">
                      {layer.evidence_count}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-ink-2">
                      {layer.threat_count}
                    </td>
                    <td className="px-3 py-2">
                      {highest ? <SeverityBadge severity={highest} /> : <span className="text-ink-2">—</span>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="m-0 text-sm font-semibold text-ink">Risk matrix (Likelihood x Impact)</h3>
          <span className="text-xs text-ink-2">
            Click any cell to filter the threat register by severity band.
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="border-collapse text-center text-xs">
            <thead>
              <tr>
                <th scope="col" className="px-2 py-1 text-left text-ink-2">
                  L \ I
                </th>
                {[1, 2, 3, 4, 5].map((impact) => (
                  <th key={impact} scope="col" className="tmp-mono-tabular px-2 py-1 text-ink-2">
                    Impact {impact}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[5, 4, 3, 2, 1].map((likelihood) => (
                <tr key={likelihood}>
                  <th scope="row" className="tmp-mono-tabular px-2 py-1 text-left text-ink-2">
                    Likelihood {likelihood}
                  </th>
                  {[1, 2, 3, 4, 5].map((impact) => {
                    const count = riskGridCounts.get(`${String(likelihood)}x${String(impact)}`) ?? 0;
                    const sev = severityForProduct(likelihood * impact);
                    const tone =
                      sev === "critical"
                        ? "border-sev-critical bg-danger-bg text-danger-ink"
                        : sev === "high" || sev === "medium"
                          ? "border-sev-medium bg-warn-bg text-warn-ink"
                          : "border-rule bg-surface-subtle text-ink";
                    return (
                      <td key={impact} className="p-1">
                        <button
                          type="button"
                          onClick={() => {
                            onSelectRiskFilter(sev);
                          }}
                          aria-label={`Likelihood ${String(likelihood)}, Impact ${String(impact)}: ${String(count)} ${count === 1 ? "threat" : "threats"} (${sev})`}
                          className={`tmp-mono-tabular min-h-8 min-w-14 rounded-[var(--radius-control)] border px-2 py-1 font-medium cursor-pointer hover:opacity-90 ${tone}`}
                        >
                          {count}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}

import { Download, GitCompare, Play } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import { startProjectRun } from "../../api/projects";
import type { ModelVersionSummary, VersionDiffResponse } from "../../api/runs";
import { getVersionDiff, listProjectVersions } from "../../api/runs";
import { SeverityBadge, VerificationBadge } from "../../components/badges/RiskBadges";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, SelectField } from "../../components/inputs/Controls";
import type { MeUser, Severity } from "../../design/types";

type LoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      versions: ModelVersionSummary[];
    };

function normalizeSeverity(raw: string | null | undefined): Severity {
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  return "info";
}

function formatJsonValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "true" : "false";
  if (value === null || value === undefined) return "unknown";
  if (typeof value === "string") return value;
  return JSON.stringify(value);
}

export function VersionsDiffScreen({
  projectId,
  user,
  onStartBaselineRun,
  onBackToInputs,
}: {
  projectId: string;
  user: MeUser;
  onStartBaselineRun?: (runId: string) => void;
  onBackToInputs?: () => void;
}) {
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [versionAId, setVersionAId] = useState<string>("");
  const [versionBId, setVersionBId] = useState<string>("");
  const [diffBundle, setDiffBundle] = useState<{
    key: string;
    diff: VersionDiffResponse | null;
    error: string | null;
  } | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const loadVersions = useCallback(async (): Promise<LoadState> => {
    try {
      const resp = await listProjectVersions(projectId);
      return { status: "ready", versions: resp.items };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load project versions. Check connectivity and retry."),
      };
    }
  }, [projectId]);

  const reload = useCallback(async () => {
    setState({ status: "loading" });
    const next = await loadVersions();
    setState(next);
    if (next.status === "ready" && next.versions.length > 0) {
      const latest = next.versions[0];
      const prev = next.versions[1] ?? next.versions[0];
      if (latest && prev) {
        setVersionAId((cur) => cur || prev.id);
        setVersionBId((cur) => cur || latest.id);
      }
    }
  }, [loadVersions]);

  useEffect(() => {
    let cancelled = false;
    void loadVersions().then((next) => {
      if (cancelled) return;
      setState(next);
      if (next.status === "ready" && next.versions.length > 0) {
        const latest = next.versions[0];
        const prev = next.versions[1] ?? next.versions[0];
        if (latest && prev) {
          setVersionAId(prev.id);
          setVersionBId(latest.id);
        }
      }
    });
    return () => {
      cancelled = true;
    };
  }, [loadVersions]);

  const pairKey = versionAId && versionBId ? `${versionAId}:${versionBId}` : "";
  useEffect(() => {
    if (!pairKey) return;
    let cancelled = false;
    void getVersionDiff(versionAId, versionBId)
      .then((res) => {
        if (!cancelled) {
          setDiffBundle({ key: pairKey, diff: res, error: null });
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setDiffBundle({
            key: pairKey,
            diff: null,
            error: formatApiError(err, "Failed to compute diff between selected versions."),
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [pairKey, versionAId, versionBId]);

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect version history and model diffs"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          void reload();
        }}
      />
    );
  }

  const { versions } = state;

  if (versions.length === 0) {
    return (
      <EmptyState
        sentence="No model versions exist for this project yet. Upload inputs and run an analysis before comparing versions."
        actionLabel="Go to inputs"
        actionDisabled={!onBackToInputs}
        {...(onBackToInputs ? { onAction: onBackToInputs } : {})}
      />
    );
  }

  const diffLoading = Boolean(pairKey && diffBundle?.key !== pairKey);
  const diff = diffBundle?.key === pairKey ? diffBundle.diff : null;
  const diffError = actionError ?? (diffBundle?.key === pairKey ? diffBundle.error : null);

  const handleSetAsBaseline = async () => {
    if (!canWrite || !versionBId) return;
    setActionBusy(true);
    setActionError(null);
    setActionNotice(null);
    try {
      const started = await startProjectRun(projectId, {
        baseline_version_id: versionBId,
      });
      setActionNotice(
        `Started incremental re-analysis run ${started.run_id.slice(0, 8)} using selected baseline.`,
      );
      onStartBaselineRun?.(started.run_id);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to start incremental run with selected baseline."));
    } finally {
      setActionBusy(false);
    }
  };

  const handleExportDiff = () => {
    if (!diff) return;
    const blob = new Blob([JSON.stringify(diff, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `diff-${diff.version_a_id.slice(0, 8)}-${diff.version_b_id.slice(0, 8)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const versionOptions = versions.map((v, idx) => ({
    value: v.id,
    label: `${v.label ?? v.id.slice(0, 8)}${idx === 0 ? " (current)" : ""} · ${
      v.is_confirmed ? "confirmed" : "unconfirmed"
    }`,
  }));

  return (
    <section aria-label="Versions and diff" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Versions & diff</h2>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {versions.length} versions in project {projectId.slice(0, 8)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={!canWrite || actionBusy || !versionBId}
            onClick={() => {
              void handleSetAsBaseline();
            }}
          >
            <Play size={13} aria-hidden="true" />
            <span>{actionBusy ? "Starting run..." : "Set as baseline"}</span>
          </Button>
          <Button size="sm" variant="secondary" disabled={!diff} onClick={handleExportDiff}>
            <Download size={13} aria-hidden="true" />
            <span>Export diff</span>
          </Button>
        </div>
      </div>

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to trigger an incremental run from a baseline.",
          }}
        />
      ) : null}

      {actionNotice ? (
        <Banner
          variant="info"
          banner={{
            type: "stale-snapshot",
            message: actionNotice,
          }}
        />
      ) : null}

      <div className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 md:grid-cols-2">
        <SelectField
          label="Compare baseline version"
          value={versionAId}
          onChange={(e) => {
            setVersionAId(e.target.value);
          }}
          options={versionOptions}
        />
        <SelectField
          label="With target version"
          value={versionBId}
          onChange={(e) => {
            setVersionBId(e.target.value);
          }}
          options={versionOptions}
        />
      </div>

      <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
              <th scope="col" className="px-3 py-2">Version</th>
              <th scope="col" className="px-3 py-2">Status</th>
              <th scope="col" className="px-3 py-2">Open gate</th>
              <th scope="col" className="px-3 py-2">Created</th>
            </tr>
          </thead>
          <tbody>
            {versions.map((ver, idx) => (
              <tr key={ver.id} className="border-b border-rule last:border-b-0">
                <td className="tmp-mono-tabular px-3 py-2 font-medium text-ink">
                  {ver.label ?? ver.id.slice(0, 8)} {idx === 0 ? "(current)" : ""}
                </td>
                <td className="px-3 py-2">
                  <VerificationBadge state={ver.is_confirmed ? "verified" : "needs_info"} />
                </td>
                <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                  {ver.open_gate_items} open
                </td>
                <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                  {ver.created_at.slice(0, 19).replace("T", " ")} UTC
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {diffError ? <ErrorState message={diffError} /> : null}
      {diffLoading ? <Skeleton rows={4} /> : null}

      {diff && !diffLoading ? (
        <div className="grid gap-4 lg:grid-cols-2">
          <section
            aria-label="Model changes"
            className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
          >
            <div className="flex items-center justify-between gap-2 border-b border-rule pb-2">
              <h3 className="m-0 flex items-center gap-1.5 text-sm font-semibold text-ink">
                <GitCompare size={15} aria-hidden="true" />
                <span>Model changes</span>
              </h3>
              <span className="tmp-mono-tabular text-xs text-ink-2">
                +{diff.summary.nodes_added} ~{diff.summary.nodes_changed + diff.summary.facts_changed} -
                {diff.summary.nodes_removed}
              </span>
            </div>

            {diff.added_nodes.length === 0 &&
            diff.changed_nodes.length === 0 &&
            diff.removed_nodes.length === 0 &&
            diff.added_facts.length === 0 &&
            diff.changed_facts.length === 0 &&
            diff.removed_facts.length === 0 ? (
              <p className="m-0 text-sm text-ink-2">No structural node, edge, or fact changes between selected versions.</p>
            ) : (
              <ul className="m-0 flex list-none flex-col gap-2 p-0 text-sm">
                {diff.added_nodes.map((node) => (
                  <li
                    key={`add-n-${node.stable_key}`}
                    className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <span className="font-semibold text-sev-low">+ </span>
                    <span className="font-medium text-ink">{node.name}</span>{" "}
                    <span className="tmp-mono-tabular text-xs text-ink-2">({node.node_type})</span>
                  </li>
                ))}
                {diff.changed_facts.map((cf) => (
                  <li
                    key={`chg-f-${cf.subject_ref}-${cf.key}`}
                    className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <span className="font-semibold text-sev-medium">~ </span>
                    <span className="font-medium text-ink">{cf.subject_ref}</span> ·{" "}
                    <span className="tmp-mono-tabular text-xs text-ink-2">
                      {cf.key}: {formatJsonValue(cf.before.value)} -&gt;{" "}
                      {formatJsonValue(cf.after.value)}
                    </span>
                  </li>
                ))}
                {diff.changed_nodes.map((cn) => (
                  <li
                    key={`chg-n-${cn.stable_key}`}
                    className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <span className="font-semibold text-sev-medium">~ </span>
                    <span className="font-medium text-ink">{cn.after.name}</span>{" "}
                    <span className="tmp-mono-tabular text-xs text-ink-2">({cn.stable_key})</span>
                  </li>
                ))}
                {diff.removed_nodes.map((node) => (
                  <li
                    key={`rem-n-${node.stable_key}`}
                    className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <span className="font-semibold text-sev-critical">- </span>
                    <span className="font-medium text-ink">{node.name}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section
            aria-label="Threat changes"
            className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
          >
            <div className="flex items-center justify-between gap-2 border-b border-rule pb-2">
              <h3 className="m-0 text-sm font-semibold text-ink">Threat changes</h3>
              <span className="tmp-mono-tabular text-xs text-ink-2">
                {diff.summary.threats_new} new · {diff.summary.threats_changed} changed ·{" "}
                {diff.summary.threats_reopened} reopened · {diff.summary.threats_resolved} resolved
              </span>
            </div>

            {diff.new_threats.length === 0 &&
            diff.changed_threats.length === 0 &&
            diff.reopened_threats.length === 0 &&
            diff.resolved_threats.length === 0 ? (
              <p className="m-0 text-sm text-ink-2">
                No threat deltas between selected versions ({diff.summary.threats_unchanged} unchanged).
              </p>
            ) : (
              <ul className="m-0 flex list-none flex-col gap-2 p-0 text-sm">
                {diff.new_threats.map((t) => (
                  <li
                    key={`new-t-${t.threat_key}`}
                    className="flex items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <div>
                      <span className="font-semibold text-sev-high">New: </span>
                      <span className="font-medium text-ink">{t.title}</span>
                    </div>
                    <SeverityBadge severity={normalizeSeverity(t.residual_risk ?? t.risk_level)} />
                  </li>
                ))}
                {diff.reopened_threats.map((t) => (
                  <li
                    key={`reopen-t-${t.threat_key}`}
                    className="flex items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <div>
                      <span className="font-semibold text-sev-critical">Reopened: </span>
                      <span className="font-medium text-ink">{t.after?.title ?? t.threat_key}</span>
                    </div>
                    <SeverityBadge
                      severity={normalizeSeverity(t.after?.residual_risk ?? t.after?.risk_level)}
                    />
                  </li>
                ))}
                {diff.changed_threats.map((t) => (
                  <li
                    key={`chg-t-${t.threat_key}`}
                    className="flex items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <div>
                      <span className="font-semibold text-sev-medium">Changed: </span>
                      <span className="font-medium text-ink">
                        {t.after?.title ?? t.threat_key} ({t.before?.risk_level ?? "?"} -&gt;{" "}
                        {t.after?.risk_level ?? "?"})
                      </span>
                    </div>
                    <SeverityBadge
                      severity={normalizeSeverity(t.after?.residual_risk ?? t.after?.risk_level)}
                    />
                  </li>
                ))}
                {diff.resolved_threats.map((t) => (
                  <li
                    key={`res-t-${t.threat_key}`}
                    className="flex items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-1.5"
                  >
                    <div>
                      <span className="font-semibold text-sev-low">Resolved: </span>
                      <span className="font-medium text-ink">{t.before?.title ?? t.threat_key}</span>
                    </div>
                    <span className="tmp-mono-tabular text-xs text-ink-2">{t.reason}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      ) : null}
    </section>
  );
}

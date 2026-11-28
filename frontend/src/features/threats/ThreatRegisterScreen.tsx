import { Download } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { ModelVersionSummary } from "../../api/runs";
import { getVersionSummary } from "../../api/runs";
import type { ThreatDetail, ThreatSummary } from "../../api/threats";
import {
  bulkUpdateThreats,
  getThreatDetail,
  listVersionThreats,
  patchThreat,
} from "../../api/threats";
import {
  SeverityBadge,
  StateBadge,
  VerificationBadge,
} from "../../components/badges/RiskBadges";
import type { DataTableColumn } from "../../components/data/DataTable";
import { DataTable } from "../../components/data/DataTable";
import {
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, Kbd, SelectField, TextField } from "../../components/inputs/Controls";
import { ProvenanceGlyph } from "../../components/trust/ProvenanceGlyph";
import type { MeUser } from "../../design/types";
import { ThreatInspector } from "./ThreatInspector";

type ThreatsLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      version: ModelVersionSummary;
      items: ThreatSummary[];
      total: number;
    };

function csvSafeCell(value: string | number | null | undefined): string {
  const str = String(value ?? "");
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadFilteredCsv(items: ThreatSummary[], versionLabel: string) {
  const header = ["Threat Key", "Title", "Risk Level", "Score", "State", "Verification", "Confidence", "Layer"];
  const rows = items.map((t) => [
    t.threat_key,
    t.title,
    t.risk_level ?? "",
    t.risk_score ?? "",
    t.state,
    t.verification,
    t.confidence.toFixed(2),
    t.layer,
  ]);
  const csv = [header, ...rows].map((row) => row.map(csvSafeCell).join(",")).join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `threats-${versionLabel}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

export function ThreatRegisterScreen({
  projectId,
  versionId,
  user,
  initialThreatId,
  initialRiskFilter,
}: {
  projectId: string;
  versionId: string;
  user: MeUser;
  initialThreatId?: string | null;
  initialRiskFilter?: string | null;
}) {
  const [stateFilter, setStateFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState(initialRiskFilter ?? "all");
  const [layerFilter, setLayerFilter] = useState("all");
  const [tagFilter, setTagFilter] = useState("");
  const [verificationFilter, setVerificationFilter] = useState("all");
  const [sortBy, setSortBy] = useState("-risk_score");

  const [state, setState] = useState<ThreatsLoadState>({ status: "loading" });
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedThreatId, setSelectedThreatId] = useState<string | null>(initialThreatId ?? null);
  const [threatDetail, setThreatDetail] = useState<ThreatDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyBulk, setBusyBulk] = useState(false);
  const [quickRejectTarget, setQuickRejectTarget] = useState<ThreatSummary | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchRegister = useCallback(async (): Promise<ThreatsLoadState> => {
    try {
      const [version, listResp] = await Promise.all([
        getVersionSummary(versionId),
        listVersionThreats(versionId, {
          state: stateFilter,
          risk: riskFilter,
          layer: layerFilter,
          tag: tagFilter,
          verification: verificationFilter,
          sort: sortBy,
          limit: 100,
        }),
      ]);
      return {
        status: "ready",
        version,
        items: listResp.items,
        total: listResp.total,
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load threat register. Check connectivity and retry."),
      };
    }
  }, [versionId, stateFilter, riskFilter, layerFilter, tagFilter, verificationFilter, sortBy]);

  const reloadRegister = useCallback(async () => {
    const next = await fetchRegister();
    setState(next);
  }, [fetchRegister]);

  useEffect(() => {
    let cancelled = false;
    void fetchRegister().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchRegister]);

  const openInspector = useCallback(async (threatId: string) => {
    setSelectedThreatId(threatId);
    setDetailLoading(true);
    setDetailError(null);
    try {
      const detail = await getThreatDetail(threatId);
      setThreatDetail(detail);
    } catch (err) {
      setDetailError(formatApiError(err, "Failed to load threat dossier."));
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!initialThreatId) return;
    let cancelled = false;
    void getThreatDetail(initialThreatId)
      .then((detail) => {
        if (!cancelled) {
          setSelectedThreatId(initialThreatId);
          setThreatDetail(detail);
          setDetailError(null);
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setDetailError(formatApiError(err, "Failed to load threat dossier."));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [initialThreatId]);

  const handleBulkState = async (nextState: "accepted" | "needs_info" | "mitigated") => {
    if (!canWrite || selectedIds.length === 0) return;
    setBusyBulk(true);
    setActionError(null);
    try {
      await bulkUpdateThreats({
        ids: selectedIds,
        action: "set_state",
        value: nextState,
      });
      await reloadRegister();
      if (selectedThreatId && selectedIds.includes(selectedThreatId)) {
        await openInspector(selectedThreatId);
      }
    } catch (err) {
      setActionError(formatApiError(err, "Bulk threat state update failed."));
    } finally {
      setBusyBulk(false);
    }
  };

  const handleRowShortcut = async (key: string, row: ThreatSummary) => {
    if (key === "j" || key === "k") {
      await openInspector(row.id);
      return;
    }
    if (!canWrite) return;
    if (key === "a") {
      await patchThreat(row.id, { state: "accepted" });
      await reloadRegister();
    } else if (key === "u") {
      await patchThreat(row.id, { state: "needs_info" });
      await reloadRegister();
    } else if (key === "r") {
      setQuickRejectTarget(row);
    }
  };

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this project's threat register"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void reloadRegister();
        }}
      />
    );
  }

  const { version, items, total } = state;
  const anyUnconfirmed = !version.is_confirmed || items.some((t) => t.unconfirmed_model);

  const columns: Array<DataTableColumn<ThreatSummary>> = [
    {
      key: "id",
      header: "ID & Src",
      render: (t) => (
        <span className="inline-flex items-center gap-1.5">
          <ProvenanceGlyph
            source="deterministic"
            confidence={t.confidence}
            status={t.confidence < 0.4 ? "unknown" : "confirmed"}
            size={13}
          />
          <span className="tmp-mono-tabular text-xs font-semibold text-ink">{t.threat_key}</span>
        </span>
      ),
    },
    {
      key: "title",
      header: "Threat",
      render: (t) => <span className="text-ink">{t.title}</span>,
    },
    {
      key: "risk",
      header: "Risk",
      render: (t) => (t.risk_level ? <SeverityBadge severity={t.risk_level} /> : <span>—</span>),
    },
    {
      key: "verification",
      header: "Verif.",
      render: (t) => <VerificationBadge state={t.verification} />,
    },
    {
      key: "state",
      header: "State",
      render: (t) => <StateBadge state={t.state} />,
    },
    {
      key: "tags",
      header: "Tags",
      render: (t) => (
        <span className="tmp-mono-tabular text-xs text-ink-2">
          {t.tags.map((tag) => `${tag.scheme}:${tag.code}`).join(", ")}
        </span>
      ),
    },
  ];

  return (
    <section aria-label="Threat register" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="m-0 text-base font-semibold text-ink">Threats</h2>
          <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs font-medium text-ink">
            {total} matching
          </span>
          <span className="flex items-center gap-1 text-xs text-ink-2">
            Keys: <Kbd>j</Kbd>/<Kbd>k</Kbd> move <Kbd>Space</Kbd> select <Kbd>Enter</Kbd> inspect{" "}
            <Kbd>a</Kbd> accept <Kbd>r</Kbd> reject
          </span>
        </div>

        <Button
          size="sm"
          variant="secondary"
          disabled={items.length === 0}
          onClick={() => {
            downloadFilteredCsv(items, version.label ?? version.id.slice(0, 8));
          }}
        >
          <Download size={13} aria-hidden="true" />
          <span>Export view CSV</span>
        </Button>
      </div>

      {anyUnconfirmed ? (
        <Banner
          variant="warn"
          banner={{
            type: "unconfirmed-model",
            message:
              "Unconfirmed model: threats below were generated on a skipped or unconfirmed model version.",
          }}
        />
      ) : null}

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message:
              "Analyst role or higher is required to review threats, add requirements, or post comments. Security Lead is required for risk acceptance.",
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

      <div className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 md:grid-cols-6">
        <SelectField
          label="State"
          value={stateFilter}
          onChange={(e) => {
            setStateFilter(e.target.value);
          }}
          options={[
            { value: "all", label: "All states" },
            { value: "proposed", label: "Proposed" },
            { value: "accepted", label: "Accepted" },
            { value: "rejected", label: "Rejected" },
            { value: "needs_info", label: "Needs information" },
            { value: "mitigated", label: "Mitigated" },
            { value: "verified", label: "Verified" },
            { value: "risk_accepted", label: "Risk accepted" },
          ]}
        />
        <SelectField
          label="Risk"
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value);
          }}
          options={[
            { value: "all", label: "All risk levels" },
            { value: "critical", label: "Critical" },
            { value: "high", label: "High" },
            { value: "medium", label: "Medium" },
            { value: "low", label: "Low" },
            { value: "info", label: "Info" },
          ]}
        />
        <SelectField
          label="Layer"
          value={layerFilter}
          onChange={(e) => {
            setLayerFilter(e.target.value);
          }}
          options={[
            { value: "all", label: "All layers" },
            { value: "business_context", label: "Business context" },
            { value: "design_code", label: "Design & code" },
            { value: "data", label: "Data" },
            { value: "identity_access", label: "Identity & access" },
            { value: "apis_integrations", label: "APIs & integrations" },
            { value: "supply_chain", label: "Supply chain" },
            { value: "deployment", label: "Deployment" },
            { value: "operations", label: "Operations" },
            { value: "ai_components", label: "AI components" },
          ]}
        />
        <SelectField
          label="Verification"
          value={verificationFilter}
          onChange={(e) => {
            setVerificationFilter(e.target.value);
          }}
          options={[
            { value: "all", label: "All verification" },
            { value: "verified", label: "Verified" },
            { value: "plausible", label: "Plausible" },
            { value: "needs_info", label: "Needs information" },
          ]}
        />
        <TextField
          label="Tag"
          placeholder="CWE-639, STRIDE:E..."
          value={tagFilter}
          onChange={(e) => {
            setTagFilter(e.target.value);
          }}
        />
        <SelectField
          label="Sort"
          value={sortBy}
          onChange={(e) => {
            setSortBy(e.target.value);
          }}
          options={[
            { value: "-risk_score", label: "Highest risk first" },
            { value: "-confidence", label: "Highest confidence" },
            { value: "title", label: "Title A–Z" },
          ]}
        />
      </div>

      {items.length === 0 ? (
        <EmptyState
          sentence="No threats recorded for the active filters. Reset filters or inspect pending gate items."
          actionLabel="Reset filters"
          onAction={() => {
            setStateFilter("all");
            setRiskFilter("all");
            setLayerFilter("all");
            setTagFilter("");
            setVerificationFilter("all");
          }}
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <DataTable
              rows={items}
              columns={columns}
              ariaLabel="Threat register table"
              onSelectionChange={setSelectedIds}
              onOpenRow={(row) => {
                void openInspector(row.id);
              }}
              onRowKeyShortcut={(key, row) => {
                void handleRowShortcut(key, row);
              }}
              bulkActions={
                canWrite ? (
                  <>
                    <Button
                      size="sm"
                      variant="primary"
                      disabled={busyBulk}
                      onClick={() => {
                        void handleBulkState("accepted");
                      }}
                    >
                      Bulk accept selected
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busyBulk}
                      onClick={() => {
                        void handleBulkState("needs_info");
                      }}
                    >
                      Bulk needs info
                    </Button>
                  </>
                ) : null
              }
            />
          </div>

          <div className="lg:col-span-5">
            <ThreatInspector
              projectId={projectId}
              detail={threatDetail}
              loading={detailLoading}
              errorMessage={detailError}
              user={user}
              onClose={() => {
                setSelectedThreatId(null);
                setThreatDetail(null);
              }}
              onMutated={async () => {
                if (selectedThreatId) {
                  await openInspector(selectedThreatId);
                }
                await reloadRegister();
              }}
            />
          </div>
        </div>
      )}

      <ConfirmDialog
        open={quickRejectTarget !== null}
        title="Reject threat"
        changeSummary={
          quickRejectTarget
            ? `Reject ${quickRejectTarget.threat_key}: "${quickRejectTarget.title}". Reason required.`
            : ""
        }
        confirmLabel="Confirm reject"
        onCancel={() => {
          setQuickRejectTarget(null);
        }}
        onConfirm={(reason) => {
          if (!quickRejectTarget) return;
          const target = quickRejectTarget;
          setQuickRejectTarget(null);
          void patchThreat(target.id, { state: "rejected", reason }).then(() => reloadRegister());
        }}
      />
    </section>
  );
}

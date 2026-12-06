import { Network, Plus } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  EstateAttackPathsResponseRecord,
  EstateCoverageMapResponseRecord,
  EstateExportFormat,
  EstateExportRecord,
  EstateGraphResponseRecord,
  EstateProjectRecord,
  EstateSourceKind,
  EstateSourceRecord,
  ProvenanceOrigin,
} from "../../api/estate";
import {
  ESTATE_OPAQUE_NOTICE_FALLBACK,
  createEstateExport,
  createEstateProject,
  getEstateCoverageMap,
  getEstateGraph,
  listEstateAttackPaths,
  listEstateProjects,
  listEstateSources,
  registerEstateSource,
  runEstateAnalysis,
} from "../../api/estate";
import {
  Banner,
  Dialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, SelectField, TextField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";
import {
  AttackPathsTabPanel,
  CoverageMapTabPanel,
  GraphTabPanel,
  OverviewTabPanel,
  ReportsTabPanel,
  SourcesTabPanel,
} from "./EstateTabs";

type EstateTabId =
  | "overview"
  | "sources"
  | "graph"
  | "attack-paths"
  | "coverage-map"
  | "reports";

type EstateLoadState =
  | { status: "loading" }
  | { status: "disabled"; message: string }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | { status: "ready" };

const TABS: Array<{ id: EstateTabId; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "sources", label: "Sources" },
  { id: "graph", label: "Graph" },
  { id: "attack-paths", label: "Attack paths" },
  { id: "coverage-map", label: "Coverage map" },
  { id: "reports", label: "Reports" },
];

export function EstateScreen({ user }: { user: MeUser }) {
  const [loadState, setLoadState] = useState<EstateLoadState>({ status: "loading" });
  const [projects, setProjects] = useState<EstateProjectRecord[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [activeTab, setActiveTab] = useState<EstateTabId>("overview");

  const [sources, setSources] = useState<EstateSourceRecord[]>([]);
  const [pathsData, setPathsData] = useState<EstateAttackPathsResponseRecord | null>(null);
  const [graphData, setGraphData] = useState<EstateGraphResponseRecord | null>(null);
  const [coverageData, setCoverageData] = useState<EstateCoverageMapResponseRecord | null>(null);
  const [exportResult, setExportResult] = useState<EstateExportRecord | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newEnv, setNewEnv] = useState<"hybrid" | "cloud" | "on_prem" | "multi_cloud">("hybrid");
  const [newSite, setNewSite] = useState("hq-dc1");
  const [newNetwork, setNewNetwork] = useState("10.0.0.0/16");
  const [newCrownKey, setNewCrownKey] = useState("server:core-db");
  const [newCrownName, setNewCrownName] = useState("Core Crown Jewel DB");

  const [submitting, setSubmitting] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchArtifactsPayload = useCallback(async (projectId: string) => {
    const srcResp = await listEstateSources(projectId);
    const [pathsRes, graphRes, covRes] = await Promise.allSettled([
      listEstateAttackPaths(projectId),
      getEstateGraph(projectId),
      getEstateCoverageMap(projectId),
    ]);
    return {
      sources: srcResp.items,
      pathsData: pathsRes.status === "fulfilled" ? pathsRes.value : null,
      graphData: graphRes.status === "fulfilled" ? graphRes.value : null,
      coverageData: covRes.status === "fulfilled" ? covRes.value : null,
    };
  }, []);

  const loadProjectArtifacts = useCallback(
    async (projectId: string) => {
      const payload = await fetchArtifactsPayload(projectId);
      setSources(payload.sources);
      setPathsData(payload.pathsData);
      setGraphData(payload.graphData);
      setCoverageData(payload.coverageData);
    },
    [fetchArtifactsPayload],
  );

  const fetchWorkspaceResult = useCallback(
    async (explicitProjectId?: string): Promise<{
      loadState: EstateLoadState;
      projects?: EstateProjectRecord[];
      activeId: string;
      sources: EstateSourceRecord[];
      pathsData: EstateAttackPathsResponseRecord | null;
      graphData: EstateGraphResponseRecord | null;
      coverageData: EstateCoverageMapResponseRecord | null;
    }> => {
      try {
        const listResp = await listEstateProjects();
        const items = listResp.items;
        const activeId =
          explicitProjectId && items.some((p) => p.id === explicitProjectId)
            ? explicitProjectId
            : (items[0]?.id ?? "");
        if (!activeId) {
          return {
            loadState: { status: "ready" },
            projects: items,
            activeId: "",
            sources: [],
            pathsData: null,
            graphData: null,
            coverageData: null,
          };
        }
        const artifacts = await fetchArtifactsPayload(activeId);
        return {
          loadState: { status: "ready" },
          projects: items,
          activeId,
          ...artifacts,
        };
      } catch (err) {
        const fallback = {
          activeId: "",
          sources: [],
          pathsData: null,
          graphData: null,
          coverageData: null,
        };
        if (err instanceof ApiError && err.status === 404) {
          return {
            ...fallback,
            loadState: {
              status: "disabled",
              message:
                "IT Estate module is disabled. Enable features.estate in backend configuration to model enterprise estates.",
            },
          };
        }
        if (err instanceof ApiError && err.status === 403) {
          return {
            ...fallback,
            loadState: { status: "forbidden", message: err.message },
          };
        }
        return {
          ...fallback,
          loadState: {
            status: "error",
            message: formatApiError(err, "Failed to load IT Estate workspace."),
          },
        };
      }
    },
    [fetchArtifactsPayload],
  );

  const refreshWorkspace = useCallback(
    async (explicitProjectId?: string) => {
      const res = await fetchWorkspaceResult(explicitProjectId);
      if (res.projects) {
        setProjects(res.projects);
        setSelectedProjectId(res.activeId);
        setSources(res.sources);
        setPathsData(res.pathsData);
        setGraphData(res.graphData);
        setCoverageData(res.coverageData);
      }
      setLoadState(res.loadState);
    },
    [fetchWorkspaceResult],
  );

  useEffect(() => {
    let cancelled = false;
    void fetchWorkspaceResult().then((res) => {
      if (cancelled) return;
      if (res.projects) {
        setProjects(res.projects);
        setSelectedProjectId(res.activeId);
        setSources(res.sources);
        setPathsData(res.pathsData);
        setGraphData(res.graphData);
        setCoverageData(res.coverageData);
      }
      setLoadState(res.loadState);
    });
    return () => {
      cancelled = true;
    };
  }, [fetchWorkspaceResult]);

  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? null;
  const opaqueNotice =
    activeProject?.opaque_app_notice ??
    pathsData?.opaque_app_notice ??
    ESTATE_OPAQUE_NOTICE_FALLBACK;

  const handleCreateProject = async () => {
    if (!newName.trim()) return;
    setSubmitting(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      const created = await createEstateProject({
        name: newName.trim(),
        scope: {
          sites: newSite.trim() ? [newSite.trim()] : [],
          networks: newNetwork.trim() ? [newNetwork.trim()] : [],
          accounts: [],
          environment_type: newEnv,
          crown_jewels: [
            {
              asset_key: newCrownKey.trim() || "server:core-db",
              name: newCrownName.trim() || "Core DB",
              criticality: "critical",
              data_classes: ["pii"],
            },
          ],
          data_classes: ["pii"],
        },
      });
      setCreateOpen(false);
      setNewName("");
      setActionMsg(`Created estate project ${created.name}.`);
      await refreshWorkspace(created.id);
    } catch (err) {
      setActionErr(formatApiError(err, "Failed to create estate project."));
    } finally {
      setSubmitting(false);
    }
  };

  if (loadState.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (loadState.status === "disabled") {
    return (
      <div
        data-testid="estate-disabled"
        className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-6"
      >
        <h2 className="m-0 text-base font-semibold text-ink">IT Estate Workspace</h2>
        <p className="tmp-prose m-0 text-sm text-ink-2">{loadState.message}</p>
      </div>
    );
  }

  if (loadState.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect IT Estate models"
      />
    );
  }

  if (loadState.status === "error") {
    return (
      <ErrorState
        message={loadState.message}
        onRetry={() => {
          setLoadState({ status: "loading" });
          void refreshWorkspace();
        }}
      />
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule pb-3">
        <div className="flex items-center gap-2">
          <Network size={20} aria-hidden="true" className="text-accent" />
          <h1 className="m-0 text-lg font-semibold text-ink">IT Estate Workspace</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {projects.length > 0 ? (
            <SelectField
              label="Active estate project"
              hideLabel
              value={selectedProjectId}
              onChange={(e) => {
                const nextId = e.target.value;
                setSelectedProjectId(nextId);
                setExportResult(null);
                if (nextId) {
                  void loadProjectArtifacts(nextId);
                }
              }}
              options={projects.map((p) => ({ value: p.id, label: p.name }))}
            />
          ) : null}
          <Button
            variant="primary"
            disabled={!canWrite}
            onClick={() => {
              setCreateOpen(true);
            }}
          >
            <Plus size={14} aria-hidden="true" />
            <span>New estate project</span>
          </Button>
        </div>
      </div>

      <Banner
        banner={{ type: "no-architectural-context", message: opaqueNotice }}
        variant="info"
      />

      {actionMsg ? (
        <div
          role="status"
          className="rounded-[var(--radius-control)] border border-sev-low bg-ok-bg px-3 py-2 text-sm text-ok-ink"
        >
          {actionMsg}
        </div>
      ) : null}

      {actionErr ? <ErrorState message={actionErr} /> : null}

      {!activeProject ? (
        <EmptyState
          sentence="No IT Estate projects exist yet. Create an estate scope to ingest firewall, identity, and cloud topology."
          actionLabel="New estate project"
          actionDisabled={!canWrite}
          onAction={() => {
            setCreateOpen(true);
          }}
        />
      ) : (
        <>
          <div role="tablist" aria-label="IT Estate sections" className="flex flex-wrap gap-1 border-b border-rule">
            {TABS.map((tab) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  role="tab"
                  type="button"
                  aria-selected={selected}
                  onClick={() => {
                    setActiveTab(tab.id);
                  }}
                  className={`min-h-8 cursor-pointer border-b-2 px-3 py-1.5 text-sm font-medium ${
                    selected
                      ? "border-accent text-ink"
                      : "border-transparent text-ink-2 hover:text-ink"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          <div role="tabpanel" aria-label={`${activeTab} panel`}>
            {activeTab === "overview" ? (
              <OverviewTabPanel
                project={activeProject}
                sourcesCount={sources.length}
                pathsData={pathsData}
                graphData={graphData}
                coverageData={coverageData}
              />
            ) : null}
            {activeTab === "sources" ? (
              <SourcesTabPanel
                sources={sources}
                canWrite={canWrite}
                submitting={submitting}
                onUploadSource={async (params: {
                  sourceKind: EstateSourceKind;
                  origin: ProvenanceOrigin;
                  file: File;
                }) => {
                  setSubmitting(true);
                  setActionErr(null);
                  setActionMsg(null);
                  try {
                    const created = await registerEstateSource({
                      projectId: activeProject.id,
                      ...params,
                    });
                    setActionMsg(`Registered ${created.filename} (${created.origin}).`);
                    await loadProjectArtifacts(activeProject.id);
                  } catch (err) {
                    setActionErr(formatApiError(err, "Failed to upload estate source."));
                  } finally {
                    setSubmitting(false);
                  }
                }}
                onRunAnalysis={async () => {
                  setSubmitting(true);
                  setActionErr(null);
                  setActionMsg(null);
                  try {
                    const run = await runEstateAnalysis(activeProject.id);
                    setActionMsg(
                      `Completed estate run (${String(run.nodes_count)} nodes, ${String(run.edges_count)} edges, ${String(run.conflicts.length)} conflicts).`,
                    );
                    await loadProjectArtifacts(activeProject.id);
                  } catch (err) {
                    setActionErr(formatApiError(err, "Failed to run estate analysis."));
                  } finally {
                    setSubmitting(false);
                  }
                }}
              />
            ) : null}
            {activeTab === "graph" ? <GraphTabPanel graphData={graphData} /> : null}
            {activeTab === "attack-paths" ? <AttackPathsTabPanel pathsData={pathsData} /> : null}
            {activeTab === "coverage-map" ? (
              <CoverageMapTabPanel coverageData={coverageData} />
            ) : null}
            {activeTab === "reports" ? (
              <ReportsTabPanel
                canWrite={canWrite}
                submitting={submitting}
                exportResult={exportResult}
                onGenerateExport={async (fmt: EstateExportFormat) => {
                  setSubmitting(true);
                  setActionErr(null);
                  setActionMsg(null);
                  try {
                    const exported = await createEstateExport(activeProject.id, fmt);
                    setExportResult(exported);
                    setActionMsg(`Generated ${exported.filename}.`);
                  } catch (err) {
                    setActionErr(formatApiError(err, "Failed to generate estate export."));
                  } finally {
                    setSubmitting(false);
                  }
                }}
              />
            ) : null}
          </div>
        </>
      )}

      <Dialog
        open={createOpen}
        title="New estate project"
        onClose={() => {
          setCreateOpen(false);
        }}
      >
        <div className="flex flex-col gap-3">
          <TextField
            label="Estate project name"
            value={newName}
            onChange={(e) => {
              setNewName(e.target.value);
            }}
            placeholder="Enterprise Hybrid Estate"
          />
          <SelectField
            label="Environment type"
            value={newEnv}
            onChange={(e) => {
              setNewEnv(e.target.value as "hybrid" | "cloud" | "on_prem" | "multi_cloud");
            }}
            options={[
              { value: "hybrid", label: "Hybrid" },
              { value: "cloud", label: "Cloud" },
              { value: "on_prem", label: "On-Premises" },
              { value: "multi_cloud", label: "Multi-Cloud" },
            ]}
          />
          <TextField
            label="Primary site"
            value={newSite}
            onChange={(e) => {
              setNewSite(e.target.value);
            }}
          />
          <TextField
            label="Primary network CIDR"
            value={newNetwork}
            onChange={(e) => {
              setNewNetwork(e.target.value);
            }}
          />
          <TextField
            label="Crown jewel asset key"
            value={newCrownKey}
            onChange={(e) => {
              setNewCrownKey(e.target.value);
            }}
          />
          <TextField
            label="Crown jewel name"
            value={newCrownName}
            onChange={(e) => {
              setNewCrownName(e.target.value);
            }}
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button
              variant="secondary"
              onClick={() => {
                setCreateOpen(false);
              }}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newName.trim() || submitting}
              onClick={() => {
                void handleCreateProject();
              }}
            >
              Create estate project
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}

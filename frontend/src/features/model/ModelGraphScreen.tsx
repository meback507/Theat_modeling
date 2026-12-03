import type { Edge, Node } from "@xyflow/react";
import { GitFork, Table as TableIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  EdgeSummaryRecord,
  GateFactSnapshot,
  GateNodeSnapshot,
  ModelVersionSummary,
  NodeDetailResponse,
} from "../../api/runs";
import {
  getVersionGraph,
  getVersionNodeDetail,
  getVersionSummary,
  listVersionFacts,
} from "../../api/runs";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, CheckboxField, SelectField } from "../../components/inputs/Controls";
import { PastaWorkflowPanel } from "../../components/projects/PastaWorkflowPanel";
import { ProvenanceGlyph } from "../../components/trust/ProvenanceGlyph";
import type { MeUser } from "../../design/types";
import type { CanvasNodeData } from "./elkLayout";
import { layoutModelGraph, summarizeNodeProvenance } from "./elkLayout";
import { ModelGraphCanvas } from "./ModelGraphCanvas";
import { NodeInspector } from "./NodeInspector";

type GraphLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      version: ModelVersionSummary;
      rawNodes: GateNodeSnapshot[];
      rawEdges: EdgeSummaryRecord[];
      facts: GateFactSnapshot[];
      flowNodes: Array<Node<CanvasNodeData>>;
      flowEdges: Edge[];
    };

export function ModelGraphScreen({
  projectId,
  versionId,
  user,
  onOpenGate,
  onOpenThreat,
}: {
  projectId: string;
  versionId: string;
  user: MeUser;
  onOpenGate: (versionId: string) => void;
  onOpenThreat: (threatId: string) => void;
}) {
  const [layerFilter, setLayerFilter] = useState("all");
  const [minConfidence, setMinConfidence] = useState("any");
  const [includeUnconfirmed, setIncludeUnconfirmed] = useState(true);
  const [viewMode, setViewMode] = useState<"graph" | "table" | "pasta">("graph");
  const [showMinimap, setShowMinimap] = useState(false);

  const [state, setState] = useState<GraphLoadState>({ status: "loading" });
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [nodeDetail, setNodeDetail] = useState<NodeDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchGraphBundle = useCallback(async (): Promise<GraphLoadState> => {
    try {
      const minConfVal = minConfidence === "any" ? null : Number(minConfidence);
      const [version, graph, factsResp] = await Promise.all([
        getVersionSummary(versionId),
        getVersionGraph(versionId, {
          layer: layerFilter === "all" ? null : layerFilter,
          minConfidence: Number.isFinite(minConfVal) ? minConfVal : null,
          includeUnconfirmed,
        }),
        listVersionFacts(versionId),
      ]);
      const laidOut = await layoutModelGraph(graph.nodes, graph.edges, factsResp.items);
      return {
        status: "ready",
        version,
        rawNodes: graph.nodes,
        rawEdges: graph.edges,
        facts: factsResp.items,
        flowNodes: laidOut.nodes,
        flowEdges: laidOut.edges,
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load model graph. Check connectivity and retry."),
      };
    }
  }, [versionId, layerFilter, minConfidence, includeUnconfirmed]);

  const reloadGraph = useCallback(async () => {
    const next = await fetchGraphBundle();
    setState(next);
  }, [fetchGraphBundle]);

  useEffect(() => {
    let cancelled = false;
    void fetchGraphBundle().then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchGraphBundle]);

  const inspectNode = useCallback(
    async (nodeId: string) => {
      setSelectedNodeId(nodeId);
      setDetailLoading(true);
      setDetailError(null);
      try {
        const detail = await getVersionNodeDetail(versionId, nodeId);
        setNodeDetail(detail);
      } catch (err) {
        setDetailError(formatApiError(err, "Failed to load node facts and evidence."));
      } finally {
        setDetailLoading(false);
      }
    },
    [versionId],
  );

  const factsByNode = useMemo(() => {
    const map = new Map<string, GateFactSnapshot[]>();
    if (state.status !== "ready") return map;
    for (const f of state.facts) {
      if (f.subject_kind === "node") {
        const list = map.get(f.subject_id) ?? [];
        list.push(f);
        map.set(f.subject_id, list);
      }
    }
    return map;
  }, [state]);

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this project's architecture model"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void reloadGraph();
        }}
      />
    );
  }

  const { version, rawNodes, rawEdges, flowNodes, flowEdges } = state;

  return (
    <section aria-label="Canonical threat model graph" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="m-0 text-base font-semibold text-ink">
            Model {version.label ?? version.id.slice(0, 8)}
          </h2>
          <span
            className={`rounded-[var(--radius-badge)] border px-2 py-0.5 text-xs font-medium ${
              version.is_confirmed
                ? "border-sev-low bg-ok-bg text-ok-ink"
                : "border-sev-medium bg-warn-bg text-warn-ink"
            }`}
          >
            {version.is_confirmed ? "Confirmed" : "Unconfirmed model"}
          </span>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            Project {projectId.slice(0, 8)} · {rawNodes.length} nodes · {rawEdges.length} edges
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant={viewMode === "graph" ? "primary" : "secondary"}
            onClick={() => {
              setViewMode("graph");
            }}
          >
            <GitFork size={13} aria-hidden="true" />
            <span>Graph view</span>
          </Button>
          <Button
            size="sm"
            variant={viewMode === "table" ? "primary" : "secondary"}
            onClick={() => {
              setViewMode("table");
            }}
          >
            <TableIcon size={13} aria-hidden="true" />
            <span>Table view</span>
          </Button>
          <Button
            size="sm"
            variant={viewMode === "pasta" ? "primary" : "secondary"}
            onClick={() => {
              setViewMode("pasta");
            }}
          >
            <span>PASTA Stages</span>
          </Button>
        </div>
      </div>

      {!version.is_confirmed ? (
        <Banner
          variant="warn"
          banner={{
            type: "unconfirmed-model",
            message:
              "Unconfirmed model: confirmation gate has open items or was skipped. Dashed edges mark unconfirmed assumptions.",
            actionLabel: "Open gate",
            onAction: () => {
              onOpenGate(version.id);
            },
          }}
        />
      ) : null}

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to edit node facts inside the inspector.",
          }}
        />
      ) : null}

      <div className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 md:grid-cols-4">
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
            { value: "deployment", label: "Deployment environment" },
            { value: "operations", label: "Operations" },
            { value: "ai_components", label: "AI components" },
          ]}
        />
        <SelectField
          label="Min confidence"
          value={minConfidence}
          onChange={(e) => {
            setMinConfidence(e.target.value);
          }}
          options={[
            { value: "any", label: "Any confidence" },
            { value: "0.4", label: ">= 0.40" },
            { value: "0.7", label: ">= 0.70" },
            { value: "0.9", label: ">= 0.90" },
          ]}
        />
        <div className="flex items-end pb-1">
          <CheckboxField
            label="Show unconfirmed"
            checked={includeUnconfirmed}
            onChange={(e) => {
              setIncludeUnconfirmed(e.target.checked);
            }}
          />
        </div>
        <div className="flex items-end pb-1">
          <CheckboxField
            label="Minimap"
            checked={showMinimap}
            onChange={(e) => {
              setShowMinimap(e.target.checked);
            }}
          />
        </div>
      </div>

      {viewMode === "pasta" ? (
        <PastaWorkflowPanel versionId={versionId} />
      ) : rawNodes.length === 0 ? (
        <EmptyState
          sentence="No model nodes discovered for the active filters. Reset filters or inspect pending gate items."
          actionLabel="Reset filters"
          onAction={() => {
            setLayerFilter("all");
            setMinConfidence("any");
            setIncludeUnconfirmed(true);
          }}
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-8">
            {viewMode === "graph" ? (
              <ModelGraphCanvas
                nodes={flowNodes}
                edges={flowEdges}
                showMinimap={showMinimap}
                onSelectNode={(nodeId) => {
                  void inspectNode(nodeId);
                }}
              />
            ) : (
              <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                      <th scope="col" className="px-3 py-2">
                        Provenance
                      </th>
                      <th scope="col" className="px-3 py-2">
                        Node
                      </th>
                      <th scope="col" className="px-3 py-2">
                        Type
                      </th>
                      <th scope="col" className="px-3 py-2">
                        Layer
                      </th>
                      <th scope="col" className="px-3 py-2 text-right">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rawNodes.map((n) => {
                      const prov = summarizeNodeProvenance(factsByNode.get(n.id) ?? []);
                      return (
                        <tr
                          key={n.id}
                          className={`border-b border-rule last:border-b-0 ${
                            selectedNodeId === n.id ? "bg-accent-weak" : ""
                          }`}
                        >
                          <td className="px-3 py-2">
                            <ProvenanceGlyph
                              source={prov.source}
                              confidence={prov.confidence}
                              status={prov.status}
                              size={14}
                            />
                          </td>
                          <td className="px-3 py-2 font-medium text-ink">{n.name}</td>
                          <td className="px-3 py-2 capitalize text-ink-2">
                            {n.type.replace(/_/g, " ")}
                          </td>
                          <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                            {n.layer ?? "—"}
                          </td>
                          <td className="px-3 py-2 text-right">
                            <Button
                              size="sm"
                              variant="secondary"
                              aria-label={`Inspect ${n.name}`}
                              onClick={() => {
                                void inspectNode(n.id);
                              }}
                            >
                              Inspect
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="lg:col-span-4">
            <NodeInspector
              detail={nodeDetail}
              loading={detailLoading}
              errorMessage={detailError}
              canEditFacts={canWrite}
              onClose={() => {
                setSelectedNodeId(null);
                setNodeDetail(null);
              }}
              onOpenThreat={onOpenThreat}
              onFactUpdated={async () => {
                if (selectedNodeId) {
                  await inspectNode(selectedNodeId);
                }
                await reloadGraph();
              }}
            />
          </div>
        </div>
      )}
    </section>
  );
}

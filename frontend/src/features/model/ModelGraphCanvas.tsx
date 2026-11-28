import type { Edge, Node, NodeProps } from "@xyflow/react";
import {
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Database, Globe, Server, Shield, User } from "lucide-react";
import { ProvenanceGlyph } from "../../components/trust/ProvenanceGlyph";
import type { CanvasNodeData } from "./elkLayout";

function NodeTypeIcon({ nodeType }: { nodeType: string }) {
  const lower = nodeType.toLowerCase();
  if (lower.includes("datastore") || lower.includes("db")) {
    return <Database size={14} aria-hidden="true" className="text-accent shrink-0" />;
  }
  if (lower.includes("actor") || lower.includes("user")) {
    return <User size={14} aria-hidden="true" className="text-src-human shrink-0" />;
  }
  if (lower.includes("entry") || lower.includes("endpoint") || lower.includes("gateway")) {
    return <Globe size={14} aria-hidden="true" className="text-src-det shrink-0" />;
  }
  if (lower.includes("boundary")) {
    return <Shield size={14} aria-hidden="true" className="text-ink-2 shrink-0" />;
  }
  return <Server size={14} aria-hidden="true" className="text-src-det shrink-0" />;
}

function TrustBoundaryGroupNode({ data }: NodeProps<Node<CanvasNodeData>>) {
  return (
    <div className="h-full w-full rounded-[var(--radius-float)] border-2 border-dashed border-rule bg-surface-subtle/50 p-2">
      <div className="flex items-center gap-1.5 text-xs font-semibold text-ink-2">
        <NodeTypeIcon nodeType={data.snapshot.type} />
        <span>{data.snapshot.name}</span>
      </div>
    </div>
  );
}

function ModelEntityNode({ data, selected }: NodeProps<Node<CanvasNodeData>>) {
  const { snapshot, provenance } = data;
  const isDatastore = snapshot.type.toLowerCase().includes("datastore");
  const isActor = snapshot.type.toLowerCase().includes("actor");

  const borderClass = selected
    ? "border-accent ring-2 ring-accent/30"
    : isDatastore
      ? "border-rule border-b-4 border-b-accent"
      : isActor
        ? "border-rule rounded-full"
        : "border-rule";

  return (
    <div
      className={`flex min-w-44 flex-col gap-1 rounded-[var(--radius-control)] border bg-surface px-3 py-2 text-left shadow-sm ${borderClass}`}
    >
      <Handle type="target" position={Position.Left} />
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 min-w-0">
          <NodeTypeIcon nodeType={snapshot.type} />
          <span className="text-xs font-semibold text-ink truncate">{snapshot.name}</span>
        </div>
        <ProvenanceGlyph
          source={provenance.source}
          confidence={provenance.confidence}
          status={provenance.status}
          size={13}
        />
      </div>
      <div className="flex items-center justify-between gap-2 text-xs text-ink-2">
        <span className="capitalize">{snapshot.type.replace(/_/g, " ")}</span>
        {typeof snapshot.attrs["data_class"] === "string" ? (
          <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-1 text-warn-ink">
            {snapshot.attrs["data_class"]}
          </span>
        ) : null}
      </div>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

const NODE_TYPES = {
  trustBoundary: TrustBoundaryGroupNode,
  modelEntity: ModelEntityNode,
};

export function ModelGraphCanvas({
  nodes,
  edges,
  showMinimap,
  onSelectNode,
}: {
  nodes: Array<Node<CanvasNodeData>>;
  edges: Edge[];
  showMinimap: boolean;
  onSelectNode: (nodeId: string) => void;
}) {
  return (
    <div
      data-testid="model-graph-canvas"
      className="h-96 w-full overflow-hidden rounded-[var(--radius-control)] border border-rule bg-paper"
    >
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={NODE_TYPES}
        fitView
        nodesDraggable={false}
        onNodeClick={(_ev, node) => {
          onSelectNode(node.id);
        }}
      >
        <Background />
        <Controls showInteractive={false} />
        {showMinimap ? <MiniMap /> : null}
      </ReactFlow>
    </div>
  );
}

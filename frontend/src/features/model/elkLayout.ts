import type { Edge, Node } from "@xyflow/react";
import ELK from "elkjs/lib/elk.bundled.js";
import type {
  EdgeSummaryRecord,
  GateFactSnapshot,
  GateNodeSnapshot,
} from "../../api/runs";
import type { FactStatus, SourceType } from "../../design/types";

export interface NodeProvenanceSummary {
  source: SourceType;
  confidence: number;
  status: FactStatus;
  hasUnconfirmed: boolean;
}

export interface CanvasNodeData extends Record<string, unknown> {
  snapshot: GateNodeSnapshot;
  provenance: NodeProvenanceSummary;
}

const elk = new ELK();

export function summarizeNodeProvenance(facts: GateFactSnapshot[]): NodeProvenanceSummary {
  if (facts.length === 0) {
    return {
      source: "deterministic",
      confidence: 0.5,
      status: "unknown",
      hasUnconfirmed: true,
    };
  }
  let weakest = facts[0];
  let hasUnconfirmed = false;
  for (const fact of facts) {
    if (fact.status !== "confirmed") {
      hasUnconfirmed = true;
    }
    if (weakest && fact.confidence < weakest.confidence) {
      weakest = fact;
    }
  }
  const target = weakest ?? facts[0];
  if (!target) {
    return { source: "deterministic", confidence: 0.5, status: "unknown", hasUnconfirmed: true };
  }
  return {
    source: target.source_type,
    confidence: target.confidence,
    status: target.status,
    hasUnconfirmed,
  };
}

function buildFallbackFlowGraph(
  apiNodes: GateNodeSnapshot[],
  apiEdges: EdgeSummaryRecord[],
  factsByNode: Map<string, GateFactSnapshot[]>,
): { nodes: Array<Node<CanvasNodeData>>; edges: Edge[] } {
  const boundaryChildren = new Map<string, GateNodeSnapshot[]>();
  const topLevelNodes: GateNodeSnapshot[] = [];

  for (const n of apiNodes) {
    if (n.parent_node_id && apiNodes.some((p) => p.id === n.parent_node_id)) {
      const list = boundaryChildren.get(n.parent_node_id) ?? [];
      list.push(n);
      boundaryChildren.set(n.parent_node_id, list);
    } else {
      topLevelNodes.push(n);
    }
  }

  const flowNodes: Array<Node<CanvasNodeData>> = [];
  let cursorX = 24;
  for (const root of topLevelNodes) {
    const children = boundaryChildren.get(root.id) ?? [];
    const isGroup = root.type === "trust_boundary" || children.length > 0;
    const prov = summarizeNodeProvenance(factsByNode.get(root.id) ?? []);
    if (isGroup) {
      const cols = Math.max(1, Math.min(2, children.length));
      const rows = Math.max(1, Math.ceil(children.length / cols));
      const groupWidth = Math.max(260, cols * 230 + 40);
      const groupHeight = Math.max(150, rows * 96 + 64);
      flowNodes.push({
        id: root.id,
        type: "trustBoundary",
        position: { x: cursorX, y: 24 },
        initialWidth: groupWidth,
        initialHeight: groupHeight,
        style: { width: groupWidth, height: groupHeight },
        data: { snapshot: root, provenance: prov },
      });
      children.forEach((child, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        flowNodes.push({
          id: child.id,
          type: "modelEntity",
          parentId: root.id,
          extent: "parent",
          position: { x: 20 + col * 230, y: 48 + row * 92 },
          initialWidth: 204,
          initialHeight: 72,
          data: {
            snapshot: child,
            provenance: summarizeNodeProvenance(factsByNode.get(child.id) ?? []),
          },
        });
      });
      cursorX += groupWidth + 48;
    } else {
      flowNodes.push({
        id: root.id,
        type: "modelEntity",
        position: { x: cursorX, y: 60 },
        initialWidth: 204,
        initialHeight: 72,
        data: { snapshot: root, provenance: prov },
      });
      cursorX += 248;
    }
  }

  const nodeUnconfirmed = new Map<string, boolean>();
  for (const fn of flowNodes) {
    nodeUnconfirmed.set(fn.id, fn.data.provenance.hasUnconfirmed);
  }

  const flowEdges: Edge[] = apiEdges.map((edge) => {
    const confirmedAttr = edge.attrs["confirmed"];
    const unconfirmed =
      confirmedAttr === false ||
      Boolean(nodeUnconfirmed.get(edge.src_node_id)) ||
      Boolean(nodeUnconfirmed.get(edge.dst_node_id));
    const proto = typeof edge.attrs["protocol"] === "string" ? edge.attrs["protocol"] : edge.type;
    return {
      id: edge.id,
      source: edge.src_node_id,
      target: edge.dst_node_id,
      label: proto,
      style: unconfirmed ? { strokeDasharray: "6 4", stroke: "var(--ink-2)" } : { stroke: "var(--accent)" },
    };
  });

  return { nodes: flowNodes, edges: flowEdges };
}

export async function layoutModelGraph(
  apiNodes: GateNodeSnapshot[],
  apiEdges: EdgeSummaryRecord[],
  facts: GateFactSnapshot[],
): Promise<{ nodes: Array<Node<CanvasNodeData>>; edges: Edge[] }> {
  const factsByNode = new Map<string, GateFactSnapshot[]>();
  for (const fact of facts) {
    if (fact.subject_kind === "node") {
      const arr = factsByNode.get(fact.subject_id) ?? [];
      arr.push(fact);
      factsByNode.set(fact.subject_id, arr);
    }
  }

  const base = buildFallbackFlowGraph(apiNodes, apiEdges, factsByNode);
  if (apiNodes.length === 0) {
    return base;
  }

  try {
    const validIds = new Set(apiNodes.map((n) => n.id));
    const rootIds = new Set(
      apiNodes
        .filter((n) => !n.parent_node_id || !validIds.has(n.parent_node_id))
        .map((n) => n.id),
    );
    const childrenByParent = new Map<string, GateNodeSnapshot[]>();
    for (const n of apiNodes) {
      if (n.parent_node_id && validIds.has(n.parent_node_id)) {
        const list = childrenByParent.get(n.parent_node_id) ?? [];
        list.push(n);
        childrenByParent.set(n.parent_node_id, list);
      }
    }

    const elkGraph = {
      id: "root",
      layoutOptions: {
        "elk.algorithm": "layered",
        "elk.direction": "RIGHT",
        "elk.spacing.nodeNode": "36",
        "elk.layered.spacing.nodeNodeBetweenLayers": "64",
      },
      children: apiNodes
        .filter((n) => rootIds.has(n.id))
        .map((root) => {
          const kids = childrenByParent.get(root.id) ?? [];
          if (kids.length > 0 || root.type === "trust_boundary") {
            return {
              id: root.id,
              layoutOptions: {
                "elk.padding": "[top=44,left=20,bottom=20,right=20]",
              },
              children: kids.map((k) => ({ id: k.id, width: 204, height: 72 })),
              width: kids.length === 0 ? 240 : undefined,
              height: kids.length === 0 ? 120 : undefined,
            };
          }
          return { id: root.id, width: 204, height: 72 };
        }),
      edges: apiEdges
        .filter((e) => validIds.has(e.src_node_id) && validIds.has(e.dst_node_id))
        .map((e) => ({ id: e.id, sources: [e.src_node_id], targets: [e.dst_node_id] })),
    };

    const laidOut = await elk.layout(elkGraph);
    const posMap = new Map<string, { x: number; y: number; width?: number; height?: number }>();
    for (const child of laidOut.children ?? []) {
      posMap.set(child.id, {
        x: child.x ?? 0,
        y: child.y ?? 0,
        width: child.width,
        height: child.height,
      });
      for (const grand of child.children ?? []) {
        posMap.set(grand.id, {
          x: grand.x ?? 20,
          y: grand.y ?? 44,
          width: grand.width,
          height: grand.height,
        });
      }
    }

    return {
      nodes: base.nodes.map((node) => {
        const coords = posMap.get(node.id);
        if (!coords) return node;
        const isGroup = node.type === "trustBoundary";
        return {
          ...node,
          position: { x: coords.x, y: coords.y },
          ...(isGroup && coords.width && coords.height
            ? {
                initialWidth: coords.width,
                initialHeight: coords.height,
                style: { width: coords.width, height: coords.height },
              }
            : {}),
        };
      }),
      edges: base.edges,
    };
  } catch {
    return base;
  }
}

import { GitBranch } from "lucide-react";
import { useState } from "react";
import { formatApiError } from "../../api/client";
import type { AttackTreeNode, ThreatAttackTreeResponse } from "../../api/threats";
import { getThreatAttackTree } from "../../api/threats";
import { EmptyState, ErrorState, Skeleton } from "../../components/feedback/Feedback";
import { Button } from "../../components/inputs/Controls";

function kindBadgeLabel(kind: AttackTreeNode["kind"]): string {
  if (kind === "and_gate") return "AND Gate";
  if (kind === "or_gate") return "OR Gate";
  if (kind === "leaf_condition") return "Condition";
  if (kind === "mitigation") return "Mitigation";
  return "Goal";
}

function statusClass(status: AttackTreeNode["status"]): string {
  if (status === "mitigated") return "border-sev-low bg-ok-bg text-ok-ink";
  if (status === "unknown") return "border-sev-medium bg-warn-bg text-warn-ink";
  return "border-sev-high bg-danger-bg text-danger-ink";
}

function AttackTreeBranch({ node, depth = 0 }: { node: AttackTreeNode; depth?: number }) {
  return (
    <li className={depth > 0 ? "border-l border-rule pl-3" : ""}>
      <div className="flex flex-col gap-1 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle p-2">
        <div className="flex flex-wrap items-center justify-between gap-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="rounded-[var(--radius-badge)] border border-rule bg-surface px-1.5 py-0.5 text-[11px] font-semibold text-ink-2">
              {kindBadgeLabel(node.kind)}
            </span>
            <span className="text-xs font-medium text-ink">{node.label}</span>
          </div>
          <span
            className={`rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-[11px] font-medium capitalize ${statusClass(node.status)}`}
          >
            {node.status}
          </span>
        </div>

        {(node.fact_keys.length > 0 || node.evidence_refs.length > 0 || node.control_id) ? (
          <div className="tmp-mono-tabular flex flex-wrap gap-2 text-[11px] text-ink-2">
            {node.fact_keys.length > 0 ? (
              <span>Facts: {node.fact_keys.join(", ")}</span>
            ) : null}
            {node.evidence_refs.length > 0 ? (
              <span>Evidence: {node.evidence_refs.join(", ")}</span>
            ) : null}
            {node.control_id ? <span>Control: {node.control_id}</span> : null}
          </div>
        ) : null}
      </div>

      {node.children.length > 0 ? (
        <ul className="m-0 mt-1.5 flex list-none flex-col gap-1.5 p-0">
          {node.children.map((child) => (
            <AttackTreeBranch key={child.node_id} node={child} depth={depth + 1} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

export function AttackTreePanel({ threatId }: { threatId: string | null }) {
  const [status, setStatus] = useState<"idle" | "loading" | "error" | "ready">("idle");
  const [tree, setTree] = useState<ThreatAttackTreeResponse | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [showMermaid, setShowMermaid] = useState(false);
  const [loadedThreatId, setLoadedThreatId] = useState<string | null>(null);

  if (!threatId) {
    return (
      <EmptyState
        sentence="Select a threat in the register to derive and inspect its grounded AND/OR attack tree."
        actionLabel="Select a threat"
        actionDisabled
      />
    );
  }

  const effectiveStatus = loadedThreatId === threatId ? status : "idle";
  const effectiveTree = loadedThreatId === threatId ? tree : null;

  const loadTree = async () => {
    setLoadedThreatId(threatId);
    setStatus("loading");
    setErrorMessage(null);
    try {
      const resp = await getThreatAttackTree(threatId);
      setTree(resp);
      setStatus("ready");
    } catch (err) {
      setErrorMessage(formatApiError(err, "Unable to derive attack tree for this threat."));
      setStatus("error");
    }
  };

  return (
    <div className="flex flex-col gap-2 border-t border-rule pt-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 font-semibold uppercase tracking-wide text-ink-2">
          <GitBranch size={13} aria-hidden="true" />
          <span>Attack tree (AND/OR)</span>
        </span>
        <div className="flex items-center gap-1.5">
          {effectiveStatus === "ready" && effectiveTree ? (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setShowMermaid((v) => !v);
              }}
            >
              {showMermaid ? "Hide Mermaid" : "Show Mermaid"}
            </Button>
          ) : null}
          <Button
            size="sm"
            variant="secondary"
            disabled={effectiveStatus === "loading"}
            onClick={() => {
              void loadTree();
            }}
          >
            {effectiveStatus === "loading"
              ? "Deriving tree..."
              : effectiveStatus === "ready"
                ? "Refresh attack tree"
                : "Load attack tree"}
          </Button>
        </div>
      </div>

      {effectiveStatus === "idle" ? (
        <p className="m-0 text-ink-2">
          Derives AND/OR attack paths exclusively from verified facts, controls, and unknown gaps.
        </p>
      ) : null}

      {effectiveStatus === "loading" ? <Skeleton rows={3} /> : null}

      {effectiveStatus === "error" ? (
        <ErrorState
          message={errorMessage ?? "Attack tree unavailable."}
          onRetry={() => {
            void loadTree();
          }}
        />
      ) : null}

      {effectiveStatus === "ready" && effectiveTree ? (
        <div className="flex flex-col gap-2">
          <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
            <AttackTreeBranch node={effectiveTree.root} />
          </ul>
          {showMermaid ? (
            <pre className="tmp-mono-tabular m-0 overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface p-2 text-[11px] text-ink">
              {effectiveTree.mermaid_diagram}
            </pre>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

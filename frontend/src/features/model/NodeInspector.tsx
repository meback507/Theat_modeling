import { Edit3, Lock, ShieldAlert, X } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useState } from "react";
import type { EvidenceSnapshot, NodeDetailResponse } from "../../api/runs";
import { patchFact } from "../../api/runs";
import { EvidenceViewer } from "../../components/evidence/EvidenceViewer";
import { ErrorState, Skeleton } from "../../components/feedback/Feedback";
import { Button, TextField } from "../../components/inputs/Controls";
import {
  ConfidenceMeter,
  EvidenceChip,
  ProvenanceGlyph,
  UnknownPattern,
} from "../../components/trust/ProvenanceGlyph";
import type { EvidenceItem, EvidenceKind } from "../../design/types";

function toEvidenceItem(snap: EvidenceSnapshot): EvidenceItem {
  const map: Record<string, EvidenceKind> = {
    file: "file",
    diagram: "diagram",
    document: "document",
    answer: "answer",
    scanner: "scanner",
  };
  return {
    kind: map[snap.kind] ?? "file",
    ref: snap.ref,
    range: snap.range ?? undefined,
    excerpt: snap.excerpt_redacted ?? undefined,
  };
}

function parseFactDraft(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  return trimmed;
}

export function NodeInspector({
  detail,
  loading,
  errorMessage,
  canEditFacts,
  onClose,
  onOpenThreat,
  onFactUpdated,
}: {
  detail: NodeDetailResponse | null;
  loading: boolean;
  errorMessage: string | null;
  canEditFacts: boolean;
  onClose: () => void;
  onOpenThreat: (threatId: string) => void;
  onFactUpdated: () => Promise<void>;
}) {
  const [editingFactId, setEditingFactId] = useState<string | null>(null);
  const [draftVal, setDraftVal] = useState("");
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [selectedEvIdx, setSelectedEvIdx] = useState(0);

  if (loading) {
    return (
      <aside
        data-testid="node-inspector"
        aria-label="Node inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3"
      >
        <Skeleton rows={4} />
      </aside>
    );
  }

  if (errorMessage) {
    return (
      <aside
        data-testid="node-inspector"
        aria-label="Node inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3"
      >
        <ErrorState message={errorMessage} />
      </aside>
    );
  }

  if (!detail) {
    return (
      <aside
        data-testid="node-inspector"
        aria-label="Node inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3 text-xs text-ink-2"
      >
        Select any graph node or table row to inspect facts, provenance, evidence, and linked threats.
      </aside>
    );
  }

  const activeEv = detail.evidence[selectedEvIdx] ?? detail.evidence[0] ?? null;

  const handleSaveFact = async (ev: SyntheticEvent<HTMLFormElement>, factId: string) => {
    ev.preventDefault();
    setSaving(true);
    setSaveError(null);
    try {
      await patchFact(factId, parseFactDraft(draftVal));
      setEditingFactId(null);
      await onFactUpdated();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Failed to save edited fact.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <aside
      data-testid="node-inspector"
      aria-label="Node inspector"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3"
    >
      <div className="flex items-start justify-between gap-2 border-b border-rule pb-2">
        <div className="min-w-0">
          <h3 className="m-0 text-sm font-semibold text-ink truncate">{detail.node.name}</h3>
          <p className="tmp-mono-tabular m-0 text-xs text-ink-2 truncate">
            {detail.node.type} · {detail.node.stable_key}
          </p>
        </div>
        <Button size="sm" variant="ghost" aria-label="Close node inspector" onClick={onClose}>
          <X size={14} aria-hidden="true" />
        </Button>
      </div>

      {saveError ? <ErrorState message={saveError} /> : null}

      <div className="flex flex-col gap-2">
        <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
          Facts ({detail.facts.length})
        </span>
        {detail.facts.length === 0 ? (
          <p className="m-0 text-xs text-ink-2">No facts attached directly to this node.</p>
        ) : (
          <ul className="m-0 flex list-none flex-col gap-2 p-0">
            {detail.facts.map((fact) => (
              <li
                key={fact.id}
                className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <ProvenanceGlyph
                      source={fact.source_type}
                      confidence={fact.confidence}
                      status={fact.status}
                      size={14}
                    />
                    <span className="tmp-mono-tabular font-medium text-ink truncate">
                      {fact.key}
                    </span>
                  </div>
                  <div className="flex items-center gap-1">
                    {fact.locked ? (
                      <Lock size={11} aria-hidden="true" className="text-accent" />
                    ) : null}
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Edit ${fact.key}`}
                      disabled={!canEditFacts}
                      onClick={() => {
                        setEditingFactId(fact.id);
                        setDraftVal(String(fact.value));
                      }}
                    >
                      <Edit3 size={12} aria-hidden="true" />
                    </Button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="tmp-mono-tabular text-ink">{String(fact.value)}</span>
                  <ConfidenceMeter confidence={fact.confidence} />
                </div>

                {fact.status === "unknown" || (fact.searched && fact.searched.length > 0) ? (
                  <UnknownPattern
                    label={fact.status === "unknown" ? "Unknown" : "Checked"}
                    searched={fact.searched ?? []}
                  />
                ) : null}

                {editingFactId === fact.id ? (
                  <form
                    onSubmit={(ev) => {
                      void handleSaveFact(ev, fact.id);
                    }}
                    className="mt-1 flex items-end gap-2"
                  >
                    <div className="flex-1">
                      <TextField
                        label="Fact value"
                        value={draftVal}
                        onChange={(e) => {
                          setDraftVal(e.target.value);
                        }}
                      />
                    </div>
                    <Button type="submit" size="sm" variant="primary" disabled={saving}>
                      {saving ? "Saving..." : "Save fact"}
                    </Button>
                  </form>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="flex flex-col gap-2 border-t border-rule pt-2">
        <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
          Evidence ({detail.evidence.length})
        </span>
        {detail.evidence.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {detail.evidence.map((evItem, idx) => (
              <EvidenceChip
                key={`${evItem.ref}-${String(idx)}`}
                evidence={toEvidenceItem(evItem)}
                onInspect={() => {
                  setSelectedEvIdx(idx);
                }}
              />
            ))}
          </div>
        ) : null}
        <EvidenceViewer
          evidence={activeEv ? toEvidenceItem(activeEv) : null}
          emptyMessage="No file or diagram evidence pointers stored for this node."
        />
      </div>

      <div className="flex flex-col gap-1.5 border-t border-rule pt-2">
        <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
          Linked threats ({detail.linked_threat_ids.length})
        </span>
        {detail.linked_threat_ids.length === 0 ? (
          <p className="m-0 text-xs text-ink-2">No threats linked to this element yet.</p>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {detail.linked_threat_ids.map((tid) => (
              <Button
                key={tid}
                size="sm"
                variant="secondary"
                onClick={() => {
                  onOpenThreat(tid);
                }}
              >
                <ShieldAlert size={12} aria-hidden="true" />
                <span className="tmp-mono-tabular">{tid.slice(0, 8)}</span>
              </Button>
            ))}
          </div>
        )}
      </div>
    </aside>
  );
}

import {
  ArrowLeft,
  Check,
  CheckCheck,
  Edit3,
  HelpCircle,
  Lock,
  RotateCcw,
  ShieldAlert,
  SkipForward,
  XCircle,
} from "lucide-react";
import type { KeyboardEvent, SyntheticEvent } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  EvidenceSnapshot,
  GateAction,
  GateApproveResponse,
  GateFactSnapshot,
  GateItemRecord,
  GateQueueResponse,
} from "../../api/runs";
import {
  approveGate,
  bulkConfirmGate,
  getGateQueue,
  listVersionFacts,
  resolveGateItem,
} from "../../api/runs";
import { EvidenceViewer } from "../../components/evidence/EvidenceViewer";
import {
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, Kbd, TextField } from "../../components/inputs/Controls";
import {
  ConfidenceMeter,
  EvidenceChip,
  ProvenanceGlyph,
  UnknownPattern,
} from "../../components/trust/ProvenanceGlyph";
import type { EvidenceItem, EvidenceKind, MeUser } from "../../design/types";

type GateLoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      queue: GateQueueResponse;
      nodeFacts: GateFactSnapshot[];
    };

function toEvidenceItem(snap: EvidenceSnapshot): EvidenceItem {
  const kindMap: Record<string, EvidenceKind> = {
    file: "file",
    diagram: "diagram",
    document: "document",
    answer: "answer",
    scanner: "scanner",
  };
  return {
    kind: kindMap[snap.kind] ?? "file",
    ref: snap.ref,
    range: snap.range ?? undefined,
    excerpt: snap.excerpt_redacted ?? undefined,
  };
}

function parseEditValue(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) return Number(trimmed);
  if (
    (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    try {
      return JSON.parse(trimmed) as unknown;
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

export function ConfirmationGateScreen({
  projectId,
  versionId,
  user,
  onBack,
  onApproved,
}: {
  projectId: string;
  versionId: string;
  user: MeUser;
  onBack: () => void;
  onApproved: (result: GateApproveResponse) => void;
}) {
  const [state, setState] = useState<GateLoadState>({ status: "loading" });
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [selectedEvidenceIndex, setSelectedEvidenceIndex] = useState(0);
  const [undoToken, setUndoToken] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [rejectOpen, setRejectOpen] = useState(false);
  const [skipOpen, setSkipOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const [editDraft, setEditDraft] = useState("");
  const [editNote, setEditNote] = useState("");

  const queueButtonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const fetchGateData = useCallback(
    async (targetIdx: number): Promise<GateLoadState> => {
      try {
        const queue = await getGateQueue(versionId);
        const boundedIdx =
          queue.items.length > 0 ? Math.min(Math.max(0, targetIdx), queue.items.length - 1) : 0;
        const activeItem = queue.items[boundedIdx];
        let nodeFacts: GateFactSnapshot[] = [];
        if (activeItem?.node_id) {
          const factsResp = await listVersionFacts(versionId, { subjectId: activeItem.node_id });
          nodeFacts = factsResp.items;
        }
        return { status: "ready", queue, nodeFacts };
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          return { status: "forbidden", message: err.message };
        }
        return {
          status: "error",
          message: formatApiError(err, "Unable to load confirmation gate queue. Retry."),
        };
      }
    },
    [versionId],
  );

  const reload = useCallback(
    async (nextIdx = selectedIndex) => {
      const next = await fetchGateData(nextIdx);
      setState(next);
    },
    [fetchGateData, selectedIndex],
  );

  useEffect(() => {
    let cancelled = false;
    void fetchGateData(0).then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchGateData]);

  const activeItem: GateItemRecord | null =
    state.status === "ready" ? (state.queue.items[selectedIndex] ?? state.queue.items[0] ?? null) : null;

  const selectQueueIndex = async (idx: number) => {
    if (state.status !== "ready" || state.queue.items.length === 0) return;
    const bounded = Math.max(0, Math.min(state.queue.items.length - 1, idx));
    setSelectedIndex(bounded);
    setSelectedEvidenceIndex(0);
    setEditing(false);
    queueButtonRefs.current[bounded]?.focus();
    const targetItem = state.queue.items[bounded];
    if (targetItem?.node_id) {
      try {
        const factsResp = await listVersionFacts(versionId, { subjectId: targetItem.node_id });
        setState((prev) => (prev.status === "ready" ? { ...prev, nodeFacts: factsResp.items } : prev));
      } catch {
        // Non-blocking secondary node facts lookup
      }
    }
  };

  const handleResolve = async (
    action: GateAction,
    options?: { value?: unknown; note?: string },
  ) => {
    if (!activeItem || !canWrite) return;
    setBusy(true);
    setActionError(null);
    try {
      await resolveGateItem(activeItem.id, {
        action,
        ...(options?.value !== undefined ? { value: options.value } : {}),
        ...(options?.note !== undefined ? { note: options.note } : {}),
      });
      setEditing(false);
      await reload(selectedIndex);
    } catch (err) {
      setActionError(formatApiError(err, `Failed to apply "${action}" resolution.`));
    } finally {
      setBusy(false);
    }
  };

  const handleBulkConfirm = async () => {
    if (!canWrite) return;
    setBusy(true);
    setActionError(null);
    try {
      const resp = await bulkConfirmGate(versionId, { min_confidence: 0.85 });
      setUndoToken(resp.undo_token);
      await reload(selectedIndex);
    } catch (err) {
      setActionError(formatApiError(err, "Bulk confirm high-confidence items failed."));
    } finally {
      setBusy(false);
    }
  };

  const handleUndoBulk = async () => {
    if (!canWrite || !undoToken) return;
    setBusy(true);
    setActionError(null);
    try {
      await bulkConfirmGate(versionId, { undo_token: undoToken });
      setUndoToken(null);
      await reload(selectedIndex);
    } catch (err) {
      setActionError(formatApiError(err, "Undo bulk confirm expired or failed."));
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async (skip: boolean) => {
    if (!canWrite) return;
    setBusy(true);
    setActionError(null);
    try {
      const resp = await approveGate(versionId, skip);
      onApproved(resp);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to approve confirmation gate."));
    } finally {
      setBusy(false);
    }
  };

  const handleQueueKeyDown = (ev: KeyboardEvent<HTMLElement>) => {
    if (state.status !== "ready" || editing || rejectOpen || skipOpen) return;
    const key = ev.key.toLowerCase();
    if (key === "j" || ev.key === "ArrowDown") {
      ev.preventDefault();
      void selectQueueIndex(selectedIndex + 1);
    } else if (key === "k" || ev.key === "ArrowUp") {
      ev.preventDefault();
      void selectQueueIndex(selectedIndex - 1);
    } else if (key === "a" && canWrite && activeItem) {
      ev.preventDefault();
      void handleResolve("confirm");
    } else if (key === "r" && canWrite && activeItem) {
      ev.preventDefault();
      setRejectOpen(true);
    } else if (key === "u" && canWrite && activeItem) {
      ev.preventDefault();
      void handleResolve("unknown");
    } else if (key === "e" && canWrite && activeItem) {
      ev.preventDefault();
      setEditDraft(activeItem.fact ? String(activeItem.fact.value) : "");
      setEditing((v) => !v);
    }
  };

  const handleEditSubmit = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    await handleResolve("edit", {
      value: parseEditValue(editDraft),
      note: editNote.trim() || undefined,
    });
    setEditNote("");
  };

  if (state.status === "loading") {
    return <Skeleton rows={7} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to inspect this confirmation gate"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void reload(0);
        }}
      />
    );
  }

  const { queue, nodeFacts } = state;
  const activeEvidenceSnap =
    activeItem?.evidence[selectedEvidenceIndex] ?? activeItem?.evidence[0] ?? null;
  const activeEvidence = activeEvidenceSnap ? toEvidenceItem(activeEvidenceSnap) : null;

  return (
    <section aria-label="Confirmation gate review" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="m-0 text-base font-semibold text-ink">Confirmation gate</h2>
          <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs font-medium text-ink">
            {queue.open_count} open of {queue.total_count}
          </span>
          <span className="text-xs text-ink-2">
            Project {projectId.slice(0, 8)} · Model {versionId.slice(0, 8)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            disabled={!canWrite || busy || queue.open_count === 0}
            onClick={() => {
              void handleBulkConfirm();
            }}
          >
            <CheckCheck size={14} aria-hidden="true" />
            <span>Bulk confirm high confidence</span>
          </Button>
          {undoToken ? (
            <Button
              size="sm"
              variant="secondary"
              disabled={!canWrite || busy}
              onClick={() => {
                void handleUndoBulk();
              }}
            >
              <RotateCcw size={14} aria-hidden="true" />
              <span>Undo bulk confirm</span>
            </Button>
          ) : null}
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite || busy}
            onClick={() => {
              setSkipOpen(true);
            }}
          >
            <SkipForward size={14} aria-hidden="true" />
            <span>Skip gate</span>
          </Button>
        </div>
      </div>

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to confirm, edit, reject, or approve gate items.",
          }}
        />
      ) : null}

      {undoToken ? (
        <Banner
          variant="info"
          banner={{
            type: "stale-snapshot",
            message: "High-confidence items were bulk confirmed. You can undo within the rollback window.",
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

      {queue.items.length === 0 ? (
        <EmptyState
          sentence="No confirmation gate items were flagged for this model version. Approve the model to continue threat generation."
          actionLabel="Approve and generate threats"
          actionDisabled={!canWrite || busy}
          onAction={() => {
            void handleApprove(false);
          }}
        />
      ) : (
        <div className="grid gap-4 lg:grid-cols-12">
          {/* Column 1: Ranked review queue */}
          <section
            aria-label="Review queue"
            onKeyDown={handleQueueKeyDown}
            className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-3 lg:col-span-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule pb-2">
              <h3 className="m-0 text-sm font-semibold text-ink">Ranked review queue</h3>
              <span className="flex items-center gap-1 text-xs text-ink-2">
                <Kbd>j</Kbd>/<Kbd>k</Kbd> <Kbd>a</Kbd> <Kbd>r</Kbd> <Kbd>u</Kbd>
              </span>
            </div>

            <div className="flex max-h-96 flex-col gap-1.5 overflow-auto">
              {queue.items.map((item, idx) => {
                const isSelected = idx === selectedIndex;
                const label = item.node?.name ?? item.fact?.key ?? item.reason;
                return (
                  <button
                    key={item.id}
                    ref={(el) => {
                      queueButtonRefs.current[idx] = el;
                    }}
                    type="button"
                    aria-current={isSelected ? "true" : undefined}
                    onClick={() => {
                      void selectQueueIndex(idx);
                    }}
                    className={`flex flex-col gap-1 rounded-[var(--radius-control)] border p-2 text-left cursor-pointer ${
                      isSelected
                        ? "border-accent bg-accent-weak"
                        : "border-rule bg-surface-subtle hover:bg-surface"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-ink truncate">{label}</span>
                      <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface px-1.5 py-0.5 text-xs text-ink-2">
                        {item.state}
                      </span>
                    </div>
                    {item.fact ? (
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <ProvenanceGlyph
                            source={item.fact.source_type}
                            confidence={item.fact.confidence}
                            status={item.fact.status}
                            size={14}
                          />
                          <span className="tmp-mono-tabular text-xs text-ink-2 truncate">
                            {item.fact.key}
                          </span>
                        </div>
                        <span className="tmp-mono-tabular text-xs text-ink-2">
                          p={item.priority.toFixed(2)}
                        </span>
                      </div>
                    ) : null}
                  </button>
                );
              })}
            </div>
          </section>

          {/* Column 2: Selected focus + Node facts + Actions */}
          <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 lg:col-span-4">
            {activeItem ? (
              <>
                <div className="flex flex-col gap-1 border-b border-rule pb-2">
                  <h3 className="m-0 text-sm font-semibold text-ink">
                    {activeItem.node?.name ?? "Selected item"}
                  </h3>
                  <p className="m-0 text-xs text-ink-2">{activeItem.reason}</p>
                  {activeItem.fact ? (
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <span className="tmp-mono-tabular text-xs font-medium text-ink">
                        Selected fact: {activeItem.fact.key} = {String(activeItem.fact.value)}
                      </span>
                      <ConfidenceMeter confidence={activeItem.fact.confidence} />
                      {activeItem.fact.locked ? (
                        <span className="inline-flex items-center gap-1 rounded-[var(--radius-badge)] border border-accent bg-accent-weak px-1.5 py-0.5 text-xs text-ink">
                          <Lock size={11} aria-hidden="true" />
                          <span>Locked</span>
                        </span>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                {activeItem.fact &&
                (activeItem.fact.status === "unknown" ||
                  (activeItem.fact.searched && activeItem.fact.searched.length > 0)) ? (
                  <UnknownPattern
                    label={activeItem.fact.status === "unknown" ? "Unknown value" : "Absence check"}
                    searched={activeItem.fact.searched ?? []}
                  />
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={!canWrite || busy}
                    onClick={() => {
                      void handleResolve("confirm");
                    }}
                  >
                    <Check size={13} aria-hidden="true" />
                    <span>Confirm</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!canWrite || busy}
                    onClick={() => {
                      setEditDraft(activeItem.fact ? String(activeItem.fact.value) : "");
                      setEditing((v) => !v);
                    }}
                  >
                    <Edit3 size={13} aria-hidden="true" />
                    <span>Edit</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={!canWrite || busy}
                    onClick={() => {
                      setRejectOpen(true);
                    }}
                  >
                    <XCircle size={13} aria-hidden="true" />
                    <span>Reject</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!canWrite || busy}
                    onClick={() => {
                      void handleResolve("unknown");
                    }}
                  >
                    <HelpCircle size={13} aria-hidden="true" />
                    <span>Unknown</span>
                  </Button>
                </div>

                {editing ? (
                  <form
                    onSubmit={(ev) => {
                      void handleEditSubmit(ev);
                    }}
                    className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2.5"
                  >
                    <TextField
                      label="New fact value"
                      value={editDraft}
                      onChange={(e) => {
                        setEditDraft(e.target.value);
                      }}
                    />
                    <TextField
                      label="Review note (optional)"
                      value={editNote}
                      onChange={(e) => {
                        setEditNote(e.target.value);
                      }}
                    />
                    <div className="flex justify-end gap-2">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => {
                          setEditing(false);
                        }}
                      >
                        Cancel
                      </Button>
                      <Button type="submit" size="sm" variant="primary" disabled={busy}>
                        Save edit
                      </Button>
                    </div>
                  </form>
                ) : null}

                <div className="flex flex-col gap-1.5 border-t border-rule pt-2">
                  <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
                    Facts for selected node ({nodeFacts.length})
                  </span>
                  {nodeFacts.length === 0 ? (
                    <span className="text-xs text-ink-2">No linked facts loaded for this node.</span>
                  ) : (
                    <ul className="m-0 flex list-none flex-col gap-1 p-0 text-xs">
                      {nodeFacts.map((nf) => (
                        <li
                          key={nf.id}
                          className="flex items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-1"
                        >
                          <div className="flex items-center gap-1.5 min-w-0">
                            <ProvenanceGlyph
                              source={nf.source_type}
                              confidence={nf.confidence}
                              status={nf.status}
                              size={13}
                            />
                            <span className="tmp-mono-tabular text-ink truncate">
                              {nf.key}: {String(nf.value)}
                            </span>
                          </div>
                          {nf.locked ? <Lock size={11} aria-hidden="true" className="text-accent" /> : null}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </>
            ) : null}
          </div>

          {/* Column 3: Evidence Viewer */}
          <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-3 lg:col-span-4">
            <h3 className="m-0 text-sm font-semibold text-ink">Evidence</h3>
            {activeItem && activeItem.evidence.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {activeItem.evidence.map((evItem, idx) => (
                  <EvidenceChip
                    key={`${evItem.ref}-${String(idx)}`}
                    evidence={toEvidenceItem(evItem)}
                    onInspect={() => {
                      setSelectedEvidenceIndex(idx);
                    }}
                  />
                ))}
              </div>
            ) : null}
            <EvidenceViewer
              evidence={activeEvidence}
              emptyMessage="No file or diagram excerpt was attached to this gate item; check searched patterns."
            />
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between border-t border-rule pt-3">
        <Button variant="secondary" onClick={onBack}>
          <ArrowLeft size={14} aria-hidden="true" />
          <span>Back</span>
        </Button>
        <Button
          variant="primary"
          disabled={!canWrite || busy || queue.open_count > 0}
          onClick={() => {
            void handleApprove(false);
          }}
        >
          <ShieldAlert size={14} aria-hidden="true" />
          <span>Approve and generate threats</span>
        </Button>
      </div>

      <ConfirmDialog
        open={rejectOpen}
        title="Reject gate fact"
        changeSummary={
          activeItem?.fact
            ? `Reject "${activeItem.fact.key}" and lock human rejection on this model version.`
            : "Reject the selected gate item."
        }
        confirmLabel="Confirm reject"
        onCancel={() => {
          setRejectOpen(false);
        }}
        onConfirm={(reason) => {
          setRejectOpen(false);
          void handleResolve("reject", { note: reason });
        }}
      />

      <ConfirmDialog
        open={skipOpen}
        title="Skip confirmation gate"
        changeSummary='Proceed directly to threat generation without confirming open items. All generated threats and exports will carry the "unconfirmed model" label.'
        confirmLabel="Confirm skip gate"
        onCancel={() => {
          setSkipOpen(false);
        }}
        onConfirm={() => {
          setSkipOpen(false);
          void handleApprove(true);
        }}
      />
    </section>
  );
}

import {
  Check,
  Edit3,
  HelpCircle,
  MessageSquarePlus,
  Plus,
  ShieldCheck,
  ShieldOff,
  X,
  XCircle,
} from "lucide-react";
import type { SyntheticEvent } from "react";
import { useState } from "react";
import { formatApiError } from "../../api/client";
import type { ThreatDetail, ThreatEvidence } from "../../api/threats";
import {
  acceptThreatRisk,
  createProjectRequirement,
  patchThreat,
  postThreatComment,
} from "../../api/threats";
import {
  SeverityBadge,
  StateBadge,
  VerificationBadge,
} from "../../components/badges/RiskBadges";
import { EvidenceViewer } from "../../components/evidence/EvidenceViewer";
import { ConfirmDialog, Dialog, ErrorState, Skeleton } from "../../components/feedback/Feedback";
import { Button, SelectField, TextField } from "../../components/inputs/Controls";
import {
  EvidenceChip,
  ProvenanceGlyph,
} from "../../components/trust/ProvenanceGlyph";
import type { EvidenceItem, EvidenceKind, FactStatus, MeUser, ThreatState } from "../../design/types";
import { AttackTreePanel } from "./AttackTreePanel";

function toEvidenceItem(snap: ThreatEvidence): EvidenceItem {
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

function normalizeFactStatus(raw: string): FactStatus {
  if (raw === "confirmed" || raw === "rejected" || raw === "unknown") return raw;
  return "proposed";
}

export function ThreatInspector({
  projectId,
  detail,
  loading,
  errorMessage,
  user,
  onClose,
  onMutated,
}: {
  projectId: string;
  detail: ThreatDetail | null;
  loading: boolean;
  errorMessage: string | null;
  user: MeUser;
  onClose: () => void;
  onMutated: () => Promise<void>;
}) {
  const [selectedEvIdx, setSelectedEvIdx] = useState(0);
  const [rejectOpen, setRejectOpen] = useState(false);
  const [riskAcceptOpen, setRiskAcceptOpen] = useState(false);
  const [riskAcceptExpiry, setRiskAcceptExpiry] = useState("");
  const [riskAcceptReason, setRiskAcceptReason] = useState("");

  const [overrideOpen, setOverrideOpen] = useState(false);
  const [overrideLikelihood, setOverrideLikelihood] = useState("3");
  const [overrideImpact, setOverrideImpact] = useState("3");
  const [overrideReason, setOverrideReason] = useState("");

  const [commentBody, setCommentBody] = useState("");
  const [reqTitle, setReqTitle] = useState("");
  const [reqRef, setReqRef] = useState("");
  const [showReqForm, setShowReqForm] = useState(false);

  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";
  const isSecurityLead = user.role === "security_lead";

  if (loading) {
    return (
      <aside
        data-testid="threat-inspector"
        aria-label="Threat inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3"
      >
        <Skeleton rows={5} />
      </aside>
    );
  }

  if (errorMessage) {
    return (
      <aside
        data-testid="threat-inspector"
        aria-label="Threat inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3"
      >
        <ErrorState message={errorMessage} />
      </aside>
    );
  }

  if (!detail) {
    return (
      <aside
        data-testid="threat-inspector"
        aria-label="Threat inspector"
        className="rounded-[var(--radius-control)] border border-rule bg-surface p-3 text-xs text-ink-2"
      >
        Select a threat row (or press Enter) to inspect scenario, evidence, supporting facts, controls, requirements, and comments.
      </aside>
    );
  }

  const activeEv = detail.evidence[selectedEvIdx] ?? detail.evidence[0] ?? null;

  const transitionState = async (state: ThreatState, reason?: string) => {
    setBusy(true);
    setActionError(null);
    try {
      await patchThreat(detail.id, { state, ...(reason ? { reason } : {}) });
      await onMutated();
    } catch (err) {
      setActionError(formatApiError(err, `Failed to update threat state to ${state}.`));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveOverride = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!overrideReason.trim()) {
      setActionError("A written justification is required when overriding risk.");
      return;
    }
    setBusy(true);
    setActionError(null);
    try {
      await patchThreat(detail.id, {
        risk_override: {
          likelihood: Number(overrideLikelihood),
          impact: Number(overrideImpact),
          reason: overrideReason.trim(),
        },
      });
      setOverrideOpen(false);
      setOverrideReason("");
      await onMutated();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to override risk score."));
    } finally {
      setBusy(false);
    }
  };

  const handleRiskAccept = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!riskAcceptExpiry || !riskAcceptReason.trim()) {
      setActionError("Expiry date and justification are required for risk acceptance.");
      return;
    }
    setBusy(true);
    setActionError(null);
    try {
      await acceptThreatRisk(detail.id, {
        expires_on: riskAcceptExpiry,
        reason: riskAcceptReason.trim(),
      });
      setRiskAcceptOpen(false);
      setRiskAcceptExpiry("");
      setRiskAcceptReason("");
      await onMutated();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to record risk acceptance."));
    } finally {
      setBusy(false);
    }
  };

  const handlePostComment = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!commentBody.trim()) return;
    setBusy(true);
    setActionError(null);
    try {
      await postThreatComment(detail.id, commentBody.trim());
      setCommentBody("");
      await onMutated();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to post comment."));
    } finally {
      setBusy(false);
    }
  };

  const handleCreateRequirement = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!reqTitle.trim()) return;
    setBusy(true);
    setActionError(null);
    try {
      await createProjectRequirement(projectId, {
        threat_id: detail.id,
        title: reqTitle.trim(),
        standard_ref: reqRef.trim() || null,
      });
      setReqTitle("");
      setReqRef("");
      setShowReqForm(false);
      await onMutated();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to add requirement."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <aside
      data-testid="threat-inspector"
      aria-label="Threat inspector"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3"
    >
      <div className="flex items-start justify-between gap-2 border-b border-rule pb-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="tmp-mono-tabular text-xs font-semibold text-ink-2">
              {detail.threat_key}
            </span>
            {detail.risk_level ? <SeverityBadge severity={detail.risk_level} /> : null}
            <StateBadge state={detail.state} />
            <VerificationBadge state={detail.verification} />
          </div>
          <h3 className="m-0 mt-1 text-sm font-semibold text-ink">{detail.title}</h3>
        </div>
        <Button size="sm" variant="ghost" aria-label="Close threat inspector" onClick={onClose}>
          <X size={14} aria-hidden="true" />
        </Button>
      </div>

      {actionError ? (
        <ErrorState
          message={actionError}
          onRetry={() => {
            setActionError(null);
          }}
        />
      ) : null}

      <div className="flex flex-wrap gap-1.5">
        <Button
          size="sm"
          variant="primary"
          disabled={!canWrite || busy}
          onClick={() => {
            void transitionState("accepted");
          }}
        >
          <Check size={12} aria-hidden="true" />
          <span>Accept</span>
        </Button>
        <Button
          size="sm"
          variant="danger"
          disabled={!canWrite || busy}
          onClick={() => {
            setRejectOpen(true);
          }}
        >
          <XCircle size={12} aria-hidden="true" />
          <span>Reject</span>
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={!canWrite || busy}
          onClick={() => {
            void transitionState("needs_info");
          }}
        >
          <HelpCircle size={12} aria-hidden="true" />
          <span>Needs info</span>
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={!canWrite || busy}
          onClick={() => {
            void transitionState("mitigated");
          }}
        >
          <ShieldCheck size={12} aria-hidden="true" />
          <span>Mitigated</span>
        </Button>
        <Button
          size="sm"
          variant="ghost"
          disabled={!isSecurityLead || busy}
          title={
            isSecurityLead
              ? "Accept risk with mandatory expiry date"
              : "Security Lead role required"
          }
          onClick={() => {
            setRiskAcceptOpen(true);
          }}
        >
          <ShieldOff size={12} aria-hidden="true" />
          <span>Risk accept</span>
        </Button>
      </div>

      <p className="tmp-prose m-0 text-xs text-ink">{detail.scenario}</p>

      <div className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2 text-xs">
        <div className="flex items-center justify-between gap-2">
          <span className="tmp-mono-tabular font-medium text-ink">
            Risk: L {detail.likelihood ?? "—"} x I {detail.impact ?? "—"} ={" "}
            {detail.risk_score ?? "—"} ({detail.risk_level ?? "unscored"})
          </span>
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite || busy}
            onClick={() => {
              setOverrideLikelihood(String(detail.likelihood ?? 3));
              setOverrideImpact(String(detail.impact ?? 3));
              setOverrideOpen((v) => !v);
            }}
          >
            <Edit3 size={12} aria-hidden="true" />
            <span>Override risk</span>
          </Button>
        </div>
        {detail.risk_rationale ? <p className="m-0 text-ink-2">{detail.risk_rationale}</p> : null}
        {detail.residual_risk ? (
          <div className="flex items-center gap-2">
            <span className="text-ink-2">Residual risk:</span>
            <SeverityBadge severity={detail.residual_risk} />
          </div>
        ) : null}

        {overrideOpen ? (
          <form
            onSubmit={(ev) => {
              void handleSaveOverride(ev);
            }}
            className="mt-1 flex flex-col gap-2 border-t border-rule pt-2"
          >
            <div className="grid grid-cols-2 gap-2">
              <SelectField
                label="Likelihood (1-5)"
                value={overrideLikelihood}
                onChange={(e) => {
                  setOverrideLikelihood(e.target.value);
                }}
                options={[1, 2, 3, 4, 5].map((n) => ({ value: String(n), label: String(n) }))}
              />
              <SelectField
                label="Impact (1-5)"
                value={overrideImpact}
                onChange={(e) => {
                  setOverrideImpact(e.target.value);
                }}
                options={[1, 2, 3, 4, 5].map((n) => ({ value: String(n), label: String(n) }))}
              />
            </div>
            <TextField
              label="Override reason"
              value={overrideReason}
              onChange={(e) => {
                setOverrideReason(e.target.value);
              }}
              placeholder="Document justification"
            />
            <div className="flex justify-end gap-2">
              <Button type="submit" size="sm" variant="primary" disabled={busy}>
                Save risk override
              </Button>
            </div>
          </form>
        ) : null}
      </div>

      <div className="flex flex-col gap-1.5 border-t border-rule pt-2">
        <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
          Evidence ({detail.evidence.length})
        </span>
        {detail.evidence.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {detail.evidence.map((evItem, idx) => (
              <EvidenceChip
                key={evItem.id}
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
          emptyMessage="No file or diagram pointers stored for this threat."
        />
      </div>

      <div className="flex flex-col gap-1 border-t border-rule pt-2 text-xs">
        <span className="font-semibold uppercase tracking-wide text-ink-2">
          Supporting facts ({detail.facts.length})
        </span>
        {detail.facts.map((fact) => (
          <div key={fact.id} className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <ProvenanceGlyph
                source="deterministic"
                confidence={fact.confidence}
                status={normalizeFactStatus(fact.status)}
                size={13}
              />
              <span className="tmp-mono-tabular truncate text-ink">
                {fact.key} = {String(fact.value)}
              </span>
            </div>
            <span className="tmp-mono-tabular text-ink-2">{fact.confidence.toFixed(2)}</span>
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-1 border-t border-rule pt-2 text-xs">
        <span className="font-semibold uppercase tracking-wide text-ink-2">
          Controls ({detail.controls.length})
        </span>
        {detail.controls.length === 0 ? (
          <span className="text-ink-2">No control mappings attached.</span>
        ) : (
          detail.controls.map((ctrl) => (
            <div
              key={ctrl.control_id}
              className="flex flex-wrap items-center justify-between gap-1 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-1"
            >
              <span className="tmp-mono-tabular font-medium text-ink">
                {ctrl.control_id} ({ctrl.standard_refs.join(", ")})
              </span>
              <span className="text-ink-2">{ctrl.status ?? "unknown"}</span>
            </div>
          ))
        )}
      </div>

      <AttackTreePanel threatId={detail.id} />

      <div className="flex flex-col gap-1.5 border-t border-rule pt-2 text-xs">
        <div className="flex items-center justify-between">
          <span className="font-semibold uppercase tracking-wide text-ink-2">
            Requirements ({detail.requirements.length}) & Tests ({detail.test_cases.length})
          </span>
          <Button
            size="sm"
            variant="ghost"
            disabled={!canWrite}
            onClick={() => {
              setShowReqForm((v) => !v);
            }}
          >
            <Plus size={12} aria-hidden="true" />
            <span>Add req</span>
          </Button>
        </div>

        {showReqForm ? (
          <form
            onSubmit={(ev) => {
              void handleCreateRequirement(ev);
            }}
            className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2"
          >
            <TextField
              label="Requirement title"
              value={reqTitle}
              onChange={(e) => {
                setReqTitle(e.target.value);
              }}
            />
            <TextField
              label="Standard ref (optional)"
              value={reqRef}
              onChange={(e) => {
                setReqRef(e.target.value);
              }}
            />
            <Button type="submit" size="sm" variant="primary" disabled={busy}>
              Save requirement
            </Button>
          </form>
        ) : null}

        {detail.requirements.map((req) => (
          <div key={req.id} className="text-ink">
            <span className="font-medium">{req.title}</span>{" "}
            <span className="text-ink-2">({req.status})</span>
          </div>
        ))}
        {detail.test_cases.map((tc) => (
          <div key={tc.id} className="text-ink-2">
            Test: <span className="text-ink">{tc.title ?? tc.kind}</span>
          </div>
        ))}
      </div>

      <div className="flex flex-col gap-2 border-t border-rule pt-2 text-xs">
        <span className="font-semibold uppercase tracking-wide text-ink-2">
          Comments ({detail.comments.length})
        </span>
        {detail.comments.map((c) => (
          <div
            key={c.id}
            className="rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2"
          >
            <div className="font-medium text-ink">
              {c.author_name ?? c.author_email ?? "Reviewer"}
            </div>
            <p className="m-0 mt-0.5 text-ink-2">{c.body}</p>
          </div>
        ))}
        {canWrite ? (
          <form
            onSubmit={(ev) => {
              void handlePostComment(ev);
            }}
            className="flex items-end gap-2"
          >
            <div className="flex-1">
              <TextField
                label="Add review comment"
                value={commentBody}
                onChange={(e) => {
                  setCommentBody(e.target.value);
                }}
                placeholder="Note evidence or @mention a teammate"
              />
            </div>
            <Button type="submit" size="sm" variant="secondary" disabled={busy}>
              <MessageSquarePlus size={12} aria-hidden="true" />
              <span>Post comment</span>
            </Button>
          </form>
        ) : null}
      </div>

      <ConfirmDialog
        open={rejectOpen}
        title="Reject threat"
        changeSummary={`Reject ${detail.threat_key}: "${detail.title}". A clear rationale is stored as suppression context.`}
        confirmLabel="Confirm reject"
        onCancel={() => {
          setRejectOpen(false);
        }}
        onConfirm={(reason) => {
          setRejectOpen(false);
          void transitionState("rejected", reason);
        }}
      />

      <Dialog
        open={riskAcceptOpen}
        title="Accept threat risk"
        onClose={() => {
          setRiskAcceptOpen(false);
        }}
      >
        <form
          onSubmit={(ev) => {
            void handleRiskAccept(ev);
          }}
          className="flex flex-col gap-3"
        >
          <p className="tmp-prose m-0 text-sm text-ink-2">
            Recording formal risk acceptance for {detail.threat_key} requires a Security Lead owner and an explicit expiry date.
          </p>
          <TextField
            label="Expiry date"
            type="date"
            value={riskAcceptExpiry}
            onChange={(e) => {
              setRiskAcceptExpiry(e.target.value);
            }}
            required
          />
          <TextField
            label="Reason"
            value={riskAcceptReason}
            onChange={(e) => {
              setRiskAcceptReason(e.target.value);
            }}
            required
            placeholder="Compensating controls and executive approval"
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button
              variant="secondary"
              onClick={() => {
                setRiskAcceptOpen(false);
              }}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              variant="danger"
              disabled={busy || !riskAcceptExpiry || !riskAcceptReason.trim()}
            >
              Confirm risk accept
            </Button>
          </div>
        </form>
      </Dialog>
    </aside>
  );
}

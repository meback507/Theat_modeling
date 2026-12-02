import { useState } from "react";
import type {
  VulnControlEffectivenessRecord,
  VulnDecisionRecord,
  VulnSnapshotSource,
} from "../../api/vuln";
import { Dialog } from "../../components/feedback/Feedback";
import {
  Button,
  CheckboxField,
  SelectField,
  SwitchField,
  TextField,
} from "../../components/inputs/Controls";
import type { FindingTier, Severity } from "../../design/types";

function defaultExpiryDate(): string {
  const date = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
  return date.toISOString().slice(0, 10);
}

export function CreateSnapshotDialog({
  open,
  submitting,
  onClose,
  onSubmit,
}: {
  open: boolean;
  submitting: boolean;
  onClose: () => void;
  onSubmit: (payload: {
    source: VulnSnapshotSource;
    model_version_id?: string | null;
    file?: File | null;
  }) => void;
}) {
  const [source, setSource] = useState<VulnSnapshotSource>("platform_model");
  const [modelVersionId, setModelVersionId] = useState("");
  const [otmFile, setOtmFile] = useState<File | null>(null);

  return (
    <Dialog open={open} title="Freeze context snapshot" onClose={onClose}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit({
            source,
            model_version_id: source === "platform_model" ? modelVersionId.trim() : null,
            file: source === "otm_import" ? otmFile : null,
          });
        }}
      >
        <SelectField
          label="Context source"
          value={source}
          onChange={(e) => {
            setSource(e.target.value as VulnSnapshotSource);
          }}
          options={[
            { value: "platform_model", label: "Frozen platform model version" },
            { value: "otm_import", label: "Import Open Threat Model (OTM)" },
            { value: "none", label: "None (exploit intel & questionnaire only)" },
          ]}
        />
        {source === "platform_model" ? (
          <TextField
            label="Model version ID"
            value={modelVersionId}
            onChange={(e) => {
              setModelVersionId(e.target.value);
            }}
            placeholder="UUID of confirmed or candidate model version"
          />
        ) : null}
        {source === "otm_import" ? (
          <div className="flex flex-col gap-1">
            <label htmlFor="vuln-otm-file" className="text-sm font-medium text-ink">
              OTM file (.yaml / .json)
            </label>
            <input
              id="vuln-otm-file"
              type="file"
              accept=".yaml,.yml,.json"
              className="rounded-[var(--radius-control)] border border-rule bg-surface px-2.5 py-1.5 text-sm text-ink"
              onChange={(e) => {
                setOtmFile(e.target.files?.[0] ?? null);
              }}
            />
          </div>
        ) : null}
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={
              submitting ||
              (source === "platform_model" && modelVersionId.trim().length === 0) ||
              (source === "otm_import" && otmFile === null)
            }
          >
            {submitting ? "Freezing..." : "Freeze snapshot"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function ImportFindingsDialog({
  open,
  submitting,
  onClose,
  onImportFiles,
  onUploadIntel,
}: {
  open: boolean;
  submitting: boolean;
  onClose: () => void;
  onImportFiles: (payload: { files: File[]; tool?: string }) => void;
  onUploadIntel: (kind: "epss" | "kev", file: File) => void;
}) {
  const [mode, setMode] = useState<"scanner" | "epss" | "kev">("scanner");
  const [files, setFiles] = useState<File[]>([]);
  const [toolHint, setToolHint] = useState("");

  return (
    <Dialog open={open} title="Import scanner findings & exploit intel" onClose={onClose}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (mode === "scanner" && files.length > 0) {
            onImportFiles({ files, tool: toolHint.trim() || undefined });
          } else if (mode !== "scanner" && files[0]) {
            onUploadIntel(mode, files[0]);
          }
        }}
      >
        <SelectField
          label="Upload category"
          value={mode}
          onChange={(e) => {
            setMode(e.target.value as "scanner" | "epss" | "kev");
            setFiles([]);
          }}
          options={[
            { value: "scanner", label: "Scanner / SBOM (SARIF, CycloneDX, SPDX, Trivy, Dep-Check, ZAP)" },
            { value: "epss", label: "FIRST EPSS catalog (CSV / JSON)" },
            { value: "kev", label: "CISA KEV catalog (JSON / CSV)" },
          ]}
        />
        <div className="flex flex-col gap-1">
          <label htmlFor="vuln-upload-input" className="text-sm font-medium text-ink">
            Select file(s)
          </label>
          <input
            id="vuln-upload-input"
            type="file"
            multiple={mode === "scanner"}
            onChange={(e) => {
              setFiles(Array.from(e.target.files ?? []));
            }}
            className="rounded-[var(--radius-control)] border border-rule bg-surface px-2.5 py-1.5 text-sm text-ink"
          />
        </div>
        {mode === "scanner" ? (
          <TextField
            label="Optional tool override"
            value={toolHint}
            onChange={(e) => {
              setToolHint(e.target.value);
            }}
            placeholder="semgrep, trivy, zap..."
          />
        ) : null}
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={submitting || files.length === 0}>
            {submitting ? "Uploading..." : "Upload"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function ProposeDowngradeDialog({
  open,
  submitting,
  currentTier,
  originalSeverity,
  controls,
  onClose,
  onSubmit,
}: {
  open: boolean;
  submitting: boolean;
  currentTier: FindingTier;
  originalSeverity: Severity;
  controls: VulnControlEffectivenessRecord[];
  onClose: () => void;
  onSubmit: (payload: {
    target_tier: FindingTier;
    reason: string;
    evidence_ids: string[];
    expires_at: string;
    re_review_on_snapshot_change: boolean;
  }) => void;
}) {
  const verifiedControls = controls.filter(
    (c) => c.verified && (c.effectiveness === "blocks" || c.effectiveness === "reduces"),
  );
  const [targetTier, setTargetTier] = useState<FindingTier>(
    currentTier === "act_now" ? "track" : "deprioritized",
  );
  const [selectedControls, setSelectedControls] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [expiresAt, setExpiresAt] = useState(defaultExpiryDate());
  const [reReview, setReReview] = useState(true);

  const toggleEvidence = (token: string) => {
    setSelectedControls((prev) =>
      prev.includes(token) ? prev.filter((item) => item !== token) : [...prev, token],
    );
  };

  const highOrCrit = originalSeverity === "critical" || originalSeverity === "high";
  const valid =
    reason.trim().length >= 3 &&
    expiresAt.trim().length > 0 &&
    (!highOrCrit || selectedControls.length > 0);

  return (
    <Dialog open={open} title="Propose guarded downgrade" onClose={onClose}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (!valid) return;
          onSubmit({
            target_tier: targetTier,
            reason: reason.trim(),
            evidence_ids: selectedControls,
            expires_at: expiresAt,
            re_review_on_snapshot_change: reReview,
          });
        }}
      >
        <p className="tmp-prose m-0 text-sm text-ink-2">
          Original severity <strong>{originalSeverity}</strong> (currently{" "}
          <strong>{currentTier}</strong>). Downgrades of high or critical findings require verified
          control evidence, reason, expiry date, and Security Lead sign-off.
        </p>

        <SelectField
          label="Target tier"
          value={targetTier}
          onChange={(e) => {
            setTargetTier(e.target.value as FindingTier);
          }}
          options={[
            { value: "fix_soon", label: "Fix soon" },
            { value: "track", label: "Track" },
            { value: "deprioritized", label: "Deprioritized" },
          ]}
        />

        <fieldset className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
          <legend className="px-1 text-xs font-semibold text-ink">
            Verified control evidence (unverified controls cannot be selected)
          </legend>
          {verifiedControls.length === 0 ? (
            <p className="m-0 text-xs text-ink-2">
              No verified controls recorded on this snapshot yet. Verify a control with evidence
              before proposing a high/critical downgrade.
            </p>
          ) : (
            verifiedControls.map((ctrl) => {
              const token = ctrl.control_key;
              return (
                <CheckboxField
                  key={`${ctrl.control_key}-${ctrl.attack_class}`}
                  label={`${ctrl.control_key} (${ctrl.attack_class} — ${ctrl.effectiveness})`}
                  checked={selectedControls.includes(token)}
                  onChange={() => {
                    toggleEvidence(token);
                  }}
                />
              );
            })
          )}
        </fieldset>

        <TextField
          label="Reason (required)"
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
          placeholder="Document verified mitigation scope and conditions"
        />

        <TextField
          label="Expiry date (required)"
          type="date"
          value={expiresAt}
          onChange={(e) => {
            setExpiresAt(e.target.value);
          }}
        />

        <SwitchField
          label="Require re-review when snapshot changes"
          checked={reReview}
          onChange={setReReview}
        />

        <div className="flex justify-end gap-2 pt-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="danger" disabled={submitting || !valid}>
            {submitting ? "Submitting..." : "Submit proposal"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function SignOffDowngradeDialog({
  open,
  submitting,
  decision,
  onClose,
  onSubmit,
}: {
  open: boolean;
  submitting: boolean;
  decision: VulnDecisionRecord | null;
  onClose: () => void;
  onSubmit: (approve: boolean, note: string) => void;
}) {
  const [note, setNote] = useState("");
  if (!decision) return null;

  return (
    <Dialog open={open} title="Security Lead downgrade sign-off" onClose={onClose}>
      <div className="flex flex-col gap-3">
        <p className="tmp-prose m-0 text-sm text-ink-2">
          Proposed target tier: <strong>{decision.target_tier ?? "track"}</strong>. Reason:{" "}
          {decision.reason ?? "No reason supplied"}. Expiry: {decision.expires_at ?? "none"}.
        </p>
        <TextField
          label="Reviewer sign-off note"
          value={note}
          onChange={(e) => {
            setNote(e.target.value);
          }}
          placeholder="Confirm verification of control evidence or state rejection reason"
        />
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="danger"
            disabled={submitting}
            onClick={() => {
              onSubmit(false, note.trim() || "Rejected during Security Lead review");
              setNote("");
            }}
          >
            Reject downgrade
          </Button>
          <Button
            variant="primary"
            disabled={submitting}
            onClick={() => {
              onSubmit(true, note.trim() || "Verified control evidence approved");
              setNote("");
            }}
          >
            Approve downgrade
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

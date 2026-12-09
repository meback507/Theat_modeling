import { AlertCircle, CheckCircle2, Circle, GitBranch, Lock, Upload } from "lucide-react";
import type { DragEvent, SyntheticEvent } from "react";
import { useId, useState } from "react";
import type {
  CompletenessResponse,
  GapQuestionRecord,
  InputKind,
  ProjectApproach,
} from "../../api/projects";
import { Banner, ErrorState } from "../feedback/Feedback";
import { Button, SelectField, TextField } from "../inputs/Controls";
import { ProvenanceGlyph, UnknownPattern } from "../trust/ProvenanceGlyph";

export interface WizardStepMeta {
  id: string;
  label: string;
}

export function WizardStepper({
  steps,
  currentIndex,
  maxReachedIndex,
  onSelectStep,
}: {
  steps: WizardStepMeta[];
  currentIndex: number;
  maxReachedIndex: number;
  onSelectStep?: (index: number) => void;
}) {
  return (
    <nav aria-label="Wizard progress">
      <ol className="m-0 flex flex-wrap items-center gap-2 list-none p-0">
        {steps.map((step, index) => {
          const isCurrent = index === currentIndex;
          const isDone = index < currentIndex;
          const clickable = Boolean(onSelectStep && index <= maxReachedIndex && !isCurrent);
          return (
            <li key={step.id} className="flex items-center gap-2">
              <button
                type="button"
                aria-current={isCurrent ? "step" : undefined}
                disabled={!clickable}
                onClick={() => {
                  if (clickable) onSelectStep?.(index);
                }}
                className={`inline-flex min-h-8 items-center gap-2 rounded-[var(--radius-control)] border px-3 py-1 text-xs font-medium ${
                  isCurrent
                    ? "border-accent bg-accent text-accent-ink"
                    : isDone
                      ? "border-sev-low bg-ok-bg text-ok-ink cursor-pointer"
                      : "border-rule bg-surface-subtle text-ink-2 disabled:cursor-default"
                }`}
              >
                <span className="tmp-mono-tabular">{String(index + 1)}.</span>
                <span>{step.label}</span>
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

export function RepoSourceForm({
  approach,
  submitting = false,
  onSubmitRepo,
}: {
  approach: ProjectApproach;
  submitting?: boolean;
  onSubmitRepo: (payload: {
    url: string;
    ref: string;
    token_ref: string | null;
    approach: ProjectApproach;
  }) => Promise<void>;
}) {
  const [url, setUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [tokenRef, setTokenRef] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

  const handleSubmit = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const trimmedUrl = url.trim();
    if (!trimmedUrl) {
      setValidationError("Repository URL is required. Provide an HTTPS or SSH Git URL.");
      return;
    }
    setValidationError(null);
    await onSubmitRepo({
      url: trimmedUrl,
      ref: gitRef.trim() || "HEAD",
      token_ref: tokenRef.trim() || null,
      approach,
    });
    setUrl("");
    setGitRef("");
    setTokenRef("");
  };

  return (
    <form
      onSubmit={(ev) => {
        void handleSubmit(ev);
      }}
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3"
    >
      <div className="flex items-center gap-2 text-sm font-medium text-ink">
        <GitBranch size={15} aria-hidden="true" />
        <span>Connect Git repository</span>
      </div>

      <div className="grid gap-3 md:grid-cols-3">
        <TextField
          label="Repository URL"
          placeholder="https://github.com/org/service"
          value={url}
          error={validationError ?? undefined}
          onChange={(e) => {
            setUrl(e.target.value);
          }}
        />
        <TextField
          label="Branch or tag ref"
          placeholder="Default branch (HEAD) or main / dev"
          value={gitRef}
          onChange={(e) => {
            setGitRef(e.target.value);
          }}
        />
        <TextField
          label="Token reference (optional)"
          placeholder="GIT_TOKEN or env:GIT_TOKEN"
          value={tokenRef}
          onChange={(e) => {
            setTokenRef(e.target.value);
          }}
          hint="Env var name only; set the actual key in server .env."
        />
      </div>

      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={submitting}>
          <GitBranch size={14} aria-hidden="true" />
          <span>{submitting ? "Adding repository..." : "Add repository"}</span>
        </Button>
      </div>
    </form>
  );
}

const FILE_KIND_LABELS: Record<Exclude<InputKind, "repo" | "answer">, string> = {
  zip: "Select archive file",
  diagram: "Select diagram file",
  document: "Select design document",
  openapi: "Select OpenAPI or GraphQL schema",
  iac: "Select IaC or deployment manifest",
  findings: "Select scanner findings file",
};

export function FileDropzone({
  kind,
  submitting = false,
  onUploadFile,
}: {
  kind: Exclude<InputKind, "repo" | "answer">;
  submitting?: boolean;
  onUploadFile: (file: File) => Promise<void>;
}) {
  const inputId = useId();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleDrop = (ev: DragEvent<HTMLDivElement>) => {
    ev.preventDefault();
    setDragActive(false);
    const dropped = ev.dataTransfer.files[0];
    if (dropped) {
      setSelectedFile(dropped);
      setErrorMessage(null);
    }
  };

  const handleSubmit = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!selectedFile) {
      setErrorMessage("Choose a file before uploading.");
      return;
    }
    setErrorMessage(null);
    await onUploadFile(selectedFile);
    setSelectedFile(null);
  };

  return (
    <form
      onSubmit={(ev) => {
        void handleSubmit(ev);
      }}
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3"
    >
      <div
        onDragOver={(ev) => {
          ev.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => {
          setDragActive(false);
        }}
        onDrop={handleDrop}
        className={`flex flex-col gap-2 rounded-[var(--radius-control)] border border-dashed p-4 ${
          dragActive ? "border-accent bg-accent-weak" : "border-rule bg-surface-subtle"
        }`}
      >
        <label htmlFor={inputId} className="flex items-center gap-2 text-sm font-medium text-ink">
          <Upload size={15} aria-hidden="true" />
          <span>{FILE_KIND_LABELS[kind]}</span>
        </label>
        <input
          id={inputId}
          type="file"
          accept={
            kind === "diagram"
              ? ".mmd,.mermaid,.puml,.pu,.drawio,.xml,.dsl,.json,.otm,.vsdx,.vdx,.lucid,.csv,.png,.jpg,.jpeg,.pdf"
              : undefined
          }
          className="text-sm text-ink file:mr-3 file:rounded-[var(--radius-control)] file:border file:border-rule file:bg-surface file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-ink"
          onChange={(e) => {
            const file = e.target.files?.[0] ?? null;
            setSelectedFile(file);
            setErrorMessage(null);
          }}
        />
        {kind === "diagram" ? (
          <p className="m-0 text-xs text-ink-2">
            Supported: Mermaid, PlantUML, draw.io, Structurizr, Visio (.vsdx/.vdx), Lucidchart
            (.lucid/.json/.csv), and image/PDF sheets (.png/.jpg/.pdf, feature-flagged).
          </p>
        ) : null}
        {kind === "diagram" && selectedFile && /\.(png|jpe?g|pdf)$/i.test(selectedFile.name) ? (
          <Banner
            variant="warn"
            banner={{
              type: "unconfirmed-model",
              message:
                "Vision diagram extraction (features.vision_input): extracted nodes/flows carry low confidence (<= 0.50) and always route through the Confirmation Gate.",
            }}
          />
        ) : null}
        {selectedFile ? (
          <p className="tmp-mono-tabular m-0 text-xs text-ink-2">
            Selected: {selectedFile.name} ({selectedFile.size.toLocaleString()} bytes)
          </p>
        ) : (
          <p className="m-0 text-xs text-ink-2">
            Drag and drop a file here or browse from disk. Content is hashed and stored read-only.
          </p>
        )}
      </div>

      {errorMessage ? <ErrorState message={errorMessage} /> : null}

      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={submitting}>
          <Upload size={14} aria-hidden="true" />
          <span>{submitting ? "Uploading input..." : "Upload input"}</span>
        </Button>
      </div>
    </form>
  );
}

const LAYER_DISPLAY_NAMES: Record<string, string> = {
  business_context: "Business context",
  design_code: "Design & code",
  data: "Data",
  identity_access: "Identity & access",
  apis_integrations: "APIs & integrations",
  supply_chain: "Supply chain",
  deployment: "Deployment environment",
  operations: "Operations",
  ai_components: "AI components",
};

export function CompletenessPanel({ completeness }: { completeness: CompletenessResponse }) {
  const missingSummary = completeness.missing_mandatory
    .map((m) => `${m.label} (${m.accepted_kinds.join(", ")})`)
    .join("; ");

  return (
    <section
      aria-label="Input completeness summary"
      className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 className="m-0 text-base font-semibold text-ink">Readiness & 360 completeness</h2>
          <span
            className={`rounded-[var(--radius-badge)] border px-2 py-0.5 text-xs font-medium ${
              completeness.ready_to_run
                ? "border-sev-low bg-ok-bg text-ok-ink"
                : "border-sev-medium bg-warn-bg text-warn-ink"
            }`}
          >
            {completeness.ready_to_run ? "Ready to run" : "Mandatory inputs missing"}
          </span>
        </div>
        <span className="tmp-mono-tabular text-xs text-ink-2">
          {completeness.assessed_layers} of 9 layers assessed · {completeness.total_evidence}{" "}
          evidence items
        </span>
      </div>

      {!completeness.ready_to_run && completeness.missing_mandatory.length > 0 ? (
        <Banner
          variant="warn"
          banner={{
            type: "no-architectural-context",
            message: `Run blocked until mandatory inputs are provided: ${missingSummary}`,
          }}
        />
      ) : null}

      <div className="grid gap-3 md:grid-cols-2">
        <div className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
          <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
            Mandatory inputs ({completeness.approach})
          </span>
          {completeness.mandatory.length === 0 ? (
            <p className="m-0 text-xs text-ink-2">No mandatory inputs required for shared mode.</p>
          ) : (
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm">
              {completeness.mandatory.map((req) => (
                <li key={req.key} className="flex items-center gap-2 text-ink">
                  {req.satisfied ? (
                    <CheckCircle2 size={14} aria-hidden="true" className="text-sev-low shrink-0" />
                  ) : (
                    <AlertCircle size={14} aria-hidden="true" className="text-sev-medium shrink-0" />
                  )}
                  <span>{req.label}</span>
                  <span className="tmp-mono-tabular text-xs text-ink-2">
                    [{req.accepted_kinds.join("/")}]
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex flex-col gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
          <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
            Recommended inputs
          </span>
          {completeness.recommended.length === 0 ? (
            <p className="m-0 text-xs text-ink-2">No additional recommended inputs configured.</p>
          ) : (
            <ul className="m-0 flex list-none flex-col gap-1 p-0 text-sm">
              {completeness.recommended.map((req) => (
                <li key={req.key} className="flex items-center gap-2 text-ink">
                  {req.satisfied ? (
                    <CheckCircle2 size={14} aria-hidden="true" className="text-sev-low shrink-0" />
                  ) : (
                    <Circle size={14} aria-hidden="true" className="text-ink-2 shrink-0" />
                  )}
                  <span>{req.label}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <div className="grid gap-2 sm:grid-cols-3">
        {completeness.layers.map((layer) => (
          <div
            key={layer.layer}
            className="flex items-center justify-between gap-2 rounded-[var(--radius-control)] border border-rule bg-surface px-2.5 py-1.5 text-xs"
          >
            <span className="font-medium text-ink">
              {LAYER_DISPLAY_NAMES[layer.layer] ?? layer.layer}
            </span>
            {layer.assessed && layer.evidence_count > 0 ? (
              <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-sev-low bg-ok-bg px-1.5 py-0.5 text-ok-ink">
                {layer.evidence_count} evidence
              </span>
            ) : (
              <UnknownPattern label="Not assessed" />
            )}
          </div>
        ))}
      </div>
    </section>
  );
}

function GapQuestionCard({
  question,
  readOnly,
  onSaveAnswer,
}: {
  question: GapQuestionRecord;
  readOnly: boolean;
  onSaveAnswer: (questionId: string, answer: unknown) => Promise<void>;
}) {
  const groupName = useId();
  const [boolVal, setBoolVal] = useState<string>("true");
  const [choiceVal, setChoiceVal] = useState<string>(() =>
    question.choices.length > 0 ? String(question.choices[0]) : "",
  );
  const [textVal, setTextVal] = useState<string>("");
  const [saving, setSaving] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const isAnswered = question.status === "answered";

  const handleSubmit = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    let payload: unknown = textVal.trim();
    if (question.answer_type === "boolean") {
      payload = boolVal === "true";
    } else if (question.answer_type === "choice") {
      payload = choiceVal;
    } else if (!textVal.trim()) {
      setErrMsg("Provide a brief factual answer before saving.");
      return;
    }
    setErrMsg(null);
    setSaving(true);
    try {
      await onSaveAnswer(question.id, payload);
    } finally {
      setSaving(false);
    }
  };

  return (
    <article className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <p className="m-0 text-sm font-medium text-ink">{question.question_text}</p>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            Fact key: {question.maps_to_fact_key}
          </span>
        </div>
        {isAnswered ? (
          <div className="flex items-center gap-1.5 rounded-[var(--radius-badge)] border border-accent bg-accent-weak px-2 py-0.5 text-xs text-ink">
            <ProvenanceGlyph source="human" confidence={1} status="confirmed" size={14} />
            <Lock size={12} aria-hidden="true" />
            <span>Locked: {String(question.answer_value)}</span>
          </div>
        ) : (
          <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-1.5 py-0.5 text-xs font-medium text-warn-ink">
            Open gap
          </span>
        )}
      </div>

      {!isAnswered && !readOnly ? (
        <form
          onSubmit={(ev) => {
            void handleSubmit(ev);
          }}
          className="flex flex-wrap items-end gap-3 pt-1"
        >
          {question.answer_type === "boolean" ? (
            <fieldset className="m-0 flex items-center gap-3 border-0 p-0">
              <legend className="sr-only">Boolean answer for {question.maps_to_fact_key}</legend>
              <label className="inline-flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                <input
                  type="radio"
                  name={groupName}
                  value="true"
                  checked={boolVal === "true"}
                  onChange={() => {
                    setBoolVal("true");
                  }}
                />
                <span>Yes</span>
              </label>
              <label className="inline-flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                <input
                  type="radio"
                  name={groupName}
                  value="false"
                  checked={boolVal === "false"}
                  onChange={() => {
                    setBoolVal("false");
                  }}
                />
                <span>No</span>
              </label>
            </fieldset>
          ) : question.answer_type === "choice" && question.choices.length > 0 ? (
            <SelectField
              label="Answer choice"
              value={choiceVal}
              onChange={(e) => {
                setChoiceVal(e.target.value);
              }}
              options={question.choices.map((c) => ({
                value: String(c),
                label: String(c),
              }))}
            />
          ) : (
            <div className="min-w-64 flex-1">
              <TextField
                label="Answer"
                value={textVal}
                error={errMsg ?? undefined}
                onChange={(e) => {
                  setTextVal(e.target.value);
                }}
                placeholder="State concrete design or deployment fact"
              />
            </div>
          )}
          <Button type="submit" size="sm" variant="primary" disabled={saving}>
            {saving ? "Saving..." : "Save answer"}
          </Button>
        </form>
      ) : null}
    </article>
  );
}

export function GapQuestionForm({
  questions,
  readOnly = false,
  onSaveAnswer,
}: {
  questions: GapQuestionRecord[];
  readOnly?: boolean;
  onSaveAnswer: (questionId: string, answer: unknown) => Promise<void>;
}) {
  if (questions.length === 0) {
    return (
      <p className="m-0 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-sm text-ink-2">
        No gap questions pending. Automated checks or reviewers may raise targeted questions when inputs leave facts uncertain.
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-2">
      {questions.map((q) => (
        <GapQuestionCard key={q.id} question={q} readOnly={readOnly} onSaveAnswer={onSaveAnswer} />
      ))}
    </div>
  );
}

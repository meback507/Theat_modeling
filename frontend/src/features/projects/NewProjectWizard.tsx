import { ArrowLeft, ArrowRight, Check, Plus, Trash2 } from "lucide-react";
import { useCallback, useState } from "react";
import { formatApiError } from "../../api/client";
import type {
  CompletenessResponse,
  InputKind,
  ProjectApproach,
  ProjectInputRecord,
  ProjectKind,
  ProjectRecord,
} from "../../api/projects";
import {
  createProject,
  getProjectCompleteness,
  listProjectInputs,
  putBusinessRules,
  registerRepoInput,
  updateProject,
  uploadFileInput,
} from "../../api/projects";
import {
  ErrorState,
  PermissionDeniedState,
} from "../../components/feedback/Feedback";
import {
  Button,
  CheckboxField,
  SelectField,
  TextField,
} from "../../components/inputs/Controls";
import type { WizardStepMeta } from "../../components/projects/ProjectPrimitives";
import {
  CompletenessPanel,
  FileDropzone,
  RepoSourceForm,
  WizardStepper,
} from "../../components/projects/ProjectPrimitives";
import type { MeUser } from "../../design/types";

const WIZARD_STEPS: WizardStepMeta[] = [
  { id: "basics", label: "Basics" },
  { id: "approach", label: "Approach" },
  { id: "inputs", label: "Inputs" },
  { id: "context", label: "Context" },
  { id: "review", label: "Review" },
];

const TAXONOMY_OPTIONS = [
  "STRIDE",
  "CWE",
  "CAPEC",
  "OWASP API",
  "OWASP LLM",
  "ATLAS",
  "LINDDUN",
  "ATT&CK",
];
const SENSITIVITY_OPTIONS = ["pii", "financial", "credentials", "health", "internal"];

export function NewProjectWizard({
  user,
  onCancel,
  onCompleted,
}: {
  user: MeUser;
  onCancel: () => void;
  onCompleted: (projectId: string) => void;
}) {
  const [stepIndex, setStepIndex] = useState(0);
  const [maxReached, setMaxReached] = useState(0);

  // Step 1: Basics
  const [name, setName] = useState("");
  const [kind, setKind] = useState<ProjectKind>("application");
  const [purpose, setPurpose] = useState("");
  const [scopeLevel, setScopeLevel] = useState("service");
  const [scopeTarget, setScopeTarget] = useState("");

  // Step 2: Approach & methodology
  const [approach, setApproach] = useState<ProjectApproach>("code");
  const [methodology, setMethodology] = useState("STRIDE");
  const [taxonomies, setTaxonomies] = useState<string[]>(["STRIDE", "CWE", "OWASP API"]);
  const [riskMethod, setRiskMethod] = useState("qualitative_matrix");

  // Persisted draft project state (created cleanly at step 2 -> 3)
  const [project, setProject] = useState<ProjectRecord | null>(null);
  const [inputs, setInputs] = useState<ProjectInputRecord[]>([]);
  const [completeness, setCompleteness] = useState<CompletenessResponse | null>(null);
  const [inputMode, setInputMode] = useState<"repo" | Exclude<InputKind, "repo" | "answer">>("repo");

  // Step 4: Context & business rules
  const [exposure, setExposure] = useState("internet");
  const [dataSensitivity, setDataSensitivity] = useState<string[]>(["pii"]);
  const [threatActorsInput, setThreatActorsInput] = useState("external_attacker, malicious_insider");
  const [complianceInput, setComplianceInput] = useState("SOC2, OWASP ASVS");
  const [newRuleText, setNewRuleText] = useState("");
  const [businessRules, setBusinessRules] = useState<string[]>([]);

  const [busy, setBusy] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const refreshInputsAndCompleteness = useCallback(async (projectId: string) => {
    const [inputsResp, compResp] = await Promise.all([
      listProjectInputs(projectId),
      getProjectCompleteness(projectId),
    ]);
    setInputs(inputsResp.items);
    setCompleteness(compResp);
  }, []);

  if (!canWrite) {
    return (
      <PermissionDeniedState
        requiredRole="Analyst, Security Lead, or Admin"
        actionDescription="to create a new threat modeling project"
      />
    );
  }

  const toggleInList = (items: string[], value: string): string[] =>
    items.includes(value) ? items.filter((item) => item !== value) : [...items, value];

  const handleNext = async () => {
    setErrorMessage(null);
    if (stepIndex === 0) {
      if (!name.trim()) {
        setErrorMessage("Project name is required before continuing.");
        return;
      }
      setStepIndex(1);
      setMaxReached((m) => Math.max(m, 1));
      return;
    }

    if (stepIndex === 1) {
      setBusy(true);
      try {
        const scope = {
          level: scopeLevel,
          target: scopeTarget.trim() || name.trim(),
        };
        const saved = project
          ? await updateProject(
              project.id,
              {
                name: name.trim(),
                kind,
                purpose: purpose.trim() || null,
                scope,
                approach,
                methodology,
                taxonomies,
                risk_method: riskMethod,
              },
              project.etag,
            )
          : await createProject({
              name: name.trim(),
              kind,
              purpose: purpose.trim() || null,
              scope,
              approach,
              methodology,
              taxonomies,
              risk_method: riskMethod,
            });
        setProject(saved);
        await refreshInputsAndCompleteness(saved.id);
        setInputMode(approach === "artifact" ? "diagram" : "repo");
        setStepIndex(2);
        setMaxReached((m) => Math.max(m, 2));
      } catch (err) {
        setErrorMessage(formatApiError(err, "Unable to save project draft. Retry."));
      } finally {
        setBusy(false);
      }
      return;
    }

    if (stepIndex === 2) {
      if (!completeness?.ready_to_run) {
        setErrorMessage("Mandatory inputs are missing. Add the required source before continuing.");
        return;
      }
      setStepIndex(3);
      setMaxReached((m) => Math.max(m, 3));
      return;
    }

    if (stepIndex === 3 && project) {
      setBusy(true);
      try {
        const threatActors = threatActorsInput
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const compliance = complianceInput
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const updated = await updateProject(
          project.id,
          {
            exposure,
            data_sensitivity: dataSensitivity,
            threat_actors: threatActors,
            compliance,
          },
          project.etag,
        );
        const rulesResp = await putBusinessRules(project.id, businessRules, updated.etag);
        setProject({ ...updated, etag: rulesResp.etag, business_rules: rulesResp.rules });
        setStepIndex(4);
        setMaxReached((m) => Math.max(m, 4));
      } catch (err) {
        setErrorMessage(formatApiError(err, "Failed to save environment context and invariants."));
      } finally {
        setBusy(false);
      }
    }
  };

  const handleAddRule = () => {
    const trimmed = newRuleText.trim();
    if (!trimmed) return;
    if (businessRules.length >= 20) {
      setErrorMessage("A project supports at most 20 business invariants.");
      return;
    }
    setBusinessRules((prev) => [...prev, trimmed]);
    setNewRuleText("");
    setErrorMessage(null);
  };

  return (
    <section aria-label="New project wizard" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="m-0 text-base font-semibold text-ink">New threat model project</h2>
        <Button size="sm" variant="ghost" onClick={onCancel}>
          Back to projects
        </Button>
      </div>

      <WizardStepper
        steps={WIZARD_STEPS}
        currentIndex={stepIndex}
        maxReachedIndex={maxReached}
        onSelectStep={(idx) => {
          setErrorMessage(null);
          setStepIndex(idx);
        }}
      />

      {errorMessage ? (
        <ErrorState
          message={errorMessage}
          onRetry={() => {
            setErrorMessage(null);
          }}
        />
      ) : null}

      {stepIndex === 0 ? (
        <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h3 className="m-0 text-sm font-semibold text-ink">1. Project basics</h3>
          <div className="grid gap-3 md:grid-cols-2">
            <TextField
              label="Project name"
              required
              placeholder="payments-api"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
            />
            <SelectField
              label="Project kind"
              value={kind}
              onChange={(e) => {
                setKind(e.target.value as ProjectKind);
              }}
              options={[
                { value: "application", label: "Application / Service" },
                { value: "estate", label: "IT Estate / Infrastructure" },
              ]}
            />
          </div>
          <TextField
            label="Business purpose"
            placeholder="Process card payments and handle refunds"
            value={purpose}
            onChange={(e) => {
              setPurpose(e.target.value);
            }}
          />
          <div className="grid gap-3 md:grid-cols-2">
            <SelectField
              label="Scope boundary"
              value={scopeLevel}
              onChange={(e) => {
                setScopeLevel(e.target.value);
              }}
              options={[
                { value: "system", label: "Entire system" },
                { value: "service", label: "Single service / API" },
                { value: "feature", label: "Feature change" },
                { value: "diff", label: "Pull request diff" },
              ]}
            />
            <TextField
              label="Target identifier"
              placeholder="svc-payments"
              value={scopeTarget}
              onChange={(e) => {
                setScopeTarget(e.target.value);
              }}
            />
          </div>
        </div>
      ) : null}

      {stepIndex === 1 ? (
        <div className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h3 className="m-0 text-sm font-semibold text-ink">2. Approach & methodology</h3>

          <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
            <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-2">
              Analysis approach
            </legend>
            <div className="grid gap-2 md:grid-cols-3">
              {[
                {
                  id: "code" as ProjectApproach,
                  title: "Analyse codebase",
                  desc: "Mandatory: Git repository or zip archive. Optional: OpenAPI, IaC.",
                },
                {
                  id: "artifact" as ProjectApproach,
                  title: "Analyse diagrams & docs",
                  desc: "Mandatory: architecture diagram or design doc. Optional: OpenAPI, IaC.",
                },
                {
                  id: "shared" as ProjectApproach,
                  title: "Shared model",
                  desc: "Combine model sources or establish an interactive baseline.",
                },
              ].map((opt) => (
                <label
                  key={opt.id}
                  className={`flex cursor-pointer flex-col gap-1 rounded-[var(--radius-control)] border p-3 ${
                    approach === opt.id
                      ? "border-accent bg-accent-weak"
                      : "border-rule bg-surface-subtle"
                  }`}
                >
                  <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                    <input
                      type="radio"
                      name="wizard-approach"
                      value={opt.id}
                      checked={approach === opt.id}
                      onChange={() => {
                        setApproach(opt.id);
                      }}
                    />
                    <span>{opt.title}</span>
                  </div>
                  <span className="text-xs text-ink-2">{opt.desc}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="grid gap-3 md:grid-cols-2">
            <SelectField
              label="Methodology"
              value={methodology}
              onChange={(e) => {
                setMethodology(e.target.value);
              }}
              options={[
                { value: "STRIDE", label: "STRIDE + Attack scenarios" },
                { value: "PASTA", label: "PASTA staged" },
              ]}
            />
            <SelectField
              label="Risk scoring method"
              value={riskMethod}
              onChange={(e) => {
                setRiskMethod(e.target.value);
              }}
              options={[
                { value: "qualitative_matrix", label: "Qualitative 5x5 matrix (default)" },
                { value: "dread", label: "DREAD" },
                { value: "cvss_like", label: "CVSS-style" },
              ]}
            />
          </div>

          <fieldset className="m-0 border-0 p-0">
            <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-2">
              Enabled taxonomies
            </legend>
            <div className="flex flex-wrap gap-3">
              {TAXONOMY_OPTIONS.map((tax) => (
                <CheckboxField
                  key={tax}
                  label={tax}
                  checked={taxonomies.includes(tax)}
                  onChange={() => {
                    setTaxonomies((prev) => toggleInList(prev, tax));
                  }}
                />
              ))}
            </div>
          </fieldset>
        </div>
      ) : null}

      {stepIndex === 2 && project ? (
        <div className="flex flex-col gap-4">
          {completeness ? <CompletenessPanel completeness={completeness} /> : null}

          <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="m-0 text-sm font-semibold text-ink">3. Provide mandatory inputs</h3>
              <SelectField
                label="Input source kind"
                value={inputMode}
                onChange={(e) => {
                  setInputMode(e.target.value as "repo" | Exclude<InputKind, "repo" | "answer">);
                }}
                options={[
                  { value: "repo", label: "Git repository" },
                  { value: "zip", label: "Zip archive" },
                  { value: "diagram", label: "Architecture diagram" },
                  { value: "document", label: "Design document" },
                  { value: "openapi", label: "OpenAPI / GraphQL" },
                  { value: "iac", label: "IaC / Deployment" },
                ]}
              />
            </div>

            {inputMode === "repo" ? (
              <RepoSourceForm
                approach={approach}
                submitting={busy}
                onSubmitRepo={async (payload) => {
                  setBusy(true);
                  setErrorMessage(null);
                  try {
                    await registerRepoInput(project.id, payload);
                    await refreshInputsAndCompleteness(project.id);
                  } catch (err) {
                    setErrorMessage(formatApiError(err, "Failed to register repository."));
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            ) : (
              <FileDropzone
                kind={inputMode}
                submitting={busy}
                onUploadFile={async (file) => {
                  setBusy(true);
                  setErrorMessage(null);
                  try {
                    await uploadFileInput(project.id, {
                      kind: inputMode,
                      approach,
                      file,
                    });
                    await refreshInputsAndCompleteness(project.id);
                  } catch (err) {
                    setErrorMessage(formatApiError(err, "Failed to upload input file."));
                  } finally {
                    setBusy(false);
                  }
                }}
              />
            )}

            <div className="text-xs text-ink-2">
              Registered inputs: <span className="tmp-mono-tabular font-medium text-ink">{inputs.length}</span>
            </div>
          </div>
        </div>
      ) : null}

      {stepIndex === 3 ? (
        <div className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h3 className="m-0 text-sm font-semibold text-ink">4. Environment & business context</h3>
          <div className="grid gap-3 md:grid-cols-3">
            <SelectField
              label="Network exposure"
              value={exposure}
              onChange={(e) => {
                setExposure(e.target.value);
              }}
              options={[
                { value: "internet", label: "Internet-facing" },
                { value: "partner", label: "Partner / B2B" },
                { value: "internal", label: "Internal corporate" },
                { value: "isolated", label: "Air-gapped / isolated" },
              ]}
            />
            <TextField
              label="In-scope threat actors"
              value={threatActorsInput}
              onChange={(e) => {
                setThreatActorsInput(e.target.value);
              }}
            />
            <TextField
              label="Compliance targets"
              value={complianceInput}
              onChange={(e) => {
                setComplianceInput(e.target.value);
              }}
            />
          </div>

          <fieldset className="m-0 border-0 p-0">
            <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-ink-2">
              Data sensitivity
            </legend>
            <div className="flex flex-wrap gap-3">
              {SENSITIVITY_OPTIONS.map((cls) => (
                <CheckboxField
                  key={cls}
                  label={cls.toUpperCase()}
                  checked={dataSensitivity.includes(cls)}
                  onChange={() => {
                    setDataSensitivity((prev) => toggleInList(prev, cls));
                  }}
                />
              ))}
            </div>
          </fieldset>

          <div className="flex flex-col gap-2 border-t border-rule pt-3">
            <span className="text-xs font-semibold uppercase tracking-wide text-ink-2">
              Business invariants ({businessRules.length}/20)
            </span>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-64 flex-1">
                <TextField
                  label="New business invariant"
                  placeholder="Users must never read or modify another tenant's records"
                  value={newRuleText}
                  onChange={(e) => {
                    setNewRuleText(e.target.value);
                  }}
                />
              </div>
              <Button variant="secondary" onClick={handleAddRule}>
                <Plus size={14} aria-hidden="true" />
                <span>Add invariant</span>
              </Button>
            </div>
            {businessRules.length > 0 ? (
              <ul className="m-0 flex list-none flex-col gap-1 p-0">
                {businessRules.map((rule, idx) => (
                  <li
                    key={`${rule}-${String(idx)}`}
                    className="flex items-center justify-between gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle px-2.5 py-1.5 text-sm text-ink"
                  >
                    <span>{rule}</span>
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Remove invariant ${String(idx + 1)}`}
                      onClick={() => {
                        setBusinessRules((prev) => prev.filter((_, i) => i !== idx));
                      }}
                    >
                      <Trash2 size={13} aria-hidden="true" />
                    </Button>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </div>
      ) : null}

      {stepIndex === 4 && project ? (
        <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h3 className="m-0 text-sm font-semibold text-ink">5. Review & confirm project</h3>
          <dl className="m-0 grid gap-2 text-sm md:grid-cols-2">
            <div>
              <dt className="text-xs text-ink-2">Project name</dt>
              <dd className="m-0 font-medium text-ink">{project.name}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-2">Kind & approach</dt>
              <dd className="m-0 font-medium capitalize text-ink">
                {project.kind} · {project.approach}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-ink-2">Inputs registered</dt>
              <dd className="tmp-mono-tabular m-0 font-medium text-ink">{inputs.length}</dd>
            </div>
            <div>
              <dt className="text-xs text-ink-2">Business invariants</dt>
              <dd className="tmp-mono-tabular m-0 font-medium text-ink">
                {businessRules.length}
              </dd>
            </div>
          </dl>
        </div>
      ) : null}

      <div className="flex items-center justify-between border-t border-rule pt-3">
        <Button
          variant="secondary"
          disabled={stepIndex === 0 || busy}
          onClick={() => {
            setErrorMessage(null);
            setStepIndex((i) => Math.max(0, i - 1));
          }}
        >
          <ArrowLeft size={14} aria-hidden="true" />
          <span>Back</span>
        </Button>

        {stepIndex < 4 ? (
          <Button
            variant="primary"
            disabled={busy || (stepIndex === 2 && !completeness?.ready_to_run)}
            onClick={() => {
              void handleNext();
            }}
          >
            <span>Continue</span>
            <ArrowRight size={14} aria-hidden="true" />
          </Button>
        ) : (
          <Button
            variant="primary"
            disabled={!project}
            onClick={() => {
              if (project) onCompleted(project.id);
            }}
          >
            <Check size={14} aria-hidden="true" />
            <span>Finish setup</span>
          </Button>
        )}
      </div>
    </section>
  );
}

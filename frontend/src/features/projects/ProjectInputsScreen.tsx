import { Play, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  CompletenessResponse,
  GapQuestionRecord,
  InputKind,
  ProjectInputRecord,
  ProjectRecord,
} from "../../api/projects";
import {
  answerGapQuestion,
  deleteProjectInput,
  getProject,
  getProjectCompleteness,
  listGapQuestions,
  listProjectInputs,
  registerRepoInput,
  startProjectRun,
  uploadFileInput,
} from "../../api/projects";
import {
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, SelectField } from "../../components/inputs/Controls";
import {
  CompletenessPanel,
  FileDropzone,
  GapQuestionForm,
  RepoSourceForm,
} from "../../components/projects/ProjectPrimitives";
import type { MeUser } from "../../design/types";

type ScreenLoadState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "forbidden"; message: string }
  | {
      status: "ready";
      project: ProjectRecord;
      inputs: ProjectInputRecord[];
      completeness: CompletenessResponse;
      openQuestions: GapQuestionRecord[];
      answeredQuestions: GapQuestionRecord[];
    };

export function ProjectInputsScreen({
  projectId,
  user,
  onRunStarted,
}: {
  projectId: string;
  user: MeUser;
  onRunStarted: (runId: string) => void;
}) {
  const [state, setState] = useState<ScreenLoadState>({ status: "loading" });
  const [inputMode, setInputMode] = useState<"repo" | Exclude<InputKind, "repo" | "answer">>("repo");
  const [submitting, setSubmitting] = useState(false);
  const [startingRun, setStartingRun] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ProjectInputRecord | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";

  const loadScreenData = useCallback(async (): Promise<ScreenLoadState> => {
    try {
      const [project, inputsResp, completeness, openQ, answeredQ] = await Promise.all([
        getProject(projectId),
        listProjectInputs(projectId),
        getProjectCompleteness(projectId),
        listGapQuestions(projectId, "open"),
        listGapQuestions(projectId, "answered"),
      ]);
      return {
        status: "ready",
        project,
        inputs: inputsResp.items,
        completeness,
        openQuestions: openQ.items,
        answeredQuestions: answeredQ.items,
      };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load project inputs. Check connectivity and retry."),
      };
    }
  }, [projectId]);

  const refreshAll = useCallback(async () => {
    setActionError(null);
    const nextState = await loadScreenData();
    setState(nextState);
  }, [loadScreenData]);

  useEffect(() => {
    let cancelled = false;
    void loadScreenData().then((nextState) => {
      if (!cancelled) {
        setState(nextState);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [loadScreenData]);

  const handleStartRun = async () => {
    if (state.status !== "ready") return;
    setStartingRun(true);
    setActionError(null);
    try {
      const resp = await startProjectRun(projectId, {
        approach: state.project.approach,
        input_ids: state.inputs.map((i) => i.id),
      });
      onRunStarted(resp.run_id);
    } catch (err) {
      setActionError(formatApiError(err, "Unable to start pipeline run."));
    } finally {
      setStartingRun(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    setSubmitting(true);
    setActionError(null);
    try {
      await deleteProjectInput(projectId, target.id);
      await refreshAll();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to delete input."));
    } finally {
      setSubmitting(false);
    }
  };

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to view inputs for this project"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void refreshAll();
        }}
      />
    );
  }

  const allQuestions = [...state.openQuestions, ...state.answeredQuestions];

  return (
    <section aria-label="Project inputs and gap questions" className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Inputs & context · {state.project.name}</h2>
          <p className="m-0 text-xs text-ink-2">
            Approach: <span className="capitalize font-medium text-ink">{state.project.approach}</span>
            {state.project.purpose ? ` — ${state.project.purpose}` : ""}
          </p>
        </div>
        <Button
          variant="primary"
          disabled={!canWrite || !state.completeness.ready_to_run || startingRun}
          onClick={() => {
            void handleStartRun();
          }}
        >
          <Play size={14} aria-hidden="true" />
          <span>{startingRun ? "Starting run..." : "Start run"}</span>
        </Button>
      </div>

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "Analyst role or higher is required to upload inputs, answer gap questions, or start runs.",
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

      <CompletenessPanel completeness={state.completeness} />

      {canWrite ? (
        <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="m-0 text-sm font-semibold text-ink">Add input</h3>
            <SelectField
              label="Add input type"
              value={inputMode}
              onChange={(e) => {
                setInputMode(e.target.value as "repo" | Exclude<InputKind, "repo" | "answer">);
              }}
              options={[
                { value: "repo", label: "Repository" },
                { value: "zip", label: "Zip archive" },
                { value: "diagram", label: "Architecture diagram" },
                { value: "document", label: "Design document" },
                { value: "openapi", label: "OpenAPI / GraphQL" },
                { value: "iac", label: "IaC / Deployment" },
                { value: "findings", label: "Scanner findings" },
              ]}
            />
          </div>

          {inputMode === "repo" ? (
            <RepoSourceForm
              approach={state.project.approach}
              submitting={submitting}
              onSubmitRepo={async (payload) => {
                setSubmitting(true);
                setActionError(null);
                try {
                  await registerRepoInput(projectId, payload);
                  await refreshAll();
                } catch (err) {
                  setActionError(formatApiError(err, "Failed to register repository input."));
                } finally {
                  setSubmitting(false);
                }
              }}
            />
          ) : (
            <FileDropzone
              kind={inputMode}
              submitting={submitting}
              onUploadFile={async (file) => {
                setSubmitting(true);
                setActionError(null);
                try {
                  await uploadFileInput(projectId, {
                    kind: inputMode,
                    approach: state.project.approach,
                    file,
                  });
                  await refreshAll();
                } catch (err) {
                  setActionError(formatApiError(err, "Failed to upload input file."));
                } finally {
                  setSubmitting(false);
                }
              }}
            />
          )}
        </div>
      ) : null}

      <div className="flex flex-col gap-2">
        <h3 className="m-0 text-sm font-semibold text-ink">Registered inputs</h3>
        {state.inputs.length === 0 ? (
          <EmptyState
            sentence="No inputs uploaded or connected yet. Connect a Git repository or upload architecture artifacts to begin."
            actionLabel="Select repository form"
            actionDisabled={!canWrite}
            onAction={() => {
              setInputMode("repo");
            }}
          />
        ) : (
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">
                    Kind
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Source / File
                  </th>
                  <th scope="col" className="px-3 py-2">
                    SHA-256
                  </th>
                  <th scope="col" className="px-3 py-2">
                    Size
                  </th>
                  <th scope="col" className="px-3 py-2 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {state.inputs.map((item) => {
                  const displayName =
                    typeof item.meta["filename"] === "string"
                      ? item.meta["filename"]
                      : typeof item.meta["url"] === "string"
                        ? item.meta["url"]
                        : item.storage_uri;
                  const isVision =
                    item.kind === "diagram" &&
                    (/\.(png|jpe?g|pdf)$/i.test(displayName) || item.meta["vision_extracted"] === true);
                  return (
                    <tr key={item.id} className="border-b border-rule last:border-b-0">
                      <td className="px-3 py-2 font-medium capitalize text-ink">{item.kind}</td>
                      <td className="px-3 py-2 text-ink">
                        <div className="flex flex-wrap items-center gap-2">
                          <span>{displayName}</span>
                          {isVision ? (
                            <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-1.5 py-0.5 text-[11px] font-medium text-warn-ink">
                              Vision (low &lt;= 0.50 · gate required)
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                        {item.sha256.slice(0, 12)}
                      </td>
                      <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                        {item.size_bytes !== null ? `${item.size_bytes.toLocaleString()} B` : "—"}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={!canWrite || submitting}
                          aria-label={`Remove input ${displayName}`}
                          onClick={() => {
                            setDeleteTarget(item);
                          }}
                        >
                          <Trash2 size={13} aria-hidden="true" />
                          <span>Remove</span>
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

      <div className="flex flex-col gap-2">
        <div className="flex items-center justify-between">
          <h3 className="m-0 text-sm font-semibold text-ink">Gap questions</h3>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {state.openQuestions.length} open · {state.answeredQuestions.length} answered
          </span>
        </div>
        <GapQuestionForm
          questions={allQuestions}
          readOnly={!canWrite}
          onSaveAnswer={async (questionId, answer) => {
            setActionError(null);
            try {
              await answerGapQuestion(projectId, questionId, answer);
              await refreshAll();
            } catch (err) {
              setActionError(formatApiError(err, "Failed to save gap question answer."));
            }
          }}
        />
      </div>

      <ConfirmDialog
        open={deleteTarget !== null}
        title="Remove input"
        changeSummary={
          deleteTarget
            ? `Remove ${deleteTarget.kind} input (${deleteTarget.sha256.slice(0, 12)}) from this project. Existing immutable model snapshots keep their references.`
            : ""
        }
        confirmLabel="Confirm remove"
        onCancel={() => {
          setDeleteTarget(null);
        }}
        onConfirm={() => {
          void handleConfirmDelete();
        }}
      />
    </section>
  );
}

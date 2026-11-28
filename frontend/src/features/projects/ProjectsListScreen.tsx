import { Archive, Copy, FolderOpen, Plus, Search } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { ProjectKind, ProjectRecord } from "../../api/projects";
import { archiveProject, duplicateProject, listProjects } from "../../api/projects";
import {
  Banner,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, SelectField, TextField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";

type SavedViewId = "default" | "active_apps" | "ready_to_run" | "needs_inputs" | "archived";
type StatusFilter = "active" | "all" | "archived";
type KindFilter = "all" | ProjectKind;
type OwnerFilter = "all" | "mine";

type LoadState =
  | { status: "loading" }
  | { status: "error"; message: string }
  | { status: "forbidden"; message: string }
  | { status: "ready"; items: ProjectRecord[] };

const SAVED_VIEW_OPTIONS = [
  { value: "default", label: "All workspace projects" },
  { value: "active_apps", label: "Active applications" },
  { value: "ready_to_run", label: "Ready to run" },
  { value: "needs_inputs", label: "Needs mandatory inputs" },
  { value: "archived", label: "Archived projects" },
];

export function ProjectsListScreen({
  user,
  onOpenProject,
  onNewProject,
  onProjectsLoaded,
}: {
  user: MeUser;
  onOpenProject: (project: ProjectRecord) => void;
  onNewProject: () => void;
  onProjectsLoaded?: (items: ProjectRecord[]) => void;
}) {
  const [searchQuery, setSearchQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<KindFilter>("all");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>("active");
  const [ownerFilter, setOwnerFilter] = useState<OwnerFilter>("all");
  const [savedView, setSavedView] = useState<SavedViewId>("default");
  const [loadState, setLoadState] = useState<LoadState>({ status: "loading" });
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyProjectId, setBusyProjectId] = useState<string | null>(null);
  const [archiveTarget, setArchiveTarget] = useState<ProjectRecord | null>(null);

  const canWrite = user.role === "admin" || user.role === "security_lead" || user.role === "analyst";
  const canArchive = user.role === "admin" || user.role === "security_lead";

  const includeArchivedInFetch = statusFilter !== "active" || savedView === "archived";

  const fetchLoadState = useCallback(async (): Promise<LoadState> => {
    try {
      const resp = await listProjects({ includeArchived: includeArchivedInFetch, limit: 100 });
      onProjectsLoaded?.(resp.items);
      return { status: "ready", items: resp.items };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load projects. Check server connectivity and retry."),
      };
    }
  }, [includeArchivedInFetch, onProjectsLoaded]);

  const refresh = useCallback(async () => {
    setLoadState({ status: "loading" });
    setActionError(null);
    const nextState = await fetchLoadState();
    setLoadState(nextState);
  }, [fetchLoadState]);

  useEffect(() => {
    let cancelled = false;
    void fetchLoadState().then((nextState) => {
      if (!cancelled) {
        setLoadState(nextState);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchLoadState]);

  const applySavedView = (view: SavedViewId) => {
    setSavedView(view);
    if (view === "default") {
      setKindFilter("all");
      setStatusFilter("active");
    } else if (view === "active_apps") {
      setKindFilter("application");
      setStatusFilter("active");
    } else if (view === "ready_to_run" || view === "needs_inputs") {
      setKindFilter("all");
      setStatusFilter("active");
    } else {
      setKindFilter("all");
      setStatusFilter("archived");
    }
  };

  const filteredItems = useMemo(() => {
    if (loadState.status !== "ready") return [];
    const needle = searchQuery.trim().toLowerCase();
    return loadState.items.filter((project) => {
      if (statusFilter === "active" && project.archived) return false;
      if (statusFilter === "archived" && !project.archived) return false;
      if (kindFilter !== "all" && project.kind !== kindFilter) return false;
      if (ownerFilter === "mine" && project.created_by !== user.id) return false;
      if (savedView === "ready_to_run" && !project.ready_to_run) return false;
      if (savedView === "needs_inputs" && project.ready_to_run) return false;
      if (needle) {
        const hay = `${project.name} ${project.purpose ?? ""} ${project.approach}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [loadState, searchQuery, statusFilter, kindFilter, ownerFilter, savedView, user.id]);

  const handleDuplicate = async (project: ProjectRecord) => {
    setBusyProjectId(project.id);
    setActionError(null);
    try {
      await duplicateProject(project);
      await refresh();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to duplicate project. Retry or check permissions."));
    } finally {
      setBusyProjectId(null);
    }
  };

  const handleConfirmArchive = async () => {
    if (!archiveTarget) return;
    const target = archiveTarget;
    setArchiveTarget(null);
    setBusyProjectId(target.id);
    setActionError(null);
    try {
      await archiveProject(target.id);
      await refresh();
    } catch (err) {
      setActionError(formatApiError(err, "Failed to archive project. Check role permissions and retry."));
    } finally {
      setBusyProjectId(null);
    }
  };

  if (loadState.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (loadState.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Workspace Member"
        actionDescription="to view projects in this tenant"
      />
    );
  }

  if (loadState.status === "error") {
    return (
      <ErrorState
        message={loadState.message}
        onRetry={() => {
          void refresh();
        }}
      />
    );
  }

  return (
    <section aria-label="Projects directory" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Projects</h2>
          <p className="m-0 text-xs text-ink-2">
            Manage threat modeling scopes, mandatory inputs, and analysis readiness.
          </p>
        </div>
        <Button variant="primary" disabled={!canWrite} onClick={onNewProject}>
          <Plus size={14} aria-hidden="true" />
          <span>New project</span>
        </Button>
      </div>

      {!canWrite ? (
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message:
              "Analyst role or higher is required to create or duplicate projects. Security Lead or Admin role is required to archive.",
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

      <div className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 md:grid-cols-5">
        <div className="relative md:col-span-1">
          <TextField
            label="Search projects"
            placeholder="Filter by name..."
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value);
            }}
          />
        </div>
        <SelectField
          label="Kind"
          value={kindFilter}
          onChange={(e) => {
            setKindFilter(e.target.value as KindFilter);
          }}
          options={[
            { value: "all", label: "All kinds" },
            { value: "application", label: "Application" },
            { value: "estate", label: "IT estate" },
          ]}
        />
        <SelectField
          label="Status"
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value as StatusFilter);
          }}
          options={[
            { value: "active", label: "Active only" },
            { value: "all", label: "All (including archived)" },
            { value: "archived", label: "Archived only" },
          ]}
        />
        <SelectField
          label="Owner"
          value={ownerFilter}
          onChange={(e) => {
            setOwnerFilter(e.target.value as OwnerFilter);
          }}
          options={[
            { value: "all", label: "All owners" },
            { value: "mine", label: "Created by me" },
          ]}
        />
        <SelectField
          label="Saved view"
          value={savedView}
          onChange={(e) => {
            applySavedView(e.target.value as SavedViewId);
          }}
          options={SAVED_VIEW_OPTIONS}
        />
      </div>

      {loadState.items.length === 0 ? (
        <EmptyState
          sentence="No projects exist in this workspace yet. Create an application or IT estate project to begin."
          actionLabel="Create project"
          actionDisabled={!canWrite}
          onAction={onNewProject}
        />
      ) : filteredItems.length === 0 ? (
        <EmptyState
          sentence="No projects match the active search or saved view filters."
          actionLabel="Reset filters"
          onAction={() => {
            setSearchQuery("");
            applySavedView("default");
            setOwnerFilter("all");
          }}
        />
      ) : (
        <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                <th scope="col" className="px-3 py-2">
                  Project
                </th>
                <th scope="col" className="px-3 py-2">
                  Kind
                </th>
                <th scope="col" className="px-3 py-2">
                  Approach
                </th>
                <th scope="col" className="px-3 py-2">
                  Readiness
                </th>
                <th scope="col" className="px-3 py-2">
                  Status
                </th>
                <th scope="col" className="px-3 py-2">
                  Created
                </th>
                <th scope="col" className="px-3 py-2 text-right">
                  Actions
                </th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.map((project) => {
                const isBusy = busyProjectId === project.id;
                return (
                  <tr
                    key={project.id}
                    className="border-b border-rule last:border-b-0 hover:bg-surface-subtle"
                  >
                    <td className="px-3 py-2">
                      <button
                        type="button"
                        onClick={() => {
                          onOpenProject(project);
                        }}
                        className="inline-flex items-center gap-1.5 border-0 bg-transparent p-0 text-left text-sm font-medium text-ink underline-offset-2 hover:text-accent hover:underline cursor-pointer"
                      >
                        <Search size={13} aria-hidden="true" className="text-ink-2 shrink-0" />
                        <span>{project.name}</span>
                      </button>
                      {project.purpose ? (
                        <div className="text-xs text-ink-2 truncate max-w-xs">
                          {project.purpose}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-2 capitalize text-ink-2">{project.kind}</td>
                    <td className="px-3 py-2 capitalize text-ink-2">{project.approach}</td>
                    <td className="px-3 py-2">
                      {project.ready_to_run ? (
                        <span className="rounded-[var(--radius-badge)] border border-sev-low bg-ok-bg px-1.5 py-0.5 text-xs font-medium text-ok-ink">
                          Ready to run
                        </span>
                      ) : (
                        <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-1.5 py-0.5 text-xs font-medium text-warn-ink">
                          Missing {project.missing_mandatory.length} input(s)
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2">
                      <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-1.5 py-0.5 text-xs text-ink-2">
                        {project.archived ? "Archived" : "Active"}
                      </span>
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {project.created_at.slice(0, 10)}
                    </td>
                    <td className="px-3 py-2">
                      <div className="flex justify-end gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          aria-label={`Open ${project.name}`}
                          onClick={() => {
                            onOpenProject(project);
                          }}
                        >
                          <FolderOpen size={13} aria-hidden="true" />
                          <span>Open</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={!canWrite || isBusy}
                          aria-label={`Duplicate ${project.name}`}
                          onClick={() => {
                            void handleDuplicate(project);
                          }}
                        >
                          <Copy size={13} aria-hidden="true" />
                          <span>Duplicate</span>
                        </Button>
                        {!project.archived ? (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={!canArchive || isBusy}
                            aria-label={`Archive ${project.name}`}
                            onClick={() => {
                              setArchiveTarget(project);
                            }}
                          >
                            <Archive size={13} aria-hidden="true" />
                            <span>Archive</span>
                          </Button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={archiveTarget !== null}
        title="Archive project"
        changeSummary={
          archiveTarget
            ? `Archive project "${archiveTarget.name}". Historical model versions, threats, and audit entries remain read-only.`
            : ""
        }
        confirmLabel="Confirm archive"
        onCancel={() => {
          setArchiveTarget(null);
        }}
        onConfirm={() => {
          void handleConfirmArchive();
        }}
      />
    </section>
  );
}

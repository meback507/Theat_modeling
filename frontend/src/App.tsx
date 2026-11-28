import { useCallback, useEffect, useState } from "react";
import { ApiError, fetchMe, logout } from "./api/auth";
import type { ProjectRecord } from "./api/projects";
import { listProjects } from "./api/projects";
import { VerificationBadge } from "./components/badges/RiskBadges";
import {
  Banner,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "./components/feedback/Feedback";
import { Button } from "./components/inputs/Controls";
import { AppShell } from "./components/shell/Shell";
import { applyTheme, getStoredTheme } from "./design/theme";
import type { CommandItem, MeUser, NavItem, ProjectSummary, ThemeMode } from "./design/types";
import { LoginScreen } from "./features/auth/LoginScreen";
import { NewProjectWizard } from "./features/projects/NewProjectWizard";
import { ProjectInputsScreen } from "./features/projects/ProjectInputsScreen";
import { ProjectsListScreen } from "./features/projects/ProjectsListScreen";
import { DesignShowcasePage } from "./routes/DesignShowcasePage";

const NAV_ITEMS: NavItem[] = [
  { id: "projects", label: "Projects", href: "/projects" },
  { id: "models", label: "Models", href: "/models" },
  { id: "threats", label: "Threats", href: "/threats" },
  { id: "coverage", label: "Coverage", href: "/coverage" },
  { id: "runs", label: "Runs", href: "/runs" },
  { id: "reports", label: "Reports", href: "/reports" },
  { id: "settings", label: "Settings", href: "/settings" },
  { id: "audit", label: "Audit", href: "/audit" },
];

type SessionState =
  | { status: "loading" }
  | { status: "unauthenticated" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | { status: "authenticated"; user: MeUser };

type ParsedRoute =
  | { kind: "projects" }
  | { kind: "new_project" }
  | { kind: "project_overview"; projectId: string }
  | { kind: "project_inputs"; projectId: string }
  | { kind: "project_run"; projectId: string; runId: string };

function parseAppRoute(pathname: string): ParsedRoute {
  if (pathname === "/projects/new") {
    return { kind: "new_project" };
  }
  const runMatch = /^\/projects\/([^/]+)\/runs\/([^/]+)\/?$/.exec(pathname);
  if (runMatch?.[1] && runMatch[2]) {
    return { kind: "project_run", projectId: runMatch[1], runId: runMatch[2] };
  }
  const inputsMatch = /^\/projects\/([^/]+)\/inputs\/?$/.exec(pathname);
  if (inputsMatch?.[1]) {
    return { kind: "project_inputs", projectId: inputsMatch[1] };
  }
  const projMatch = /^\/projects\/([^/]+)\/?$/.exec(pathname);
  if (projMatch?.[1] && projMatch[1] !== "new") {
    return { kind: "project_overview", projectId: projMatch[1] };
  }
  return { kind: "projects" };
}

function isDesignRouteAvailable(): boolean {
  return import.meta.env.DEV || import.meta.env.MODE === "test";
}

export function App() {
  const [pathname, setPathname] = useState<string>(() => window.location.pathname);
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [session, setSession] = useState<SessionState>({ status: "loading" });

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    const onPop = () => {
      setPathname(window.location.pathname);
    };
    window.addEventListener("popstate", onPop);
    return () => {
      window.removeEventListener("popstate", onPop);
    };
  }, []);

  const navigateTo = useCallback((nextPath: string) => {
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, "", nextPath);
      setPathname(nextPath);
    }
  }, []);

  const applyAuthFailure = useCallback((err: unknown): SessionState => {
    if (err instanceof ApiError) {
      if (err.status === 401) {
        return { status: "unauthenticated" };
      }
      if (err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: `${err.message}. Check server health and retry.`,
      };
    }
    return {
      status: "error",
      message: "Failed to verify session with server. Check API connectivity and retry.",
    };
  }, []);

  const retrySession = useCallback(async () => {
    setSession({ status: "loading" });
    try {
      const user = await fetchMe();
      setSession({ status: "authenticated", user });
    } catch (err) {
      setSession(applyAuthFailure(err));
    }
  }, [applyAuthFailure]);

  useEffect(() => {
    if (pathname === "/design" && isDesignRouteAvailable()) {
      return;
    }
    let cancelled = false;
    void fetchMe()
      .then((user) => {
        if (!cancelled) {
          setSession({ status: "authenticated", user });
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setSession(applyAuthFailure(err));
        }
      });
    return () => {
      cancelled = true;
    };
  }, [pathname, applyAuthFailure]);

  useEffect(() => {
    if (session.status !== "authenticated") return;
    let cancelled = false;
    void listProjects({ limit: 50 })
      .then((resp) => {
        if (!cancelled) {
          setProjects(resp.items);
        }
      })
      .catch(() => {
        // Screen-level queries display errors cleanly without tearing down AppShell
      });
    return () => {
      cancelled = true;
    };
  }, [session]);

  if (pathname === "/design" && isDesignRouteAvailable()) {
    return <DesignShowcasePage />;
  }

  if (session.status === "loading") {
    return (
      <main className="mx-auto flex min-h-screen max-w-4xl flex-col gap-4 bg-paper p-6 text-ink">
        <header className="border-b border-rule pb-3">
          <h1 className="m-0 text-lg font-semibold text-ink">Threat Modeling Platform</h1>
        </header>
        <Skeleton rows={5} />
      </main>
    );
  }

  if (session.status === "unauthenticated") {
    return (
      <LoginScreen
        onSuccess={(user) => {
          setSession({ status: "authenticated", user });
        }}
        showDesignLink={isDesignRouteAvailable()}
        onOpenDesign={() => {
          navigateTo("/design");
        }}
      />
    );
  }

  if (session.status === "forbidden") {
    return (
      <main className="mx-auto flex min-h-screen max-w-2xl flex-col gap-4 bg-paper p-6 text-ink">
        <h1 className="m-0 text-lg font-semibold text-ink">Threat Modeling Platform</h1>
        <PermissionDeniedState
          requiredRole="Workspace Member"
          actionDescription="to access this tenant workspace"
        />
      </main>
    );
  }

  if (session.status === "error") {
    return (
      <main className="mx-auto flex min-h-screen max-w-2xl flex-col gap-4 bg-paper p-6 text-ink">
        <h1 className="m-0 text-lg font-semibold text-ink">Threat Modeling Platform</h1>
        <ErrorState
          message={session.message}
          onRetry={() => {
            void retrySession();
          }}
        />
      </main>
    );
  }

  const route = parseAppRoute(pathname);
  const routeProjectId =
    route.kind === "project_inputs" ||
    route.kind === "project_overview" ||
    route.kind === "project_run"
      ? route.projectId
      : selectedProjectId || projects[0]?.id || "default";

  const projectSummaries: ProjectSummary[] =
    projects.length > 0
      ? projects.map((p) => ({ id: p.id, name: p.name, kind: p.kind }))
      : [{ id: "default", name: "Workspace Projects", kind: "application" }];

  const activeNav = route.kind === "project_run" ? "runs" : "projects";
  const activeTab = route.kind === "project_inputs" ? "inputs" : "overview";

  const commands: CommandItem[] = [
    {
      id: "nav-projects",
      label: "Go to Projects",
      section: "Navigation",
      onSelect: () => {
        navigateTo("/projects");
      },
    },
    {
      id: "nav-new-project",
      label: "Create new project",
      section: "Actions",
      onSelect: () => {
        navigateTo("/projects/new");
      },
    },
    ...(isDesignRouteAvailable()
      ? [
          {
            id: "nav-design",
            label: "Open /design component gallery",
            section: "Developer",
            onSelect: () => {
              navigateTo("/design");
            },
          },
        ]
      : []),
  ];

  const renderMainContent = () => {
    if (route.kind === "new_project") {
      return (
        <NewProjectWizard
          user={session.user}
          onCancel={() => {
            navigateTo("/projects");
          }}
          onCompleted={(projectId) => {
            setSelectedProjectId(projectId);
            navigateTo(`/projects/${projectId}/inputs`);
          }}
        />
      );
    }
    if (route.kind === "project_inputs") {
      return (
        <ProjectInputsScreen
          key={route.projectId}
          projectId={route.projectId}
          user={session.user}
          onRunStarted={(runId) => {
            navigateTo(`/projects/${route.projectId}/runs/${runId}`);
          }}
        />
      );
    }
    if (route.kind === "project_run") {
      return (
        <section className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h2 className="m-0 text-base font-semibold text-ink">Pipeline run queued</h2>
          <p className="tmp-mono-tabular m-0 text-sm text-ink-2">
            Run ID: {route.runId}
          </p>
          <Banner
            variant="info"
            banner={{
              type: "rules-only-mode",
              message: "Run timeline and live stage inspector will activate in Step F3.",
              actionLabel: "Back to inputs",
              onAction: () => {
                navigateTo(`/projects/${route.projectId}/inputs`);
              },
            }}
          />
        </section>
      );
    }
    if (route.kind === "project_overview") {
      return (
        <section className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <h2 className="m-0 text-base font-semibold text-ink">Project workspace</h2>
          <Banner
            variant="info"
            banner={{
              type: "rules-only-mode",
              message: "Configure repository or diagram inputs and answer gap questions before starting a run.",
              actionLabel: "Open inputs",
              onAction: () => {
                navigateTo(`/projects/${route.projectId}/inputs`);
              },
            }}
          />
        </section>
      );
    }
    return (
      <ProjectsListScreen
        user={session.user}
        onProjectsLoaded={(items) => {
          setProjects(items);
        }}
        onOpenProject={(proj) => {
          setSelectedProjectId(proj.id);
          navigateTo(`/projects/${proj.id}/inputs`);
        }}
        onNewProject={() => {
          navigateTo("/projects/new");
        }}
      />
    );
  };

  return (
    <AppShell
      navItems={NAV_ITEMS}
      activeNavId={activeNav}
      onNavigate={(item) => {
        if (item.id === "projects") {
          navigateTo("/projects");
        } else if (routeProjectId && routeProjectId !== "default" && item.id === "runs") {
          navigateTo(`/projects/${routeProjectId}/inputs`);
        } else {
          navigateTo("/projects");
        }
      }}
      projects={projectSummaries}
      activeProjectId={routeProjectId}
      onSelectProject={(id) => {
        setSelectedProjectId(id);
        if (id && id !== "default") {
          navigateTo(`/projects/${id}/inputs`);
        }
      }}
      pageTitle="Threat Modeling Platform"
      pageStatus={<VerificationBadge state="plausible" />}
      primaryAction={
        isDesignRouteAvailable() ? (
          <Button
            variant="secondary"
            onClick={() => {
              navigateTo("/design");
            }}
          >
            Component gallery
          </Button>
        ) : undefined
      }
      tabs={
        route.kind === "projects" || route.kind === "new_project"
          ? undefined
          : [
              { id: "overview", label: "Overview" },
              { id: "inputs", label: "Inputs" },
            ]
      }
      activeTabId={activeTab}
      onSelectTab={(tabId) => {
        if (!routeProjectId || routeProjectId === "default") return;
        if (tabId === "inputs") {
          navigateTo(`/projects/${routeProjectId}/inputs`);
        } else {
          navigateTo(`/projects/${routeProjectId}`);
        }
      }}
      commands={commands}
      theme={theme}
      onChangeTheme={setTheme}
      user={session.user}
      onLogout={() => {
        void logout().finally(() => {
          setSession({ status: "unauthenticated" });
        });
      }}
      inspectorOpen={inspectorOpen}
      onCloseInspector={() => {
        setInspectorOpen(false);
      }}
      inspectorContent={
        <p className="tmp-prose m-0 text-sm text-ink-2">
          Select an evidence chip or table row to view cited lines, diagrams, or document passages.
        </p>
      }
    >
      {renderMainContent()}
    </AppShell>
  );
}

import type { ReactNode } from "react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, fetchMe, logout } from "./api/auth";
import { fetchEstateCatalog } from "./api/estate";
import type { ProjectRecord } from "./api/projects";
import { listProjects } from "./api/projects";
import { listProjectVersions } from "./api/runs";
import { VerificationBadge } from "./components/badges/RiskBadges";
import {
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "./components/feedback/Feedback";
import { Button } from "./components/inputs/Controls";
import { AppShell } from "./components/shell/Shell";
import { applyTheme, getStoredTheme } from "./design/theme";
import type { CommandItem, MeUser, NavItem, ProjectSummary, ThemeMode } from "./design/types";
import { AuditLogScreen } from "./features/audit/AuditLogScreen";
import { LoginScreen } from "./features/auth/LoginScreen";
import { EstateScreen } from "./features/estate/EstateScreen";
import { ModelGraphScreen } from "./features/model/ModelGraphScreen";
import { NewProjectWizard } from "./features/projects/NewProjectWizard";
import { ProjectInputsScreen } from "./features/projects/ProjectInputsScreen";
import { ProjectsListScreen } from "./features/projects/ProjectsListScreen";
import { CoverageMatrixScreen } from "./features/reports/CoverageMatrixScreen";
import { ProjectOverviewScreen } from "./features/reports/ProjectOverviewScreen";
import { ReportsExportsScreen } from "./features/reports/ReportsExportsScreen";
import { ConfirmationGateScreen } from "./features/runs/ConfirmationGateScreen";
import { RunDetailScreen } from "./features/runs/RunDetailScreen";
import { SettingsScreen } from "./features/settings/SettingsScreen";
import { ThreatRegisterScreen } from "./features/threats/ThreatRegisterScreen";
import { VersionsDiffScreen } from "./features/versions/VersionsDiffScreen";
import { VulnerabilityContextScreen } from "./features/vuln/VulnerabilityContextScreen";
import { DesignShowcasePage } from "./routes/DesignShowcasePage";

const NAV_ITEMS: NavItem[] = [
  { id: "projects", label: "Projects", href: "/projects" },
  { id: "models", label: "Models", href: "/models" },
  { id: "threats", label: "Threats", href: "/threats" },
  { id: "coverage", label: "Coverage", href: "/coverage" },
  { id: "runs", label: "Runs", href: "/runs" },
  { id: "vuln", label: "Vuln Context", href: "/vuln", featureFlagged: true },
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
  | { kind: "vuln" }
  | { kind: "estate" }
  | { kind: "settings" }
  | { kind: "audit" }
  | { kind: "project_overview"; projectId: string }
  | { kind: "project_inputs"; projectId: string }
  | { kind: "project_run"; projectId: string; runId: string }
  | { kind: "project_gate"; projectId: string; versionId: string | null }
  | { kind: "project_model"; projectId: string; versionId: string | null }
  | {
      kind: "project_threats";
      projectId: string;
      versionId: string | null;
      threatId: string | null;
      riskFilter: string | null;
    }
  | { kind: "project_coverage"; projectId: string; versionId: string | null }
  | { kind: "project_versions"; projectId: string }
  | { kind: "project_reports"; projectId: string; versionId: string | null };

function parseAppRoute(locationLike: { pathname: string; search: string }): ParsedRoute {
  const { pathname, search } = locationLike;
  if (pathname === "/settings" || pathname === "/settings/") {
    return { kind: "settings" };
  }
  if (pathname === "/vuln" || pathname === "/vuln/") {
    return { kind: "vuln" };
  }
  if (pathname === "/estate" || pathname === "/estate/") {
    return { kind: "estate" };
  }
  if (pathname === "/audit" || pathname === "/audit/") {
    return { kind: "audit" };
  }
  if (pathname === "/projects/new") {
    return { kind: "new_project" };
  }
  const runMatch = /^\/projects\/([^/]+)\/runs\/([^/]+)\/?$/.exec(pathname);
  if (runMatch?.[1] && runMatch[2]) {
    return { kind: "project_run", projectId: runMatch[1], runId: runMatch[2] };
  }
  const gateMatch = /^\/projects\/([^/]+)\/gate\/?$/.exec(pathname);
  if (gateMatch?.[1]) {
    const params = new URLSearchParams(search);
    return {
      kind: "project_gate",
      projectId: gateMatch[1],
      versionId: params.get("versionId"),
    };
  }
  const modelMatch = /^\/projects\/([^/]+)\/model\/?$/.exec(pathname);
  if (modelMatch?.[1]) {
    const params = new URLSearchParams(search);
    return {
      kind: "project_model",
      projectId: modelMatch[1],
      versionId: params.get("versionId"),
    };
  }
  const threatsMatch = /^\/projects\/([^/]+)\/threats\/?$/.exec(pathname);
  if (threatsMatch?.[1]) {
    const params = new URLSearchParams(search);
    return {
      kind: "project_threats",
      projectId: threatsMatch[1],
      versionId: params.get("versionId"),
      threatId: params.get("threatId"),
      riskFilter: params.get("risk"),
    };
  }
  const coverageMatch = /^\/projects\/([^/]+)\/coverage\/?$/.exec(pathname);
  if (coverageMatch?.[1]) {
    const params = new URLSearchParams(search);
    return {
      kind: "project_coverage",
      projectId: coverageMatch[1],
      versionId: params.get("versionId"),
    };
  }
  const versionsMatch = /^\/projects\/([^/]+)\/versions\/?$/.exec(pathname);
  if (versionsMatch?.[1]) {
    return { kind: "project_versions", projectId: versionsMatch[1] };
  }
  const reportsMatch = /^\/projects\/([^/]+)\/reports\/?$/.exec(pathname);
  if (reportsMatch?.[1]) {
    const params = new URLSearchParams(search);
    return {
      kind: "project_reports",
      projectId: reportsMatch[1],
      versionId: params.get("versionId"),
    };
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

function VersionRouteResolver({
  projectId,
  explicitVersionId,
  onBack,
  renderVersion,
}: {
  projectId: string;
  explicitVersionId: string | null;
  onBack: () => void;
  renderVersion: (versionId: string) => ReactNode;
}) {
  const [resolvedVersionId, setResolvedVersionId] = useState<string | null>(explicitVersionId);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (explicitVersionId) {
      return;
    }
    let cancelled = false;
    void listProjectVersions(projectId)
      .then((resp) => {
        if (cancelled) return;
        const latest = resp.items[0];
        if (latest) {
          setResolvedVersionId(latest.id);
        } else {
          setLoadError("No model version exists for this project yet. Run analysis from Inputs first.");
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setLoadError(err instanceof Error ? err.message : "Failed to look up project versions.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [projectId, explicitVersionId]);

  const activeVersionId = explicitVersionId ?? resolvedVersionId;
  if (loadError) {
    return <ErrorState message={loadError} onRetry={onBack} />;
  }
  if (!activeVersionId) {
    return <Skeleton rows={5} />;
  }

  return <>{renderVersion(activeVersionId)}</>;
}

export function App() {
  const [locationUrl, setLocationUrl] = useState<{ pathname: string; search: string }>(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }));
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [estateEnabled, setEstateEnabled] = useState(false);
  const [session, setSession] = useState<SessionState>({ status: "loading" });

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    const onPop = () => {
      setLocationUrl({
        pathname: window.location.pathname,
        search: window.location.search,
      });
    };
    window.addEventListener("popstate", onPop);
    return () => {
      window.removeEventListener("popstate", onPop);
    };
  }, []);

  const navigateTo = useCallback((nextUrl: string) => {
    const parsed = new URL(nextUrl, window.location.origin);
    const fullCurrent = `${window.location.pathname}${window.location.search}`;
    const fullNext = `${parsed.pathname}${parsed.search}`;
    if (fullCurrent !== fullNext) {
      window.history.pushState({}, "", fullNext);
      setLocationUrl({ pathname: parsed.pathname, search: parsed.search });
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
    if (locationUrl.pathname === "/design" && isDesignRouteAvailable()) {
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
  }, [locationUrl.pathname, applyAuthFailure]);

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
    void fetchEstateCatalog()
      .then(() => {
        if (!cancelled) {
          setEstateEnabled(true);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setEstateEnabled(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [session]);

  if (locationUrl.pathname === "/design" && isDesignRouteAvailable()) {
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

  const route = parseAppRoute(locationUrl);
  const routeProjectId =
    route.kind === "projects" ||
    route.kind === "new_project" ||
    route.kind === "vuln" ||
    route.kind === "estate" ||
    route.kind === "settings" ||
    route.kind === "audit"
      ? selectedProjectId || projects[0]?.id || "default"
      : route.projectId;

  const projectSummaries: ProjectSummary[] =
    projects.length > 0
      ? projects.map((p) => ({ id: p.id, name: p.name, kind: p.kind }))
      : [{ id: "default", name: "Workspace Projects", kind: "application" }];

  const activeNav =
    route.kind === "settings"
      ? "settings"
      : route.kind === "vuln"
        ? "vuln"
        : route.kind === "estate"
          ? "estate"
          : route.kind === "audit"
          ? "audit"
          : route.kind === "project_run"
            ? "runs"
            : route.kind === "project_model"
              ? "models"
              : route.kind === "project_threats"
                ? "threats"
                : route.kind === "project_coverage"
                  ? "coverage"
                  : route.kind === "project_reports"
                    ? "reports"
                    : "projects";
  const activeTab =
    route.kind === "project_inputs"
      ? "inputs"
      : route.kind === "project_gate"
        ? "gate"
        : route.kind === "project_model"
          ? "model"
          : route.kind === "project_threats"
            ? "threats"
            : route.kind === "project_coverage"
              ? "coverage"
              : route.kind === "project_versions"
                ? "versions"
                : route.kind === "project_reports"
                  ? "reports"
                  : "overview";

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
      id: "nav-settings",
      label: "Open Platform Settings",
      section: "Navigation",
      onSelect: () => {
        navigateTo("/settings");
      },
    },
    {
      id: "nav-vuln",
      label: "Open Vulnerability Context",
      section: "Navigation",
      onSelect: () => {
        navigateTo("/vuln");
      },
    },
    ...(estateEnabled
      ? [
          {
            id: "nav-estate",
            label: "Open IT Estate Workspace",
            section: "Navigation",
            onSelect: () => {
              navigateTo("/estate");
            },
          },
        ]
      : []),
    {
      id: "nav-audit",
      label: "Open Immutable Audit Log",
      section: "Navigation",
      onSelect: () => {
        navigateTo("/audit");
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
    if (route.kind === "settings") {
      return (
        <SettingsScreen
          user={session.user}
          theme={theme}
          onChangeTheme={setTheme}
        />
      );
    }
    if (route.kind === "vuln") {
      return (
        <VulnerabilityContextScreen
          user={session.user}
          activeProjectId={selectedProjectId || projects[0]?.id}
        />
      );
    }
    if (route.kind === "estate") {
      return <EstateScreen user={session.user} />;
    }
    if (route.kind === "audit") {
      return <AuditLogScreen user={session.user} />;
    }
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
        <RunDetailScreen
          key={route.runId}
          projectId={route.projectId}
          runId={route.runId}
          user={session.user}
          onBackToInputs={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          onOpenGate={(versionId) => {
            navigateTo(`/projects/${route.projectId}/gate?versionId=${encodeURIComponent(versionId)}`);
          }}
        />
      );
    }
    if (route.kind === "project_gate") {
      return (
        <VersionRouteResolver
          projectId={route.projectId}
          explicitVersionId={route.versionId}
          onBack={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          renderVersion={(vid) => (
            <ConfirmationGateScreen
              key={vid}
              projectId={route.projectId}
              versionId={vid}
              user={session.user}
              onBack={() => {
                navigateTo(`/projects/${route.projectId}/inputs`);
              }}
              onApproved={(res) => {
                navigateTo(`/projects/${route.projectId}/model?versionId=${encodeURIComponent(res.version_id)}`);
              }}
            />
          )}
        />
      );
    }
    if (route.kind === "project_model") {
      return (
        <VersionRouteResolver
          projectId={route.projectId}
          explicitVersionId={route.versionId}
          onBack={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          renderVersion={(vid) => (
            <ModelGraphScreen
              key={vid}
              projectId={route.projectId}
              versionId={vid}
              user={session.user}
              onOpenGate={(gateVid) => {
                navigateTo(`/projects/${route.projectId}/gate?versionId=${encodeURIComponent(gateVid)}`);
              }}
              onOpenThreat={(tid) => {
                navigateTo(`/projects/${route.projectId}/threats?threatId=${encodeURIComponent(tid)}`);
              }}
            />
          )}
        />
      );
    }
    if (route.kind === "project_threats") {
      return (
        <VersionRouteResolver
          projectId={route.projectId}
          explicitVersionId={route.versionId}
          onBack={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          renderVersion={(vid) => (
            <ThreatRegisterScreen
              key={`${vid}-${route.riskFilter ?? ""}`}
              projectId={route.projectId}
              versionId={vid}
              user={session.user}
              initialThreatId={route.threatId}
              initialRiskFilter={route.riskFilter}
            />
          )}
        />
      );
    }
    if (route.kind === "project_coverage") {
      return (
        <VersionRouteResolver
          projectId={route.projectId}
          explicitVersionId={route.versionId}
          onBack={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          renderVersion={(vid) => (
            <CoverageMatrixScreen
              key={vid}
              projectId={route.projectId}
              versionId={vid}
              onSelectRiskFilter={(risk) => {
                navigateTo(
                  `/projects/${route.projectId}/threats?versionId=${encodeURIComponent(vid)}&risk=${encodeURIComponent(risk)}`,
                );
              }}
            />
          )}
        />
      );
    }
    if (route.kind === "project_versions") {
      return (
        <VersionsDiffScreen
          key={route.projectId}
          projectId={route.projectId}
          user={session.user}
          onStartBaselineRun={(runId) => {
            navigateTo(`/projects/${route.projectId}/runs/${runId}`);
          }}
          onBackToInputs={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
        />
      );
    }
    if (route.kind === "project_reports") {
      return (
        <VersionRouteResolver
          projectId={route.projectId}
          explicitVersionId={route.versionId}
          onBack={() => {
            navigateTo(`/projects/${route.projectId}/inputs`);
          }}
          renderVersion={(vid) => (
            <ReportsExportsScreen key={vid} projectId={route.projectId} versionId={vid} user={session.user} />
          )}
        />
      );
    }
    if (route.kind === "project_overview") {
      return (
        <ProjectOverviewScreen
          key={route.projectId}
          projectId={route.projectId}
          user={session.user}
          onNavigateSection={(sec) => {
            navigateTo(`/projects/${route.projectId}/${sec}`);
          }}
          onOpenRun={(runId) => {
            navigateTo(`/projects/${route.projectId}/runs/${runId}`);
          }}
        />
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

  const visibleNavItems: NavItem[] = estateEnabled
    ? [
        ...NAV_ITEMS.slice(0, 6),
        { id: "estate", label: "IT Estate", href: "/estate", featureFlagged: true },
        ...NAV_ITEMS.slice(6),
      ]
    : NAV_ITEMS;

  return (
    <AppShell
      navItems={visibleNavItems}
      activeNavId={activeNav}
      onNavigate={(item) => {
        if (item.id === "projects") {
          navigateTo("/projects");
        } else if (item.id === "vuln") {
          navigateTo("/vuln");
        } else if (item.id === "estate") {
          navigateTo("/estate");
        } else if (item.id === "settings") {
          navigateTo("/settings");
        } else if (item.id === "audit") {
          navigateTo("/audit");
        } else if (routeProjectId && routeProjectId !== "default") {
          if (item.id === "models") navigateTo(`/projects/${routeProjectId}/model`);
          else if (item.id === "threats") navigateTo(`/projects/${routeProjectId}/threats`);
          else if (item.id === "coverage") navigateTo(`/projects/${routeProjectId}/coverage`);
          else if (item.id === "reports") navigateTo(`/projects/${routeProjectId}/reports`);
          else navigateTo(`/projects/${routeProjectId}`);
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
        route.kind === "projects" ||
        route.kind === "new_project" ||
        route.kind === "vuln" ||
        route.kind === "estate" ||
        route.kind === "settings" ||
        route.kind === "audit"
          ? undefined
          : [
              { id: "overview", label: "Overview" },
              { id: "inputs", label: "Inputs" },
              { id: "gate", label: "Gate" },
              { id: "model", label: "Model" },
              { id: "threats", label: "Threats" },
              { id: "coverage", label: "Coverage" },
              { id: "versions", label: "Versions" },
              { id: "reports", label: "Reports" },
            ]
      }
      activeTabId={activeTab}
      onSelectTab={(tabId) => {
        if (!routeProjectId || routeProjectId === "default") return;
        if (tabId === "overview") {
          navigateTo(`/projects/${routeProjectId}`);
        } else {
          navigateTo(`/projects/${routeProjectId}/${tabId}`);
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

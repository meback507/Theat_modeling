import { useCallback, useEffect, useState } from "react";
import { ApiError, fetchMe, logout } from "./api/auth";
import { VerificationBadge } from "./components/badges/RiskBadges";
import {
  Banner,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "./components/feedback/Feedback";
import { Button } from "./components/inputs/Controls";
import { AppShell } from "./components/shell/Shell";
import { applyTheme, getStoredTheme } from "./design/theme";
import type { CommandItem, MeUser, NavItem, ThemeMode } from "./design/types";
import { LoginScreen } from "./features/auth/LoginScreen";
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

function isDesignRouteAvailable(): boolean {
  return import.meta.env.DEV || import.meta.env.MODE === "test";
}

export function App() {
  const [pathname, setPathname] = useState<string>(() => window.location.pathname);
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());
  const [activeNav, setActiveNav] = useState("projects");
  const [activeTab, setActiveTab] = useState("overview");
  const [activeProject, setActiveProject] = useState("default");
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

  const commands: CommandItem[] = [
    {
      id: "nav-projects",
      label: "Go to Projects",
      section: "Navigation",
      onSelect: () => {
        setActiveNav("projects");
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

  return (
    <AppShell
      navItems={NAV_ITEMS}
      activeNavId={activeNav}
      onNavigate={(item) => {
        setActiveNav(item.id);
      }}
      projects={[{ id: "default", name: "Workspace Projects", kind: "application" }]}
      activeProjectId={activeProject}
      onSelectProject={setActiveProject}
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
      tabs={[
        { id: "overview", label: "Overview" },
        { id: "inputs", label: "Inputs" },
        { id: "model", label: "Model" },
        { id: "gate", label: "Gate" },
        { id: "threats", label: "Threats" },
        { id: "coverage", label: "Coverage" },
      ]}
      activeTabId={activeTab}
      onSelectTab={setActiveTab}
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
      <div className="flex flex-col gap-4">
        <Banner
          variant="info"
          banner={{
            type: "rules-only-mode",
            message: "No model version selected yet. Create a project to acquire inputs.",
          }}
        />
        <EmptyState
          sentence="No projects exist in this workspace yet. Create an application or IT estate project to begin."
          actionLabel="Create project"
          onAction={() => {
            setInspectorOpen(true);
          }}
        />
      </div>
    </AppShell>
  );
}

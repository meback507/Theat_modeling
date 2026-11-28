import {
  Activity,
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  Database,
  FileBarChart2,
  FolderKanban,
  Layers,
  LogOut,
  Monitor,
  Moon,
  Network,
  PanelRightClose,
  Search,
  Settings,
  ShieldAlert,
  Sun,
  User,
  X,
} from "lucide-react";
import type { KeyboardEvent, ReactNode } from "react";
import { useEffect, useId, useRef, useState } from "react";
import type { CommandItem, MeUser, NavItem, ProjectSummary, ThemeMode } from "../../design/types";
import { Button, Kbd, SelectField } from "../inputs/Controls";

export function NavRail({
  items,
  activeId,
  collapsed,
  onToggleCollapse,
  onNavigate,
}: {
  items: NavItem[];
  activeId: string;
  collapsed: boolean;
  onToggleCollapse: () => void;
  onNavigate: (item: NavItem) => void;
}) {
  const icons: Record<string, typeof FolderKanban> = {
    projects: FolderKanban,
    models: Database,
    threats: ShieldAlert,
    coverage: Layers,
    runs: Activity,
    vuln: ShieldAlert,
    estate: Network,
    reports: FileBarChart2,
    settings: Settings,
    audit: ClipboardList,
  };

  return (
    <nav
      aria-label="Primary navigation"
      className="flex shrink-0 flex-col border-r border-rule bg-rail text-rail-ink transition-all duration-[var(--motion-fast)]"
      style={{
        width: collapsed ? "var(--rail-collapsed)" : "var(--rail-expanded)",
      }}
    >
      <div className="flex h-12 items-center justify-between border-b border-rule/30 px-3">
        {!collapsed ? (
          <span className="text-sm font-semibold tracking-tight text-rail-ink truncate">
            ThreatModel
          </span>
        ) : null}
        <button
          type="button"
          onClick={onToggleCollapse}
          aria-label={collapsed ? "Expand navigation rail" : "Collapse navigation rail"}
          className="inline-flex min-h-6 min-w-6 items-center justify-center rounded-[var(--radius-control)] text-rail-ink hover:bg-surface/10 cursor-pointer"
        >
          {collapsed ? (
            <ChevronRight size={16} aria-hidden="true" />
          ) : (
            <ChevronLeft size={16} aria-hidden="true" />
          )}
        </button>
      </div>

      <ul className="m-0 flex list-none flex-col gap-0.5 p-2">
        {items.map((item) => {
          const Icon = icons[item.id] ?? FolderKanban;
          const active = item.id === activeId;
          return (
            <li key={item.id}>
              <button
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  onNavigate(item);
                }}
                className={`flex min-h-8 w-full items-center gap-2.5 rounded-[var(--radius-control)] px-2 text-left text-sm cursor-pointer ${
                  active
                    ? "bg-accent text-accent-ink font-medium"
                    : "text-rail-ink hover:bg-surface/10"
                }`}
              >
                <Icon size={16} aria-hidden="true" className="shrink-0" />
                {!collapsed ? <span className="truncate">{item.label}</span> : null}
              </button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export function TopBar({
  projects,
  activeProjectId,
  onSelectProject,
  onOpenCommandPalette,
  runStatus = "Idle",
  theme,
  onChangeTheme,
  user,
  onLogout,
}: {
  projects: ProjectSummary[];
  activeProjectId: string;
  onSelectProject: (id: string) => void;
  onOpenCommandPalette: () => void;
  runStatus?: string;
  theme: ThemeMode;
  onChangeTheme: (mode: ThemeMode) => void;
  user: MeUser | null;
  onLogout?: () => void;
}) {
  const nextTheme: Record<ThemeMode, ThemeMode> = {
    system: "light",
    light: "dark",
    dark: "system",
  };
  const ThemeIcon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;

  return (
    <header className="flex h-12 shrink-0 items-center justify-between gap-3 border-b border-rule bg-surface px-4">
      <div className="flex items-center gap-3">
        <div className="min-w-44">
          <SelectField
            label="Active project"
            hideLabel
            value={activeProjectId}
            onChange={(e) => {
              onSelectProject(e.target.value);
            }}
            options={projects.map((p) => ({ value: p.id, label: p.name }))}
          />
        </div>
        <Button
          size="sm"
          variant="secondary"
          onClick={onOpenCommandPalette}
        >
          <Search size={14} aria-hidden="true" />
          <span>
            Search<span className="sr-only"> command palette</span>
          </span>
          <Kbd>Ctrl+K</Kbd>
        </Button>
      </div>

      <div className="flex items-center gap-3">
        <span className="tmp-mono-tabular rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs text-ink-2">
          Run: {runStatus}
        </span>

        <Button
          size="sm"
          variant="ghost"
          aria-label={`Theme: ${theme}. Switch theme`}
          onClick={() => {
            onChangeTheme(nextTheme[theme]);
          }}
        >
          <ThemeIcon size={15} aria-hidden="true" />
          <span className="capitalize">{theme}</span>
        </Button>

        {user ? (
          <div className="flex items-center gap-2 border-l border-rule pl-3">
            <User size={15} aria-hidden="true" className="text-ink-2" />
            <span className="text-xs font-medium text-ink">
              {user.name ?? user.email}
            </span>
            <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-1.5 py-0.5 text-xs text-ink-2">
              {user.role}
            </span>
            {onLogout ? (
              <Button size="sm" variant="ghost" onClick={onLogout} aria-label="Sign out">
                <LogOut size={14} aria-hidden="true" />
                <span>Sign out</span>
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
    </header>
  );
}

export function PageHeader({
  title,
  status,
  primaryAction,
}: {
  title: string;
  status?: ReactNode;
  primaryAction?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule bg-surface px-4 py-3">
      <div className="flex items-center gap-3">
        <h1 className="m-0 text-lg font-semibold text-ink">{title}</h1>
        {status}
      </div>
      {primaryAction ? <div>{primaryAction}</div> : null}
    </div>
  );
}

export interface TabItem {
  id: string;
  label: string;
}

export function Tabs({
  items,
  activeId,
  onSelect,
}: {
  items: TabItem[];
  activeId: string;
  onSelect: (id: string) => void;
}) {
  const onKeyDown = (idx: number, ev: KeyboardEvent<HTMLButtonElement>) => {
    if (ev.key === "ArrowRight") {
      ev.preventDefault();
      const next = items[(idx + 1) % items.length];
      if (next) onSelect(next.id);
    } else if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      const prev = items[(idx - 1 + items.length) % items.length];
      if (prev) onSelect(prev.id);
    }
  };

  return (
    <div
      role="tablist"
      aria-label="Project sections"
      className="flex flex-wrap gap-1 border-b border-rule bg-surface px-4 py-1.5"
    >
      {items.map((tab, idx) => {
        const active = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            tabIndex={active ? 0 : -1}
            onKeyDown={(ev) => {
              onKeyDown(idx, ev);
            }}
            onClick={() => {
              onSelect(tab.id);
            }}
            className={`min-h-7 rounded-[var(--radius-control)] px-2.5 py-1 text-xs font-medium cursor-pointer ${
              active ? "bg-accent-weak text-ink" : "text-ink-2 hover:bg-surface-subtle hover:text-ink"
            }`}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}

export function InspectorPanel({
  title,
  open,
  onClose,
  children,
}: {
  title: string;
  open: boolean;
  onClose: () => void;
  children: ReactNode;
}) {
  if (!open) return null;
  return (
    <aside
      data-testid="inspector-panel"
      aria-label={title}
      className="flex h-full flex-col border-l border-rule bg-surface"
    >
      <div className="flex items-center justify-between border-b border-rule bg-surface-subtle px-3 py-2">
        <h2 className="m-0 text-sm font-semibold text-ink">{title}</h2>
        <Button size="sm" variant="ghost" aria-label="Close inspector" onClick={onClose}>
          <PanelRightClose size={15} aria-hidden="true" />
        </Button>
      </div>
      <div className="flex-1 overflow-auto p-3">{children}</div>
    </aside>
  );
}

export function SplitPane({
  storageKey = "tmp_split_inspector_px",
  main,
  inspector,
  inspectorOpen,
}: {
  storageKey?: string;
  main: ReactNode;
  inspector: ReactNode;
  inspectorOpen: boolean;
}) {
  const [inspectorWidth, setInspectorWidth] = useState<number>(() => {
    try {
      const saved = Number(window.localStorage.getItem(storageKey));
      if (Number.isFinite(saved) && saved >= 260 && saved <= 640) return saved;
    } catch {
      // ignore storage errors
    }
    return 360;
  });

  const updateWidth = (next: number) => {
    const clamped = Math.max(260, Math.min(640, next));
    setInspectorWidth(clamped);
    try {
      window.localStorage.setItem(storageKey, String(clamped));
    } catch {
      // ignore storage errors
    }
  };

  return (
    <div className="flex min-h-0 flex-1 overflow-hidden">
      <div className="min-w-0 flex-1 overflow-auto p-4">{main}</div>
      {inspectorOpen ? (
        <>
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize inspector pane"
            aria-valuenow={inspectorWidth}
            aria-valuemin={260}
            aria-valuemax={640}
            tabIndex={0}
            onKeyDown={(ev) => {
              if (ev.key === "ArrowLeft") {
                ev.preventDefault();
                updateWidth(inspectorWidth + 24);
              } else if (ev.key === "ArrowRight") {
                ev.preventDefault();
                updateWidth(inspectorWidth - 24);
              }
            }}
            className="w-1.5 shrink-0 cursor-col-resize bg-rule/50 hover:bg-accent"
          />
          <div style={{ width: `${String(inspectorWidth)}px` }} className="shrink-0 min-h-0">
            {inspector}
          </div>
        </>
      ) : null}
    </div>
  );
}

function CommandPaletteDialog({
  commands,
  onClose,
}: {
  commands: CommandItem[];
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const titleId = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);

  const filtered = commands.filter((c) => {
    const q = query.trim().toLowerCase();
    return !q || c.label.toLowerCase().includes(q) || c.section.toLowerCase().includes(q);
  });

  useEffect(() => {
    const timer = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 0);
    return () => {
      window.clearTimeout(timer);
    };
  }, []);

  const runSelected = (idx: number) => {
    const target = filtered[idx];
    if (target) {
      target.onSelect();
      onClose();
    }
  };

  const handleKeyDown = (ev: KeyboardEvent<HTMLDivElement>) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      onClose();
    } else if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((i) => (i + 1) % filtered.length);
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((i) => (i - 1 + filtered.length) % filtered.length);
      }
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      runSelected(activeIndex);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-paper/75 pt-20 p-4"
      onKeyDown={handleKeyDown}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-xl rounded-[var(--radius-float)] border border-rule bg-surface shadow-[var(--shadow-float)]"
      >
        <div className="flex items-center gap-2 border-b border-rule px-3 py-2">
          <Search size={16} aria-hidden="true" className="text-ink-2" />
          <label htmlFor={`${titleId}-input`} id={titleId} className="sr-only">
            Command palette
          </label>
          <input
            ref={inputRef}
            id={`${titleId}-input`}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to project, threat, or action..."
            className="w-full bg-transparent text-sm text-ink outline-none placeholder:text-ink-2"
          />
          <Button size="sm" variant="ghost" aria-label="Close palette" onClick={onClose}>
            <X size={15} aria-hidden="true" />
          </Button>
        </div>

        <ul role="listbox" aria-label="Commands" className="m-0 max-h-72 list-none overflow-auto p-1">
          {filtered.length === 0 ? (
            <li className="px-3 py-2 text-xs text-ink-2">No matching commands.</li>
          ) : (
            filtered.map((item, idx) => {
              const selected = idx === activeIndex;
              return (
                <li
                  key={item.id}
                  role="option"
                  aria-selected={selected}
                  onClick={() => {
                    runSelected(idx);
                  }}
                  className={`flex cursor-pointer items-center justify-between rounded-[var(--radius-control)] px-3 py-2 text-sm ${
                    selected ? "bg-accent-weak text-ink font-medium" : "text-ink hover:bg-surface-subtle"
                  }`}
                >
                  <div>
                    <span>{item.label}</span>
                    <span className="ml-2 text-xs text-ink-2">{item.section}</span>
                  </div>
                  {item.shortcut ? <Kbd>{item.shortcut}</Kbd> : null}
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>
  );
}

export function CommandPalette({
  open,
  commands,
  onClose,
}: {
  open: boolean;
  commands: CommandItem[];
  onClose: () => void;
}) {
  if (!open) return null;
  return <CommandPaletteDialog commands={commands} onClose={onClose} />;
}

export function AppShell({
  navItems,
  activeNavId,
  onNavigate,
  projects,
  activeProjectId,
  onSelectProject,
  pageTitle,
  pageStatus,
  primaryAction,
  tabs,
  activeTabId,
  onSelectTab,
  commands,
  theme,
  onChangeTheme,
  user,
  onLogout,
  inspectorTitle = "Inspector",
  inspectorContent,
  inspectorOpen = false,
  onCloseInspector,
  children,
}: {
  navItems: NavItem[];
  activeNavId: string;
  onNavigate: (item: NavItem) => void;
  projects: ProjectSummary[];
  activeProjectId: string;
  onSelectProject: (id: string) => void;
  pageTitle: string;
  pageStatus?: ReactNode;
  primaryAction?: ReactNode;
  tabs?: TabItem[];
  activeTabId?: string;
  onSelectTab?: (id: string) => void;
  commands: CommandItem[];
  theme: ThemeMode;
  onChangeTheme: (mode: ThemeMode) => void;
  user: MeUser | null;
  onLogout?: () => void;
  inspectorTitle?: string;
  inspectorContent?: ReactNode;
  inspectorOpen?: boolean;
  onCloseInspector?: () => void;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    const onKeyDown = (ev: globalThis.KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  return (
    <div className="flex h-screen w-full overflow-hidden bg-paper text-ink">
      <NavRail
        items={navItems}
        activeId={activeNavId}
        collapsed={collapsed}
        onToggleCollapse={() => {
          setCollapsed((c) => !c);
        }}
        onNavigate={onNavigate}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          projects={projects}
          activeProjectId={activeProjectId}
          onSelectProject={onSelectProject}
          onOpenCommandPalette={() => {
            setPaletteOpen(true);
          }}
          theme={theme}
          onChangeTheme={onChangeTheme}
          user={user}
          onLogout={onLogout}
        />
        <main className="flex min-h-0 flex-1 flex-col">
          <PageHeader title={pageTitle} status={pageStatus} primaryAction={primaryAction} />
          {tabs && activeTabId && onSelectTab ? (
            <Tabs items={tabs} activeId={activeTabId} onSelect={onSelectTab} />
          ) : null}
          <SplitPane
            main={children}
            inspectorOpen={inspectorOpen}
            inspector={
              <InspectorPanel
                title={inspectorTitle}
                open={inspectorOpen}
                onClose={() => {
                  onCloseInspector?.();
                }}
              >
                {inspectorContent}
              </InspectorPanel>
            }
          />
        </main>
      </div>
      <CommandPalette
        open={paletteOpen}
        commands={commands}
        onClose={() => {
          setPaletteOpen(false);
        }}
      />
    </div>
  );
}

import { useMemo, useState } from "react";
import {
  SeverityBadge,
  StateBadge,
  TierBadge,
  VerificationBadge,
} from "../components/badges/RiskBadges";
import type { DataTableColumn } from "../components/data/DataTable";
import { DataTable } from "../components/data/DataTable";
import {
  Banner,
  ConfirmDialog,
  Dialog,
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
  ToastRegion,
} from "../components/feedback/Feedback";
import {
  Button,
  CheckboxField,
  SelectField,
  SwitchField,
  TextField,
} from "../components/inputs/Controls";
import { AppShell } from "../components/shell/Shell";
import {
  ConfidenceMeter,
  EvidenceChip,
  ProvenanceGlyph,
  UnknownPattern,
} from "../components/trust/ProvenanceGlyph";
import { applyTheme, getStoredTheme } from "../design/theme";
import type {
  CommandItem,
  EvidenceItem,
  FactStatus,
  NavItem,
  Severity,
  SourceType,
  ThemeMode,
  ThreatState,
  ToastItem,
} from "../design/types";

interface DemoThreatRow {
  id: string;
  title: string;
  source: SourceType;
  confidence: number;
  status: FactStatus;
  severity: Severity;
  state: ThreatState;
  evidence: EvidenceItem;
}

function buildDemoRows(count: number): DemoThreatRow[] {
  const rows: DemoThreatRow[] = [
    {
      id: "thr-1",
      title: "Unauthenticated health probe exposure",
      source: "deterministic",
      confidence: 0.96,
      status: "confirmed",
      severity: "low",
      state: "mitigated",
      evidence: { kind: "file", ref: "app/health.py", range: { start_line: 1, end_line: 12 } },
    },
    {
      id: "thr-2",
      title: "Missing object-level authorization check on POST /payments",
      source: "deterministic",
      confidence: 0.92,
      status: "confirmed",
      severity: "critical",
      state: "proposed",
      evidence: {
        kind: "file",
        ref: "auth/routes.py",
        range: { start_line: 14, end_line: 29 },
        excerpt: "def submit_payment(account_id: str): ...",
      },
    },
    {
      id: "thr-3",
      title: "Session token replay risk when CSRF omitted",
      source: "llm",
      confidence: 0.55,
      status: "unknown",
      severity: "high",
      state: "needs_info",
      evidence: { kind: "diagram", ref: "checkout-dfd", range: { element_id: "edge-api-db" } },
    },
  ];
  for (let i = rows.length; i < count; i += 1) {
    rows.push({
      id: `thr-${String(i + 1)}`,
      title: `Virtualized synthetic threat finding #${String(i + 1)}`,
      source: i % 2 === 0 ? "deterministic" : "imported",
      confidence: 0.78,
      status: "confirmed",
      severity: "medium",
      state: "proposed",
      evidence: {
        kind: "file",
        ref: "services/ledger.py",
        range: { start_line: 10 + (i % 40), end_line: 22 + (i % 40) },
      },
    });
  }
  return rows;
}

const DEMO_NAV: NavItem[] = [
  { id: "projects", label: "Projects", href: "/projects" },
  { id: "models", label: "Models", href: "/models" },
  { id: "threats", label: "Threats", href: "/threats" },
  { id: "coverage", label: "Coverage", href: "/coverage" },
  { id: "runs", label: "Runs", href: "/runs" },
  { id: "reports", label: "Reports", href: "/reports" },
  { id: "settings", label: "Settings", href: "/settings" },
  { id: "audit", label: "Audit", href: "/audit" },
];

export function DesignShowcasePage() {
  const [theme, setTheme] = useState<ThemeMode>(() => getStoredTheme());
  const [activeNav, setActiveNav] = useState("threats");
  const [activeTab, setActiveTab] = useState("overview");
  const [projectId, setProjectId] = useState("proj-payments");
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [selectedRow, setSelectedRow] = useState<DemoThreatRow | null>(null);
  const [inspectedEvidence, setInspectedEvidence] = useState<EvidenceItem>({
    kind: "file",
    ref: "auth/routes.py",
    range: { start_line: 14, end_line: 29 },
    excerpt: "def submit_payment(account_id: str): ...",
  });
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [commandAnnouncement, setCommandAnnouncement] = useState("");
  const [switchEnabled, setSwitchEnabled] = useState(true);
  const [textVal, setTextVal] = useState("payments-api");
  const [selectVal, setSelectVal] = useState("stride");

  const rows = useMemo(() => buildDemoRows(5000), []);

  const addToast = (message: string, undoable = false) => {
    const id = `toast-${String(Date.now())}-${String(Math.random())}`;
    setToasts((prev) => [
      ...prev.slice(-2),
      {
        id,
        variant: "info",
        message,
        ...(undoable
          ? {
              undoLabel: "Undo",
              onUndo: () => {
                setToasts((cur) => cur.filter((t) => t.id !== id));
              },
            }
          : {}),
      },
    ]);
  };

  const columns: DataTableColumn<DemoThreatRow>[] = [
    {
      key: "prov",
      header: "Source",
      render: (r) => <ProvenanceGlyph source={r.source} confidence={r.confidence} status={r.status} />,
    },
    {
      key: "title",
      header: "Threat",
      render: (r) => <span className="text-ink">{r.title}</span>,
    },
    {
      key: "severity",
      header: "Severity",
      render: (r) => <SeverityBadge severity={r.severity} />,
    },
    {
      key: "state",
      header: "State",
      render: (r) => <StateBadge state={r.state} />,
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (r) => <ConfidenceMeter confidence={r.confidence} />,
    },
  ];

  const commands: CommandItem[] = [
    {
      id: "cmd-open-evidence",
      label: "Inspect active evidence",
      section: "Evidence",
      shortcut: "Enter",
      onSelect: () => {
        setInspectorOpen(true);
        setCommandAnnouncement("Executed command: Inspect active evidence");
      },
    },
    {
      id: "cmd-start-run",
      label: "Start threat model run",
      section: "Actions",
      shortcut: "R",
      onSelect: () => {
        setCommandAnnouncement("Executed command: Start threat model run");
        addToast("Started threat model run");
      },
    },
    {
      id: "cmd-toggle-theme",
      label: "Toggle dark mode",
      section: "Preferences",
      onSelect: () => {
        const next: ThemeMode = theme === "dark" ? "light" : "dark";
        setTheme(next);
        applyTheme(next);
        setCommandAnnouncement(`Executed command: Switched theme to ${next}`);
      },
    },
  ];

  const activeRowEvidence = selectedRow?.evidence ?? inspectedEvidence;

  return (
    <AppShell
      navItems={DEMO_NAV}
      activeNavId={activeNav}
      onNavigate={(item) => {
        setActiveNav(item.id);
      }}
      projects={[
        { id: "proj-payments", name: "Payments Core", kind: "application" },
        { id: "proj-identity", name: "Identity Gateway", kind: "application" },
      ]}
      activeProjectId={projectId}
      onSelectProject={setProjectId}
      pageTitle="Design system & component gallery"
      pageStatus={<VerificationBadge state="verified" />}
      primaryAction={
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            onClick={() => {
              setDialogOpen(true);
            }}
          >
            Open dialog
          </Button>
          <Button
            variant="danger"
            onClick={() => {
              setConfirmOpen(true);
            }}
          >
            Reject threat
          </Button>
          <Button
            variant="primary"
            onClick={() => {
              addToast("Confirmed 12 facts", true);
            }}
          >
            Confirm fact
          </Button>
        </div>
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
      onChangeTheme={(next) => {
        setTheme(next);
        applyTheme(next);
      }}
      user={{
        id: "018f-demo",
        tenant_id: "018f-tenant",
        email: "lead@example.com",
        name: "Sam Lead",
        role: "security_lead",
        auth_method: "session",
        scopes: [],
      }}
      inspectorTitle="Evidence viewer"
      inspectorOpen={inspectorOpen}
      onCloseInspector={() => {
        setInspectorOpen(false);
      }}
      inspectorContent={
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1 border-b border-rule pb-2">
            <span className="text-xs font-medium text-ink-2">Selected evidence</span>
            <span className="tmp-mono-tabular text-sm font-medium text-ink">
              {activeRowEvidence.ref}
              {activeRowEvidence.range?.start_line !== undefined
                ? `:${String(activeRowEvidence.range.start_line)}-${String(
                    activeRowEvidence.range.end_line ?? activeRowEvidence.range.start_line,
                  )}`
                : ""}
            </span>
          </div>
          <pre className="tmp-mono-tabular m-0 overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-xs text-ink">
            {activeRowEvidence.excerpt ??
              "14  @router.post('/payments')\n15  def submit_payment(account_id: str):\n16      return execute_query(account_id)"}
          </pre>
        </div>
      }
    >
      <div className="flex flex-col gap-6">
        {commandAnnouncement ? (
          <div role="status" className="sr-only">
            {commandAnnouncement}
          </div>
        ) : null}

        <section aria-labelledby="sec-banners" className="flex flex-col gap-2">
          <h2 id="sec-banners" className="m-0 text-md font-semibold text-ink">
            Banners
          </h2>
          <Banner
            variant="warn"
            banner={{
              type: "unconfirmed-model",
              message: "Unconfirmed model: 3 layers not assessed. Confirm facts in Gate.",
              actionLabel: "Open gate",
              onAction: () => {
                setActiveTab("gate");
              },
            }}
          />
          <Banner
            variant="info"
            banner={{
              type: "rules-only-mode",
              message: "Rules-only mode: no LLM provider configured; deterministic rules active.",
            }}
          />
        </section>

        <section aria-labelledby="sec-trust" className="flex flex-col gap-3">
          <h2 id="sec-trust" className="m-0 text-md font-semibold text-ink">
            Provenance glyphs, confidence, unknown pattern, and evidence chips
          </h2>
          <div className="flex flex-wrap items-center gap-4 border border-rule bg-surface p-3">
            <ProvenanceGlyph source="deterministic" confidence={0.95} status="confirmed" />
            <ProvenanceGlyph source="deterministic" confidence={0.55} status="proposed" />
            <ProvenanceGlyph source="deterministic" confidence={0.2} status="proposed" />
            <ProvenanceGlyph source="llm" confidence={0.75} status="proposed" />
            <ProvenanceGlyph source="llm" confidence={0.2} status="unknown" />
            <ProvenanceGlyph source="human" confidence={1.0} status="confirmed" />
            <ProvenanceGlyph source="imported" confidence={0.65} status="proposed" />
            <ConfidenceMeter confidence={0.86} />
            <UnknownPattern label="Unknown" searched={["route_decorators", "middleware"]} />
            <EvidenceChip
              evidence={{
                kind: "file",
                ref: "auth/routes.py",
                range: { start_line: 14, end_line: 29 },
              }}
              onInspect={(ev) => {
                setSelectedRow(null);
                setInspectedEvidence(ev);
                setInspectorOpen(true);
              }}
            />
          </div>
        </section>

        <section aria-labelledby="sec-badges" className="flex flex-col gap-2">
          <h2 id="sec-badges" className="m-0 text-md font-semibold text-ink">
            Risk and status badges
          </h2>
          <div className="flex flex-wrap items-center gap-2 border border-rule bg-surface p-3">
            <SeverityBadge severity="critical" />
            <SeverityBadge severity="high" />
            <SeverityBadge severity="medium" />
            <SeverityBadge severity="low" />
            <SeverityBadge severity="info" />
            <StateBadge state="proposed" />
            <StateBadge state="accepted" />
            <StateBadge state="needs_info" />
            <StateBadge state="mitigated" />
            <VerificationBadge state="verified" />
            <VerificationBadge state="plausible" />
            <VerificationBadge state="needs_info" />
            <TierBadge tier="act_now" />
            <TierBadge tier="fix_soon" />
            <TierBadge tier="track" />
            <TierBadge tier="deprioritized" />
          </div>
        </section>

        <section aria-labelledby="sec-table" className="flex flex-col gap-2">
          <h2 id="sec-table" className="m-0 text-md font-semibold text-ink">
            Virtualized table (5,000 rows, keyboard navigable)
          </h2>
          <DataTable
            rows={rows}
            columns={columns}
            ariaLabel="Threats preview table"
            onOpenRow={(row) => {
              setSelectedRow(row);
              setInspectorOpen(true);
            }}
          />
        </section>

        <section aria-labelledby="sec-controls" className="flex flex-col gap-3">
          <h2 id="sec-controls" className="m-0 text-md font-semibold text-ink">
            Form controls
          </h2>
          <div className="grid grid-cols-1 gap-4 border border-rule bg-surface p-4 md:grid-cols-2">
            <TextField
              label="Project name"
              value={textVal}
              onChange={(e) => {
                setTextVal(e.target.value);
              }}
              hint="Unique slug within tenant"
            />
            <SelectField
              label="Methodology"
              value={selectVal}
              onChange={(e) => {
                setSelectVal(e.target.value);
              }}
              options={[
                { value: "stride", label: "STRIDE per element" },
                { value: "pasta", label: "PASTA staged" },
              ]}
            />
            <CheckboxField label="Redact secrets before external LLM calls" defaultChecked />
            <SwitchField
              label="Enable rules-only fallback"
              checked={switchEnabled}
              onChange={setSwitchEnabled}
            />
          </div>
        </section>

        <section aria-labelledby="sec-states" className="flex flex-col gap-3">
          <h2 id="sec-states" className="m-0 text-md font-semibold text-ink">
            Required visual states (loading, empty, error, permission denied)
          </h2>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Skeleton rows={3} />
            <EmptyState
              sentence="No repositories connected yet. Add code or diagrams to model threats."
              actionLabel="Add a repository"
              onAction={() => {
                addToast("Opened repository acquisition wizard");
              }}
            />
            <ErrorState
              message="Threat generation timed out. Retry the stage or check run logs."
              onRetry={() => {
                addToast("Retrying stage");
              }}
            />
            <PermissionDeniedState
              requiredRole="Security Lead"
              actionDescription="to sign off risk acceptance"
            />
          </div>
        </section>
      </div>

      <Dialog
        open={dialogOpen}
        title="Model snapshot metadata"
        onClose={() => {
          setDialogOpen(false);
        }}
      >
        <p className="tmp-prose m-0 text-sm text-ink-2">
          Versioned snapshot with provenance and evidence counters. Press Escape or Close to dismiss.
        </p>
      </Dialog>

      <ConfirmDialog
        open={confirmOpen}
        title="Reject threat"
        changeSummary="Rejecting moves this threat to suppressed candidates and requires an auditable rationale."
        confirmLabel="Confirm reject"
        onCancel={() => {
          setConfirmOpen(false);
        }}
        onConfirm={(reason) => {
          setConfirmOpen(false);
          addToast(`Rejected threat: ${reason}`);
        }}
      />

      <ToastRegion
        toasts={toasts}
        onDismiss={(id) => {
          setToasts((cur) => cur.filter((t) => t.id !== id));
        }}
      />
    </AppShell>
  );
}

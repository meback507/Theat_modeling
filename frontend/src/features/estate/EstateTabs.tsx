import { AlertTriangle, Download, FileUp, Play } from "lucide-react";
import { useId, useState } from "react";
import type {
  EstateAttackCoverageItemRecord,
  EstateAttackPathsResponseRecord,
  EstateCoverageMapResponseRecord,
  EstateCoverageStatus,
  EstateExportFormat,
  EstateExportRecord,
  EstateGraphResponseRecord,
  EstateOriginConflictRecord,
  EstateProjectRecord,
  EstateSourceKind,
  EstateSourceRecord,
  ProvenanceOrigin,
  RankedAttackPathRecord,
} from "../../api/estate";
import { SeverityBadge } from "../../components/badges/RiskBadges";
import type { DataTableColumn } from "../../components/data/DataTable";
import { DataTable } from "../../components/data/DataTable";
import { Button, SelectField } from "../../components/inputs/Controls";

function formatScalar(val: unknown): string {
  if (typeof val === "object" && val !== null) {
    const rec = val as Record<string, unknown>;
    if (rec.unknown === true) return "unknown";
    if ("value" in rec) return formatScalar(rec.value);
    return JSON.stringify(val);
  }
  if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") {
    return String(val);
  }
  return "";
}

function OriginBadge({ origin }: { origin: string | null }) {
  const clean = origin === "design" ? "Design" : origin === "observed" ? "Observed" : "Unknown";
  const cls =
    origin === "observed"
      ? "border-accent bg-accent-weak text-ink"
      : origin === "design"
        ? "border-rule bg-surface-subtle text-ink-2"
        : "border-sev-medium bg-warn-bg text-warn-ink";
  return (
    <span
      className={`inline-flex items-center rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${cls}`}
    >
      {clean}
    </span>
  );
}

function CoverageStatusBadge({ status }: { status: EstateCoverageStatus }) {
  const styles: Record<EstateCoverageStatus, { label: string; cls: string }> = {
    covered: { label: "Covered", cls: "border-sev-low bg-ok-bg text-ok-ink" },
    partial: { label: "Partial", cls: "border-sev-medium bg-warn-bg text-warn-ink" },
    gap: { label: "Gap", cls: "border-sev-critical bg-danger-bg text-danger-ink" },
    unknown: { label: "Unknown", cls: "border-sev-medium bg-surface-subtle text-ink-2" },
  };
  const cfg = styles[status];
  return (
    <span
      className={`inline-flex items-center rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${cfg.cls}`}
    >
      {cfg.label}
    </span>
  );
}

export function OverviewTabPanel({
  project,
  sourcesCount,
  pathsData,
  graphData,
  coverageData,
}: {
  project: EstateProjectRecord;
  sourcesCount: number;
  pathsData: EstateAttackPathsResponseRecord | null;
  graphData: EstateGraphResponseRecord | null;
  coverageData: EstateCoverageMapResponseRecord | null;
}) {
  const conflicts: EstateOriginConflictRecord[] = graphData?.conflicts ?? [];
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Environment</div>
          <div className="mt-1 text-base font-semibold text-ink">
            {project.estate_scope.environment_type}
          </div>
          <div className="mt-1 text-xs text-ink-2">{sourcesCount} source(s) registered</div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Ranked Attack Paths</div>
          <div className="mt-1 text-base font-semibold text-ink">
            {pathsData ? pathsData.total : 0}
          </div>
          <div className="mt-1 text-xs text-ink-2">Engine: postgresql_recursive_cte</div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">Opaque Application Assets</div>
          <div className="mt-1 text-base font-semibold text-ink">
            {graphData?.opaque_app_count ?? pathsData?.opaque_app_count ?? 0}
          </div>
          <div className="mt-1 text-xs text-ink-2">No application-level depth</div>
        </div>
        <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-3">
          <div className="text-xs text-ink-2">ATT&amp;CK Gaps / Unknowns</div>
          <div className="mt-1 text-base font-semibold text-ink">
            {coverageData
              ? `${String(coverageData.gap_count)} gap / ${String(coverageData.unknown_count)} unknown`
              : "Not analyzed"}
          </div>
          <div className="mt-1 text-xs text-ink-2">
            {conflicts.length} design-vs-observed conflict(s)
          </div>
        </div>
      </div>

      <section className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <h3 className="m-0 text-sm font-semibold text-ink">Scope &amp; Crown Jewels</h3>
        <dl className="mt-3 grid grid-cols-1 gap-2 text-sm md:grid-cols-3">
          <div>
            <dt className="text-xs text-ink-2">Sites</dt>
            <dd className="m-0 text-ink">{project.estate_scope.sites.join(", ") || "None"}</dd>
          </div>
          <div>
            <dt className="text-xs text-ink-2">Networks</dt>
            <dd className="m-0 text-ink">{project.estate_scope.networks.join(", ") || "None"}</dd>
          </div>
          <div>
            <dt className="text-xs text-ink-2">Accounts</dt>
            <dd className="m-0 text-ink">{project.estate_scope.accounts.join(", ") || "None"}</dd>
          </div>
        </dl>
        <div className="mt-3 flex flex-wrap gap-2">
          {project.estate_scope.crown_jewels.map((cj) => (
            <div
              key={cj.asset_key}
              className="flex items-center gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle px-2.5 py-1.5 text-xs"
            >
              <SeverityBadge severity={cj.criticality} />
              <span className="font-medium text-ink">{cj.name}</span>
              <span className="tmp-mono-tabular text-ink-2">{cj.asset_key}</span>
            </div>
          ))}
        </div>
      </section>

      {conflicts.length > 0 ? (
        <section className="rounded-[var(--radius-control)] border border-sev-medium bg-warn-bg p-4 text-warn-ink">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <AlertTriangle size={16} aria-hidden="true" />
            <span>Design vs Observed Conflicts ({conflicts.length})</span>
          </div>
          <ul className="mt-2 mb-0 list-disc pl-5 text-sm">
            {conflicts.map((c) => (
              <li key={`${c.subject_key}-${c.fact_key}`}>
                <span className="tmp-mono-tabular font-medium">{c.subject_key}</span>{" "}
                <span className="tmp-mono-tabular">{c.fact_key}</span>: design={String(c.design_value)} (
                {c.design_source}) vs observed={String(c.observed_value)} ({c.observed_source})
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

export function SourcesTabPanel({
  sources,
  canWrite,
  submitting,
  onUploadSource,
  onRunAnalysis,
}: {
  sources: EstateSourceRecord[];
  canWrite: boolean;
  submitting: boolean;
  onUploadSource: (params: {
    sourceKind: EstateSourceKind;
    origin: ProvenanceOrigin;
    file: File;
  }) => Promise<void>;
  onRunAnalysis: () => Promise<void>;
}) {
  const fileInputId = useId();
  const [sourceKind, setSourceKind] = useState<EstateSourceKind>("cmdb");
  const [origin, setOrigin] = useState<ProvenanceOrigin>("observed");
  const [file, setFile] = useState<File | null>(null);

  const columns: Array<DataTableColumn<EstateSourceRecord>> = [
    {
      key: "filename",
      header: "Source file",
      render: (r) => <span className="font-medium text-ink">{r.filename}</span>,
    },
    {
      key: "source_kind",
      header: "Kind",
      render: (r) => <span className="tmp-mono-tabular text-xs text-ink-2">{r.source_kind}</span>,
    },
    {
      key: "origin",
      header: "Origin",
      render: (r) => <OriginBadge origin={r.origin} />,
    },
    {
      key: "sha256",
      header: "SHA-256",
      render: (r) => <span className="tmp-mono-tabular text-xs text-ink-2">{r.sha256.slice(0, 12)}</span>,
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
        <SelectField
          label="Source kind"
          value={sourceKind}
          onChange={(e) => {
            setSourceKind(e.target.value as EstateSourceKind);
          }}
          options={[
            { value: "firewall", label: "Firewall / Routing" },
            { value: "ad_entra", label: "AD / Entra ID JSON" },
            { value: "cmdb", label: "CMDB CSV" },
            { value: "cloud_snapshot", label: "Cloud Snapshot JSON" },
            { value: "flow_log", label: "Flow Logs" },
            { value: "iac", label: "IaC (Terraform / K8s)" },
          ]}
        />
        <SelectField
          label="Origin"
          value={origin}
          onChange={(e) => {
            setOrigin(e.target.value as ProvenanceOrigin);
          }}
          options={[
            { value: "observed", label: "Observed reality" },
            { value: "design", label: "Design intent" },
          ]}
        />
        <div className="flex flex-col gap-1">
          <label htmlFor={fileInputId} className="text-sm font-medium text-ink">
            Estate source file
          </label>
          <input
            id={fileInputId}
            type="file"
            onChange={(e) => {
              setFile(e.target.files?.[0] ?? null);
            }}
            className="text-sm text-ink"
          />
        </div>
        <Button
          variant="secondary"
          disabled={!canWrite || !file || submitting}
          onClick={() => {
            if (file) {
              void onUploadSource({ sourceKind, origin, file });
            }
          }}
        >
          <FileUp size={14} aria-hidden="true" />
          <span>Upload source</span>
        </Button>
        <Button
          variant="primary"
          disabled={!canWrite || submitting}
          onClick={() => {
            void onRunAnalysis();
          }}
        >
          <Play size={14} aria-hidden="true" />
          <span>Run estate analysis</span>
        </Button>
      </div>

      <DataTable rows={sources} columns={columns} ariaLabel="Registered estate sources" />
    </div>
  );
}

export function GraphTabPanel({ graphData }: { graphData: EstateGraphResponseRecord | null }) {
  if (!graphData) {
    return (
      <p className="tmp-prose m-0 text-sm text-ink-2">
        Run estate analysis from the Sources tab to build the versioned topology graph.
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <section className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <h3 className="m-0 text-sm font-semibold text-ink">
          Nodes ({graphData.nodes.length}) &amp; Edges ({graphData.edges.length})
        </h3>
        <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
          {graphData.nodes.map((node) => {
            const origin = typeof node.attrs.origin === "string" ? node.attrs.origin : null;
            const isOpaque = node.node_type === "application_asset" || node.attrs.opaque === true;
            return (
              <div
                key={node.id}
                className="flex flex-col gap-1 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2.5 text-sm"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-ink">{node.name}</span>
                  <div className="flex items-center gap-1.5">
                    <OriginBadge origin={origin} />
                    {isOpaque ? (
                      <span className="rounded-[var(--radius-badge)] border border-accent bg-accent-weak px-1.5 py-0.5 text-xs font-medium text-ink">
                        Opaque (no code depth)
                      </span>
                    ) : null}
                  </div>
                </div>
                <div className="tmp-mono-tabular text-xs text-ink-2">
                  {node.stable_key} ({node.node_type})
                </div>
              </div>
            );
          })}
        </div>
      </section>

      <section className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
        <h3 className="m-0 text-sm font-semibold text-ink">
          Provenance Facts ({graphData.facts.length})
        </h3>
        <div className="mt-3 flex flex-col gap-2">
          {graphData.facts.map((fact) => {
            const valObj =
              typeof fact.value === "object" && fact.value !== null
                ? (fact.value as Record<string, unknown>)
                : null;
            const origin = typeof valObj?.origin === "string" ? valObj.origin : null;
            const hasConflict = valObj?.conflict === true;
            const designVal = valObj?.design_value;
            return (
              <div
                key={fact.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle px-3 py-2 text-xs"
              >
                <div>
                  <span className="tmp-mono-tabular font-semibold text-ink">{fact.subject_key}</span>{" "}
                  <span className="tmp-mono-tabular text-ink-2">{fact.key}</span> ={" "}
                  <span className="font-medium text-ink">{formatScalar(fact.value)}</span>
                  {fact.searched && fact.searched.length > 0 ? (
                    <span className="ml-2 text-ink-2">
                      Searched: {fact.searched.join(", ")}
                    </span>
                  ) : null}
                </div>
                <div className="flex items-center gap-1.5">
                  <OriginBadge origin={origin} />
                  {hasConflict ? (
                    <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-1.5 py-0.5 font-medium text-warn-ink">
                      Conflict: design {String(designVal)} vs observed {formatScalar(fact.value)}
                    </span>
                  ) : null}
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}

export function AttackPathsTabPanel({
  pathsData,
}: {
  pathsData: EstateAttackPathsResponseRecord | null;
}) {
  const items = pathsData?.items ?? [];
  const [selectedPathId, setSelectedPathId] = useState<string>("");
  const activePath: RankedAttackPathRecord | null =
    items.find((p) => p.path_id === selectedPathId) ?? items[0] ?? null;

  if (!pathsData || items.length === 0) {
    return (
      <p className="tmp-prose m-0 text-sm text-ink-2">
        No ranked crown-jewel attack paths available yet. Run estate analysis to compute paths.
      </p>
    );
  }

  const columns: Array<DataTableColumn<RankedAttackPathRecord & { id: string }>> = [
    {
      key: "rank",
      header: "Rank",
      render: (r) => <span className="tmp-mono-tabular font-semibold text-ink">#{r.rank}</span>,
    },
    {
      key: "severity",
      header: "Severity",
      render: (r) => <SeverityBadge severity={r.severity} />,
    },
    {
      key: "score",
      header: "Score",
      render: (r) => <span className="tmp-mono-tabular text-ink">{r.score.toFixed(1)}</span>,
    },
    {
      key: "summary",
      header: "Attack Path (Primary Output)",
      render: (r) => <span className="font-medium text-ink">{r.summary}</span>,
    },
    {
      key: "techniques",
      header: "MITRE ATT&CK",
      render: (r) => <span className="text-xs text-ink-2">{r.attack_techniques.join(", ")}</span>,
    },
  ];

  const tableRows = items.map((p) => ({ ...p, id: p.path_id }));

  return (
    <div className="flex flex-col gap-4">
      <DataTable
        rows={tableRows}
        columns={columns}
        ariaLabel="Ranked IT Estate attack paths"
        onOpenRow={(row) => {
          setSelectedPathId(row.path_id);
        }}
      />

      {activePath ? (
        <section className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="m-0 text-sm font-semibold text-ink">
              Rank #{activePath.rank} Hop Breakdown ({String(activePath.hop_count)} hops)
            </h3>
            <SeverityBadge severity={activePath.severity} />
          </div>
          <ol className="mt-3 mb-0 flex flex-col gap-2 pl-5 text-sm">
            {activePath.hops.map((hop) => (
              <li key={`${String(hop.hop_index)}-${hop.src_key}-${hop.dst_key}`}>
                <div className="font-medium text-ink">
                  {hop.src_name} -&gt; {hop.dst_name}{" "}
                  <span className="tmp-mono-tabular text-xs text-ink-2">({hop.edge_type})</span>
                </div>
                <div className="text-xs text-ink-2">
                  ATT&amp;CK: {hop.techniques.join(", ")} | Evidence: {hop.evidence_refs.join(", ")}
                  {hop.mitigated_by.length > 0 ? ` | Verified: ${hop.mitigated_by.join(", ")}` : ""}
                  {hop.unknown_gaps.length > 0 ? ` | Gaps/Unknown: ${hop.unknown_gaps.join(", ")}` : ""}
                </div>
              </li>
            ))}
          </ol>
        </section>
      ) : null}
    </div>
  );
}

export function CoverageMapTabPanel({
  coverageData,
}: {
  coverageData: EstateCoverageMapResponseRecord | null;
}) {
  if (!coverageData) {
    return (
      <p className="tmp-prose m-0 text-sm text-ink-2">
        Run estate analysis to compute the MITRE ATT&amp;CK control coverage map.
      </p>
    );
  }

  const columns: Array<DataTableColumn<EstateAttackCoverageItemRecord & { id: string }>> = [
    {
      key: "technique_id",
      header: "Technique",
      render: (r) => (
        <div>
          <span className="tmp-mono-tabular font-semibold text-ink">{r.technique_id}</span>{" "}
          <span className="text-xs text-ink-2">{r.technique_name}</span>
        </div>
      ),
    },
    {
      key: "tactic",
      header: "Tactic",
      render: (r) => <span className="text-xs text-ink-2">{r.tactic}</span>,
    },
    {
      key: "status",
      header: "Control Status",
      render: (r) => <CoverageStatusBadge status={r.status} />,
    },
    {
      key: "details",
      header: "Verified / Gaps / Searched",
      render: (r) => (
        <div className="text-xs text-ink-2">
          {r.controls_verified.length > 0 ? (
            <div>Verified: {r.controls_verified.join(", ")}</div>
          ) : null}
          {r.controls_gaps.length > 0 ? (
            <div className="text-danger-ink">Gaps: {r.controls_gaps.join(", ")}</div>
          ) : null}
          {r.searched.length > 0 ? <div>Searched: {r.searched.join(", ")}</div> : null}
        </div>
      ),
    },
  ];

  const rows = coverageData.items.map((item) => ({ ...item, id: item.technique_id }));

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap gap-3 text-xs">
        <span className="rounded-[var(--radius-badge)] border border-sev-low bg-ok-bg px-2 py-1 font-medium text-ok-ink">
          Covered: {coverageData.covered_count}
        </span>
        <span className="rounded-[var(--radius-badge)] border border-sev-medium bg-warn-bg px-2 py-1 font-medium text-warn-ink">
          Partial: {coverageData.partial_count}
        </span>
        <span className="rounded-[var(--radius-badge)] border border-sev-critical bg-danger-bg px-2 py-1 font-medium text-danger-ink">
          Gap: {coverageData.gap_count}
        </span>
        <span className="rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-1 font-medium text-ink-2">
          Unknown: {coverageData.unknown_count}
        </span>
      </div>
      <DataTable rows={rows} columns={columns} ariaLabel="ATT&CK control coverage map" />
    </div>
  );
}

export function ReportsTabPanel({
  canWrite,
  submitting,
  exportResult,
  onGenerateExport,
}: {
  canWrite: boolean;
  submitting: boolean;
  exportResult: EstateExportRecord | null;
  onGenerateExport: (fmt: EstateExportFormat) => Promise<void>;
}) {
  const [fmt, setFmt] = useState<EstateExportFormat>("md");

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3">
        <SelectField
          label="Export format"
          value={fmt}
          onChange={(e) => {
            setFmt(e.target.value as EstateExportFormat);
          }}
          options={[
            { value: "md", label: "Markdown Report (.md)" },
            { value: "json", label: "Structured JSON (.json)" },
            { value: "csv", label: "Ranked Attack Paths CSV (.csv)" },
          ]}
        />
        <Button
          variant="primary"
          disabled={!canWrite || submitting}
          onClick={() => {
            void onGenerateExport(fmt);
          }}
        >
          <Download size={14} aria-hidden="true" />
          <span>Generate export</span>
        </Button>
      </div>

      {exportResult ? (
        <section className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule pb-2">
            <div className="text-sm font-semibold text-ink">{exportResult.filename}</div>
            <a
              href={exportResult.download_url}
              download={exportResult.filename}
              className="text-sm font-medium text-accent underline"
            >
              Download {exportResult.format.toUpperCase()} ({exportResult.size_bytes} bytes)
            </a>
          </div>
          <pre className="mt-3 max-h-96 overflow-auto rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-xs text-ink">
            {exportResult.content}
          </pre>
        </section>
      ) : null}
    </div>
  );
}

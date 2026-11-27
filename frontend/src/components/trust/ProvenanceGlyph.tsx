import { FileCode2, FileText, Network, ScanSearch } from "lucide-react";
import { useId } from "react";
import type { EvidenceItem, FactStatus, SourceType } from "../../design/types";

export interface ProvenanceGlyphProps {
  source: SourceType;
  confidence: number;
  status: FactStatus;
  size?: number;
}

function confidenceBandLabel(confidence: number): "low" | "medium" | "high" {
  if (confidence < 0.4) return "low";
  if (confidence <= 0.7) return "medium";
  return "high";
}

function sourceLabel(source: SourceType): string {
  switch (source) {
    case "deterministic":
      return "Deterministic";
    case "llm":
      return "LLM";
    case "human":
      return "Human";
    case "imported":
      return "Imported";
  }
}

function sourceColorVar(source: SourceType): string {
  switch (source) {
    case "deterministic":
      return "var(--src-det)";
    case "llm":
      return "var(--src-llm)";
    case "human":
      return "var(--src-human)";
    case "imported":
      return "var(--src-imp)";
  }
}

/**
 * Memorable provenance glyph (06-UI-DESIGN-SYSTEM.md):
 * Shape = source (square deterministic, diamond LLM, circle human, triangle imported).
 * Fill = confidence (outline low, half medium, solid high).
 * Unknown = hatched SVG pattern, never blank.
 */
export function ProvenanceGlyph({ source, confidence, status, size = 16 }: ProvenanceGlyphProps) {
  const uid = useId().replace(/:/g, "");
  const band = confidenceBandLabel(confidence);
  const color = sourceColorVar(source);
  const sLabel = sourceLabel(source);
  const accessibleText =
    status === "unknown"
      ? `${sLabel}, unknown (${confidence.toFixed(2)})`
      : `${sLabel}, ${band} confidence (${confidence.toFixed(2)})`;

  const hatchId = `hatch-${uid}`;
  const halfId = `half-${uid}`;
  const fillVal =
    status === "unknown"
      ? `url(#${hatchId})`
      : band === "high"
        ? color
        : band === "medium"
          ? `url(#${halfId})`
          : "none";

  return (
    <span
      className="inline-flex items-center justify-center shrink-0"
      title={accessibleText}
      aria-label={accessibleText}
      role="img"
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        aria-hidden="true"
        className="block"
      >
        <defs>
          <pattern
            id={hatchId}
            width="4"
            height="4"
            patternTransform="rotate(45 0 0)"
            patternUnits="userSpaceOnUse"
          >
            <line x1="0" y1="0" x2="0" y2="4" stroke={color} strokeWidth="1.5" />
          </pattern>
          <linearGradient id={halfId} x1="0" y1="0" x2="1" y2="0">
            <stop offset="50%" stopColor={color} />
            <stop offset="50%" stopColor="transparent" />
          </linearGradient>
        </defs>
        {source === "deterministic" ? (
          <rect
            x="2"
            y="2"
            width="12"
            height="12"
            rx="1"
            fill={fillVal}
            stroke={color}
            strokeWidth="1.5"
          />
        ) : null}
        {source === "llm" ? (
          <polygon
            points="8,1.5 14.5,8 8,14.5 1.5,8"
            fill={fillVal}
            stroke={color}
            strokeWidth="1.5"
          />
        ) : null}
        {source === "human" ? (
          <circle cx="8" cy="8" r="6" fill={fillVal} stroke={color} strokeWidth="1.5" />
        ) : null}
        {source === "imported" ? (
          <polygon
            points="8,2 14,13.5 2,13.5"
            fill={fillVal}
            stroke={color}
            strokeWidth="1.5"
          />
        ) : null}
      </svg>
    </span>
  );
}

export function ConfidenceMeter({ confidence }: { confidence: number }) {
  const pct = Math.max(0, Math.min(100, Math.round(confidence * 100)));
  const band = confidenceBandLabel(confidence);
  return (
    <div className="inline-flex items-center gap-2">
      <div
        className="h-2 w-16 overflow-hidden rounded-[var(--radius-badge)] border border-rule bg-surface-subtle"
        aria-hidden="true"
      >
        <div className="h-full bg-accent" style={{ width: `${String(pct)}%` }} />
      </div>
      <span className="tmp-mono-tabular text-xs text-ink-2">
        {band} {pct}%
      </span>
    </div>
  );
}

export function UnknownPattern({
  label = "Unknown",
  searched = [],
}: {
  label?: string;
  searched?: string[];
}) {
  return (
    <div className="inline-flex flex-wrap items-center gap-2 rounded-[var(--radius-control)] border border-rule px-2 py-1 text-xs">
      <span
        className="tmp-unknown-hatch inline-block h-3.5 w-6 rounded-[var(--radius-badge)] border border-rule"
        aria-hidden="true"
      />
      <span className="font-medium text-ink">{label}</span>
      {searched.length > 0 ? (
        <span className="tmp-mono-tabular text-ink-2">
          searched: {searched.join(", ")}
        </span>
      ) : null}
    </div>
  );
}

export interface EvidenceChipProps {
  evidence: EvidenceItem;
  onInspect?: (evidence: EvidenceItem) => void;
}

export function EvidenceChip({ evidence, onInspect }: EvidenceChipProps) {
  const label =
    evidence.range?.start_line !== undefined
      ? `${evidence.ref}:${String(evidence.range.start_line)}${
          evidence.range.end_line !== undefined ? `-${String(evidence.range.end_line)}` : ""
        }`
      : evidence.range?.element_id
        ? `${evidence.ref} (${evidence.range.element_id})`
        : evidence.range?.page !== undefined
          ? `${evidence.ref} p.${String(evidence.range.page)}`
          : evidence.ref;

  const icon =
    evidence.kind === "file" ? (
      <FileCode2 size={13} aria-hidden="true" />
    ) : evidence.kind === "diagram" ? (
      <Network size={13} aria-hidden="true" />
    ) : evidence.kind === "scanner" ? (
      <ScanSearch size={13} aria-hidden="true" />
    ) : (
      <FileText size={13} aria-hidden="true" />
    );

  return (
    <button
      type="button"
      onClick={() => {
        onInspect?.(evidence);
      }}
      className="tmp-mono-tabular inline-flex min-h-6 items-center gap-1 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-2 py-0.5 text-xs text-ink hover:border-accent hover:bg-accent-weak cursor-pointer"
      aria-label={`Inspect evidence ${label}`}
    >
      {icon}
      <span>{label}</span>
    </button>
  );
}

import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  CircleDot,
  CircleSlash,
  Clock,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  FindingTier,
  Severity,
  ThreatState,
  VerificationState,
} from "../../design/types";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, { text: string; colorClass: string; icon: typeof AlertTriangle }> = {
    critical: {
      text: "Critical",
      colorClass: "text-sev-critical border-sev-critical bg-danger-bg",
      icon: ShieldAlert,
    },
    high: {
      text: "High",
      colorClass: "text-sev-high border-sev-high bg-warn-bg",
      icon: AlertTriangle,
    },
    medium: {
      text: "Medium",
      colorClass: "text-sev-medium border-sev-medium bg-warn-bg",
      icon: AlertCircle,
    },
    low: {
      text: "Low",
      colorClass: "text-sev-low border-sev-low bg-ok-bg",
      icon: ShieldCheck,
    },
    info: {
      text: "Info",
      colorClass: "text-sev-info border-rule bg-surface-subtle",
      icon: Info,
    },
  };
  const cfg = styles[severity];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${cfg.colorClass}`}
    >
      <Icon size={12} aria-hidden="true" />
      <span>{cfg.text}</span>
    </span>
  );
}

export function StateBadge({ state }: { state: ThreatState }) {
  const labels: Record<ThreatState, { label: string; tone: string }> = {
    proposed: { label: "Proposed", tone: "border-rule bg-surface-subtle text-ink-2" },
    accepted: { label: "Accepted", tone: "border-accent bg-accent-weak text-ink" },
    rejected: { label: "Rejected", tone: "border-rule bg-surface-subtle text-ink-2" },
    needs_info: { label: "Needs information", tone: "border-sev-medium bg-warn-bg text-warn-ink" },
    mitigated: { label: "Mitigated", tone: "border-sev-low bg-ok-bg text-ok-ink" },
    verified: { label: "Verified", tone: "border-sev-low bg-ok-bg text-ok-ink" },
    risk_accepted: { label: "Risk accepted", tone: "border-sev-high bg-warn-bg text-warn-ink" },
  };
  const item = labels[state];
  const Icon =
    state === "verified" || state === "mitigated"
      ? CheckCircle2
      : state === "rejected"
        ? CircleSlash
        : state === "needs_info"
          ? HelpCircle
          : state === "risk_accepted"
            ? Clock
            : CircleDot;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${item.tone}`}
    >
      <Icon size={12} aria-hidden="true" />
      <span>{item.label}</span>
    </span>
  );
}

export function VerificationBadge({ state }: { state: VerificationState }) {
  const map: Record<VerificationState, { label: string; cls: string }> = {
    verified: { label: "Verified", cls: "border-sev-low bg-ok-bg text-ok-ink" },
    plausible: { label: "Plausible", cls: "border-accent bg-accent-weak text-ink" },
    needs_info: { label: "Needs information", cls: "border-sev-medium bg-warn-bg text-warn-ink" },
  };
  const cfg = map[state];
  const Icon = state === "verified" ? ShieldCheck : state === "plausible" ? CircleDot : HelpCircle;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${cfg.cls}`}
    >
      <Icon size={12} aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

export function TierBadge({ tier }: { tier: FindingTier }) {
  const map: Record<FindingTier, { label: string; cls: string }> = {
    act_now: { label: "Act now", cls: "border-sev-critical bg-danger-bg text-danger-ink" },
    fix_soon: { label: "Fix soon", cls: "border-sev-high bg-warn-bg text-warn-ink" },
    track: { label: "Track", cls: "border-accent bg-accent-weak text-ink" },
    deprioritized: { label: "Deprioritized", cls: "border-rule bg-surface-subtle text-ink-2" },
  };
  const cfg = map[tier];
  const Icon =
    tier === "act_now"
      ? ShieldAlert
      : tier === "fix_soon"
        ? AlertTriangle
        : tier === "track"
          ? Clock
          : Info;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-[var(--radius-badge)] border px-1.5 py-0.5 text-xs font-medium ${cfg.cls}`}
    >
      <Icon size={12} aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

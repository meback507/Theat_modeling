export type ThemeMode = "light" | "dark" | "system";

export type SourceType = "deterministic" | "llm" | "human" | "imported";
export type FactStatus = "proposed" | "confirmed" | "rejected" | "unknown";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ThreatState =
  | "proposed"
  | "accepted"
  | "rejected"
  | "needs_info"
  | "mitigated"
  | "verified"
  | "risk_accepted";
export type VerificationState = "verified" | "plausible" | "needs_info";
export type FindingTier = "act_now" | "fix_soon" | "track" | "deprioritized";

export type EvidenceKind = "file" | "diagram" | "document" | "answer" | "scanner";

export interface EvidenceItem {
  kind: EvidenceKind;
  ref: string;
  range?: {
    start_line?: number;
    end_line?: number;
    element_id?: string;
    page?: number;
  };
  excerpt?: string;
}

export interface BannerKind {
  type:
    | "unconfirmed-model"
    | "rules-only-mode"
    | "budget-exceeded"
    | "stale-snapshot"
    | "no-architectural-context";
  message: string;
  actionLabel?: string;
  onAction?: () => void;
}

export interface NavItem {
  id: string;
  label: string;
  href: string;
  badge?: string;
  featureFlagged?: boolean;
}

export interface ProjectSummary {
  id: string;
  name: string;
  kind: "application" | "estate";
}

export interface CommandItem {
  id: string;
  label: string;
  section: string;
  shortcut?: string;
  onSelect: () => void;
}

export interface ToastItem {
  id: string;
  variant: "info" | "success" | "warn" | "error";
  message: string;
  undoLabel?: string;
  onUndo?: () => void;
}

export type RoleName = "admin" | "security_lead" | "analyst" | "viewer" | "ci_client";

export interface MeUser {
  id: string;
  tenant_id: string;
  email: string;
  name: string | null;
  role: RoleName;
  auth_method: string;
  scopes: string[];
}

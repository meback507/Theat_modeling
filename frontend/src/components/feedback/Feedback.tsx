import { AlertCircle, AlertTriangle, Info, Lock, RotateCcw, X } from "lucide-react";
import type { ReactNode } from "react";
import { useEffect, useId, useState } from "react";
import type { BannerKind, ToastItem } from "../../design/types";
import { Button, TextField } from "../inputs/Controls";

export interface BannerProps {
  banner: BannerKind;
  variant?: "info" | "warn" | "danger";
}

export function Banner({ banner, variant = "warn" }: BannerProps) {
  const tone =
    variant === "danger"
      ? "border-sev-critical bg-danger-bg text-danger-ink"
      : variant === "info"
        ? "border-accent bg-accent-weak text-ink"
        : "border-sev-medium bg-warn-bg text-warn-ink";
  const Icon = variant === "danger" ? AlertCircle : variant === "info" ? Info : AlertTriangle;

  return (
    <div
      role="status"
      data-banner-type={banner.type}
      className={`flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-control)] border px-3 py-2 text-sm ${tone}`}
    >
      <div className="flex items-center gap-2">
        <Icon size={16} aria-hidden="true" />
        <span>{banner.message}</span>
      </div>
      {banner.actionLabel && banner.onAction ? (
        <Button size="sm" variant="secondary" onClick={banner.onAction}>
          {banner.actionLabel}
        </Button>
      ) : null}
    </div>
  );
}

export function ToastRegion({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className="fixed right-4 bottom-4 z-50 flex max-w-sm flex-col gap-2"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className="flex items-center justify-between gap-3 rounded-[var(--radius-float)] border border-rule bg-surface px-3 py-2 text-sm text-ink shadow-[var(--shadow-float)]"
        >
          <span>{toast.message}</span>
          <div className="flex items-center gap-1">
            {toast.undoLabel && toast.onUndo ? (
              <Button size="sm" variant="ghost" onClick={toast.onUndo}>
                {toast.undoLabel}
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="ghost"
              aria-label="Dismiss notification"
              onClick={() => {
                onDismiss(toast.id);
              }}
            >
              <X size={14} aria-hidden="true" />
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}

export interface DialogProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
}

export function Dialog({ open, title, onClose, children }: DialogProps) {
  const titleId = useId();
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-paper/80 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-lg rounded-[var(--radius-float)] border border-rule bg-surface p-4 shadow-[var(--shadow-float)]"
      >
        <div className="mb-3 flex items-center justify-between border-b border-rule pb-2">
          <h2 id={titleId} className="m-0 text-base font-semibold text-ink">
            {title}
          </h2>
          <Button size="sm" variant="ghost" aria-label="Close dialog" onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </Button>
        </div>
        {children}
      </div>
    </div>
  );
}

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  changeSummary: string;
  confirmLabel: string;
  reasonLabel?: string;
  onCancel: () => void;
  onConfirm: (reason: string) => void;
}

export function ConfirmDialog({
  open,
  title,
  changeSummary,
  confirmLabel,
  reasonLabel = "Reason (required)",
  onCancel,
  onConfirm,
}: ConfirmDialogProps) {
  const [reason, setReason] = useState("");
  const valid = reason.trim().length > 0;

  return (
    <Dialog open={open} title={title} onClose={onCancel}>
      <div className="flex flex-col gap-3">
        <p className="tmp-prose m-0 text-sm text-ink-2">{changeSummary}</p>
        <TextField
          label={reasonLabel}
          value={reason}
          onChange={(e) => {
            setReason(e.target.value);
          }}
          placeholder="Document evidence or sign-off rationale"
        />
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="secondary" onClick={onCancel}>
            Cancel
          </Button>
          <Button
            variant="danger"
            disabled={!valid}
            onClick={() => {
              if (valid) {
                onConfirm(reason.trim());
                setReason("");
              }
            }}
          >
            {confirmLabel}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Skeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div
      role="status"
      data-testid="state-loading"
      aria-busy="true"
      aria-label="Loading view"
      className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
    >
      <div className="h-5 w-48 animate-pulse rounded-[var(--radius-badge)] bg-surface-subtle" />
      {Array.from({ length: rows }).map((_, idx) => (
        <div
          key={idx}
          className="h-8 w-full animate-pulse rounded-[var(--radius-badge)] bg-surface-subtle border border-rule"
        />
      ))}
    </div>
  );
}

export function EmptyState({
  sentence,
  actionLabel,
  onAction,
  actionDisabled = false,
}: {
  sentence: string;
  actionLabel: string;
  onAction?: () => void;
  actionDisabled?: boolean;
}) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-6">
      <p className="tmp-prose m-0 text-sm text-ink-2">{sentence}</p>
      <Button variant="primary" disabled={actionDisabled} onClick={onAction}>
        {actionLabel}
      </Button>
    </div>
  );
}

export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="flex flex-col items-start gap-3 rounded-[var(--radius-control)] border border-sev-critical bg-danger-bg p-4 text-danger-ink"
    >
      <div className="flex items-center gap-2 text-sm font-medium">
        <AlertCircle size={16} aria-hidden="true" />
        <span>{message}</span>
      </div>
      {onRetry ? (
        <Button size="sm" variant="secondary" onClick={onRetry}>
          <RotateCcw size={14} aria-hidden="true" />
          <span>Retry</span>
        </Button>
      ) : null}
    </div>
  );
}

export function PermissionDeniedState({
  requiredRole,
  grantor = "your workspace Admin",
  actionDescription,
}: {
  requiredRole: string;
  grantor?: string;
  actionDescription?: string;
}) {
  return (
    <div className="flex flex-col items-start gap-2 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
      <div className="flex items-center gap-2 text-sm font-semibold text-ink">
        <Lock size={16} aria-hidden="true" />
        <span>Permission required</span>
      </div>
      <p className="tmp-prose m-0 text-sm text-ink-2">
        {requiredRole} role is required
        {actionDescription ? ` ${actionDescription}` : ""}. Contact {grantor} to request access.
      </p>
    </div>
  );
}

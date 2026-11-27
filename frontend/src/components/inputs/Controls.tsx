import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
} from "react";
import { useId } from "react";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
}

export function Button({
  variant = "secondary",
  size = "md",
  className = "",
  type = "button",
  children,
  ...rest
}: ButtonProps) {
  const variantClasses: Record<NonNullable<ButtonProps["variant"]>, string> = {
    primary:
      "bg-accent text-accent-ink border border-accent hover:opacity-90 disabled:opacity-50",
    secondary:
      "bg-surface text-ink border border-rule hover:bg-surface-subtle disabled:opacity-50",
    ghost:
      "bg-transparent text-ink-2 border border-transparent hover:bg-surface-subtle hover:text-ink disabled:opacity-50",
    danger:
      "bg-sev-critical text-accent-ink border border-sev-critical hover:opacity-90 disabled:opacity-50",
  };
  const sizeClasses: Record<NonNullable<ButtonProps["size"]>, string> = {
    sm: "min-h-6 px-2 py-1 text-xs",
    md: "min-h-8 px-3 py-1.5 text-sm",
  };

  return (
    <button
      type={type}
      className={`inline-flex items-center justify-center gap-1.5 rounded-[var(--radius-control)] font-medium transition-colors duration-[var(--motion-fast)] cursor-pointer disabled:cursor-not-allowed ${variantClasses[variant]} ${sizeClasses[size]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
}

export interface TextFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: string;
  error?: string;
}

export function TextField({ label, hint, error, id, className = "", ...rest }: TextFieldProps) {
  const autoId = useId();
  const inputId = id ?? autoId;
  const hintId = hint ? `${inputId}-hint` : undefined;
  const errorId = error ? `${inputId}-err` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;

  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={inputId} className="text-sm font-medium text-ink">
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={Boolean(error)}
        aria-describedby={describedBy}
        className={`min-h-8 rounded-[var(--radius-control)] border bg-surface px-2.5 py-1.5 text-sm text-ink placeholder:text-ink-2 ${
          error ? "border-sev-critical" : "border-rule"
        } ${className}`}
        {...rest}
      />
      {hint ? (
        <p id={hintId} className="m-0 text-xs text-ink-2">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="m-0 text-xs font-medium text-sev-critical" role="alert">
          {error}
        </p>
      ) : null}
    </div>
  );
}

export interface SelectOption {
  value: string;
  label: string;
}

export interface SelectFieldProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label: string;
  hideLabel?: boolean;
  options: SelectOption[];
}

export function SelectField({
  label,
  hideLabel = false,
  options,
  id,
  className = "",
  ...rest
}: SelectFieldProps) {
  const autoId = useId();
  const selectId = id ?? autoId;
  return (
    <div className="flex flex-col gap-1">
      <label
        htmlFor={selectId}
        className={hideLabel ? "sr-only" : "text-sm font-medium text-ink"}
      >
        {label}
      </label>
      <select
        id={selectId}
        className={`min-h-8 rounded-[var(--radius-control)] border border-rule bg-surface px-2 py-1 text-sm text-ink ${className}`}
        {...rest}
      >
        {options.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  );
}

export interface CheckboxFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  label: string;
}

export function CheckboxField({ label, id, className = "", ...rest }: CheckboxFieldProps) {
  const autoId = useId();
  const checkboxId = id ?? autoId;
  return (
    <label
      htmlFor={checkboxId}
      className={`inline-flex min-h-6 items-center gap-2 text-sm text-ink cursor-pointer ${className}`}
    >
      <input
        id={checkboxId}
        type="checkbox"
        className="h-4 w-4 rounded-[var(--radius-badge)] border border-rule accent-[var(--accent)]"
        {...rest}
      />
      <span>{label}</span>
    </label>
  );
}

export interface SwitchFieldProps {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  id?: string;
}

export function SwitchField({ label, checked, onChange, id }: SwitchFieldProps) {
  const autoId = useId();
  const switchId = id ?? autoId;
  return (
    <div className="inline-flex items-center gap-2">
      <button
        id={switchId}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => {
          onChange(!checked);
        }}
        className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-rule transition-colors duration-[var(--motion-fast)] ${
          checked ? "bg-accent" : "bg-surface-subtle"
        }`}
      >
        <span
          className={`inline-block h-4 w-4 rounded-full bg-surface border border-rule transition-transform duration-[var(--motion-fast)] ${
            checked ? "translate-x-5" : "translate-x-1"
          }`}
        />
      </button>
      <label htmlFor={switchId} className="text-sm text-ink cursor-pointer">
        {label}
      </label>
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="tmp-mono-tabular inline-flex min-h-5 items-center rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-1.5 text-xs text-ink-2">
      {children}
    </kbd>
  );
}

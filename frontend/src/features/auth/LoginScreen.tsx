import type { SyntheticEvent } from "react";
import { useState } from "react";
import { ApiError, login } from "../../api/auth";
import { ErrorState } from "../../components/feedback/Feedback";
import { Button, TextField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";

export interface LoginScreenProps {
  onSuccess: (user: MeUser) => void;
  showDesignLink?: boolean;
  onOpenDesign?: () => void;
}

function formatAuthError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.code === "rate_limited") {
      return `${err.message} Wait for the cooldown window before signing in again.`;
    }
    if (err.code === "unauthenticated") {
      return `${err.message}. Check your email, password, or authenticator code and retry.`;
    }
    if (err.code === "forbidden") {
      return `${err.message}. Contact your workspace Admin for account access.`;
    }
    return `${err.message}. Verify server connectivity and try again.`;
  }
  return "Unable to reach the authentication service. Verify the API server is running and retry.";
}

export function LoginScreen({
  onSuccess,
  showDesignLink = false,
  onOpenDesign,
}: LoginScreenProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showTotp, setShowTotp] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handleSubmit = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setErrorMessage(null);
    setSubmitting(true);
    try {
      const me = await login({
        email: email.trim(),
        password,
        ...(totpCode.trim() ? { totp_code: totpCode.trim() } : {}),
      });
      onSuccess(me);
    } catch (err) {
      const msg = formatAuthError(err);
      setErrorMessage(msg);
      if (msg.toLowerCase().includes("totp")) {
        setShowTotp(true);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-paper p-4 text-ink">
      <section className="w-full max-w-md rounded-[var(--radius-float)] border border-rule bg-surface p-6 shadow-[var(--shadow-float)]">
        <div className="mb-4 border-b border-rule pb-3">
          <h1 className="m-0 text-lg font-semibold text-ink">Threat Modeling Platform</h1>
          <p className="m-0 mt-1 text-sm text-ink-2">
            Sign in with your workspace account to review models and evidence.
          </p>
        </div>

        {errorMessage ? (
          <div className="mb-4">
            <ErrorState
              message={errorMessage}
              onRetry={() => {
                setErrorMessage(null);
              }}
            />
          </div>
        ) : null}

        <form
          onSubmit={(ev) => {
            void handleSubmit(ev);
          }}
          className="flex flex-col gap-3"
        >
          <TextField
            label="Email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => {
              setEmail(e.target.value);
            }}
            placeholder="engineer@example.com"
          />
          <TextField
            label="Password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => {
              setPassword(e.target.value);
            }}
          />

          {showTotp ? (
            <TextField
              label="Authenticator code (TOTP)"
              inputMode="numeric"
              maxLength={8}
              value={totpCode}
              onChange={(e) => {
                setTotpCode(e.target.value);
              }}
              hint="Enter the 6-digit verification code if TOTP is enabled."
            />
          ) : (
            <Button
              size="sm"
              variant="ghost"
              className="self-start"
              onClick={() => {
                setShowTotp(true);
              }}
            >
              Use authenticator code (TOTP)
            </Button>
          )}

          <div className="mt-2 flex items-center justify-between gap-2">
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting ? "Signing in..." : "Sign in"}
            </Button>
            {showDesignLink && onOpenDesign ? (
              <Button size="sm" variant="ghost" onClick={onOpenDesign}>
                Component gallery
              </Button>
            ) : null}
          </div>
        </form>
      </section>
    </main>
  );
}

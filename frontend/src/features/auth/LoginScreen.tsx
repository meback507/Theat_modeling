import type { SyntheticEvent } from "react";
import { useEffect, useState } from "react";
import type { OidcConfigResponse } from "../../api/auth";
import {
  ApiError,
  beginOidcAuthorize,
  bootstrapAdmin,
  exchangeOidcCallback,
  getOidcConfig,
  getSetupStatus,
  login,
} from "../../api/auth";
import { Banner, ErrorState } from "../../components/feedback/Feedback";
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
  const initialParams = new URLSearchParams(window.location.search);
  const hasInitialOidcCallback = Boolean(
    initialParams.get("code") && initialParams.get("state"),
  );
  const [needsSetup, setNeedsSetup] = useState(false);
  const [setupWorkspace, setSetupWorkspace] = useState("default");
  const [setupName, setSetupName] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showTotp, setShowTotp] = useState(false);
  const [submitting, setSubmitting] = useState(hasInitialOidcCallback);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [oidcConfig, setOidcConfig] = useState<OidcConfigResponse | null>(null);
  const [oidcStatus, setOidcStatus] = useState<{
    message: string;
    authorizeUrl?: string;
  } | null>(null);

  useEffect(() => {
    let cancelled = false;
    void getSetupStatus()
      .then((status) => {
        if (!cancelled && status.needs_setup) {
          setNeedsSetup(true);
        }
      })
      .catch(() => undefined);

    void getOidcConfig()
      .then((cfg) => {
        if (!cancelled && cfg.enabled) {
          setOidcConfig(cfg);
        }
      })
      .catch(() => undefined);

    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const stateParam = params.get("state");
    if (code && stateParam) {
      void exchangeOidcCallback({ code, state: stateParam })
        .then((me) => {
          if (cancelled) return;
          window.history.replaceState({}, "", window.location.pathname || "/");
          onSuccess(me);
        })
        .catch((err: unknown) => {
          if (!cancelled) {
            setErrorMessage(formatAuthError(err));
          }
        })
        .finally(() => {
          if (!cancelled) {
            setSubmitting(false);
          }
        });
    }

    return () => {
      cancelled = true;
    };
  }, [onSuccess]);

  const handleOidcStart = async () => {
    setErrorMessage(null);
    setSubmitting(true);
    try {
      const challenge = await beginOidcAuthorize();
      setOidcStatus({
        message: `OIDC login challenge prepared for ${oidcConfig?.provider_name ?? "SSO"}.`,
        authorizeUrl: challenge.authorization_url,
      });
    } catch (err) {
      setErrorMessage(formatAuthError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleBootstrap = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setErrorMessage(null);
    if (password.length < 8) {
      setErrorMessage("Password must be at least 8 characters long.");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage("Passwords do not match. Re-enter both password fields.");
      return;
    }
    setSubmitting(true);
    try {
      const me = await bootstrapAdmin({
        email: email.trim(),
        password,
        ...(setupName.trim() ? { name: setupName.trim() } : {}),
        ...(setupWorkspace.trim() ? { workspace_name: setupWorkspace.trim() } : {}),
      });
      onSuccess(me);
    } catch (err) {
      setErrorMessage(formatAuthError(err));
    } finally {
      setSubmitting(false);
    }
  };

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
          <h1 className="m-0 text-lg font-semibold text-ink">
            {needsSetup ? "Create Administrator Account" : "Threat Modeling Platform"}
          </h1>
          <p className="m-0 mt-1 text-sm text-ink-2">
            {needsSetup
              ? "No accounts exist yet. Set up your initial Admin login for this workspace."
              : "Sign in with your workspace account to review models and evidence."}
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

        {needsSetup ? (
          <form
            onSubmit={(ev) => {
              void handleBootstrap(ev);
            }}
            className="flex flex-col gap-3"
          >
            <TextField
              label="Admin email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
              }}
              placeholder="admin@example.com"
            />
            <TextField
              label="Display name"
              autoComplete="name"
              value={setupName}
              onChange={(e) => {
                setSetupName(e.target.value);
              }}
              placeholder="Workspace Admin"
            />
            <TextField
              label="Workspace name"
              value={setupWorkspace}
              onChange={(e) => {
                setSetupWorkspace(e.target.value);
              }}
              placeholder="default"
            />
            <TextField
              label="Password"
              type="password"
              autoComplete="new-password"
              required
              minLength={8}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
              }}
              hint="Minimum 8 characters."
            />
            <TextField
              label="Confirm password"
              type="password"
              autoComplete="new-password"
              required
              minLength={8}
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
              }}
            />

            <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
              <Button type="submit" variant="primary" disabled={submitting}>
                {submitting ? "Creating account..." : "Create admin & sign in"}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setErrorMessage(null);
                  setNeedsSetup(false);
                }}
              >
                Already have an account? Sign in
              </Button>
            </div>
          </form>
        ) : (
          <>
            {oidcStatus ? (
              <div className="mb-4 flex flex-col gap-2">
                <Banner variant="info" banner={{ type: "stale-snapshot", message: oidcStatus.message }} />
                {oidcStatus.authorizeUrl ? (
                  <a
                    href={oidcStatus.authorizeUrl}
                    className="text-xs font-medium text-accent underline"
                  >
                    Continue to {oidcConfig?.provider_name ?? "identity provider"}
                  </a>
                ) : null}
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

              <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="submit" variant="primary" disabled={submitting}>
                    {submitting ? "Signing in..." : "Sign in"}
                  </Button>
                  {oidcConfig?.enabled ? (
                    <Button
                      variant="secondary"
                      disabled={submitting}
                      onClick={() => {
                        void handleOidcStart();
                      }}
                    >
                      Sign in with {oidcConfig.provider_name}
                    </Button>
                  ) : null}
                </div>
                {showDesignLink && onOpenDesign ? (
                  <Button size="sm" variant="ghost" onClick={onOpenDesign}>
                    Component gallery
                  </Button>
                ) : null}
              </div>
            </form>
          </>
        )}
      </section>
    </main>
  );
}

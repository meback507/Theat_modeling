import { Plus, Save, Sparkles, Trash2 } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  AdaptersSettingsPayload,
  FrameworkSettingsPayload,
  LLMJobClassSetting,
  LLMSettingsResponse,
  LLMSettingsUpdateRequest,
  LLMTestResponse,
  RetentionSettingsPayload,
  RetentionSweepResult,
  RiskSettingsPayload,
  SupportedTaxonomy,
  TenantUserRecord,
} from "../../api/settings";
import {
  createUser,
  getAdaptersSettings,
  getFrameworkSettings,
  getLlmSettings,
  getRetentionSettings,
  getRiskSettings,
  listUsers,
  patchUser,
  runRetentionSweep,
  testLlmSettings,
  updateFrameworkSettings,
  updateLlmSettings,
  updateRetentionSettings,
  updateRiskSettings,
} from "../../api/settings";
import {
  AdaptersTabPanel,
  KbUpdatesTabPanel,
  RuleLearningTabPanel,
} from "./Phase3AdminPanels";
import { BrandingAndKeysTabPanel } from "./Phase5AdminPanels";
import {
  Banner,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import {
  Button,
  CheckboxField,
  SelectField,
  TextField,
} from "../../components/inputs/Controls";
import type { MeUser, RoleName, ThemeMode } from "../../design/types";

const JOB_CLASS_ORDER = ["extraction", "reasoning", "vision", "reporting"] as const;

const JOB_CLASS_DEFAULTS: Record<(typeof JOB_CLASS_ORDER)[number], LLMJobClassSetting> = {
  extraction: { provider: "primary", model: "configured-in-settings", max_tokens: 2000, temperature: 0 },
  reasoning: { provider: "primary", model: "configured-in-settings", max_tokens: 6000, temperature: 0.2 },
  vision: { provider: "primary", model: "configured-in-settings", max_tokens: 3000, temperature: 0 },
  reporting: { provider: "primary", model: "configured-in-settings", max_tokens: 4000, temperature: 0.3 },
};

const ENV_VAR_NAME_RE = /^[A-Z][A-Z0-9_]{1,127}$/;

type SettingsTabId =
  | "llm"
  | "frameworks"
  | "risk"
  | "retention"
  | "branding_keys"
  | "kb_updates"
  | "rule_learning"
  | "adapters"
  | "users"
  | "general";

type LoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      llm: LLMSettingsResponse;
      frameworks: FrameworkSettingsPayload;
      risk: RiskSettingsPayload;
      retention: RetentionSettingsPayload;
      adapters: AdaptersSettingsPayload;
      users: TenantUserRecord[];
    };

export function SettingsScreen({
  user,
  theme,
  onChangeTheme,
}: {
  user: MeUser;
  theme: ThemeMode;
  onChangeTheme: (next: ThemeMode) => void;
}) {
  const [activeTab, setActiveTab] = useState<SettingsTabId>("llm");
  const [state, setState] = useState<LoadState>({ status: "loading" });

  // Draft editors synced cleanly upon initial load / reload
  const [llmDraft, setLlmDraft] = useState<LLMSettingsUpdateRequest | null>(null);
  const [fwDraft, setFwDraft] = useState<FrameworkSettingsPayload | null>(null);
  const [riskDraft, setRiskDraft] = useState<RiskSettingsPayload | null>(null);
  const [retDraft, setRetDraft] = useState<RetentionSettingsPayload | null>(null);

  const [newProvName, setNewProvName] = useState("primary");
  const [newProvKind, setNewProvKind] = useState<"anthropic" | "openai" | "gemini" | "openai_compatible" | "mock">("openai_compatible");
  const [newProvBase, setNewProvBase] = useState("");
  const [newProvEnv, setNewProvEnv] = useState("");

  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<RoleName>("analyst");

  const [busy, setBusy] = useState(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<LLMTestResponse | null>(null);
  const [sweepResult, setSweepResult] = useState<RetentionSweepResult | null>(null);

  const isAdmin = user.role === "admin";

  const fetchAll = useCallback(async (): Promise<LoadState> => {
    try {
      const [llm, frameworks, risk, retention, usersResp, adapters] = await Promise.all([
        getLlmSettings(),
        getFrameworkSettings(),
        getRiskSettings(),
        getRetentionSettings(),
        listUsers(),
        getAdaptersSettings().catch(() => ({
          jira: {
            enabled: false,
            base_url: null,
            project_key: null,
            email_env: null,
            token_env: null,
            issue_type: "Task",
            configured: false,
          },
          defectdojo: {
            enabled: false,
            base_url: null,
            engagement_id: null,
            token_env: null,
            product_id: null,
            configured: false,
          },
          sonarqube: {
            enabled: false,
            base_url: null,
            project_key: null,
            token_env: null,
            organization: null,
            configured: false,
          },
        })),
      ]);
      return { status: "ready", llm, frameworks, risk, retention, adapters, users: usersResp.items };
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        return { status: "forbidden", message: err.message };
      }
      return {
        status: "error",
        message: formatApiError(err, "Unable to load platform settings. Check server health and retry."),
      };
    }
  }, []);

  const syncDrafts = (loaded: Extract<LoadState, { status: "ready" }>) => {
    setLlmDraft({
      providers: loaded.llm.providers.map((p) => ({
        name: p.name,
        kind: p.kind,
        api_base: p.api_base,
        api_key_env: p.api_key_env,
        redaction_required: p.redaction_required,
      })),
      job_classes: loaded.llm.job_classes,
      budgets: loaded.llm.budgets,
      log_mode: loaded.llm.log_mode,
      redaction_required: loaded.llm.redaction_required,
      rules_only: loaded.llm.rules_only,
      stability_sample_size: loaded.llm.stability_sample_size,
    });
    setFwDraft(loaded.frameworks);
    setRiskDraft(loaded.risk);
    setRetDraft(loaded.retention);
  };

  useEffect(() => {
    if (!isAdmin) return;
    let cancelled = false;
    void fetchAll().then((next) => {
      if (cancelled) return;
      setState(next);
      if (next.status === "ready") {
        syncDrafts(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAll, isAdmin]);

  if (!isAdmin) {
    return (
      <PermissionDeniedState
        requiredRole="Administrator role required"
        actionDescription="to inspect or configure LLM providers, frameworks, retention policies, and user roles"
      />
    );
  }

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Administrator"
        actionDescription="to view or update platform settings"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void fetchAll().then((next) => {
            setState(next);
            if (next.status === "ready") syncDrafts(next);
          });
        }}
      />
    );
  }

  const trimmedEnvName = newProvEnv.trim();
  const envNameError =
    trimmedEnvName.length > 0 && !ENV_VAR_NAME_RE.test(trimmedEnvName)
      ? "Enter an uppercase env var name (e.g. GEMINI_API_KEY), never the raw key."
      : undefined;

  const updateJobClass = (
    jobKey: (typeof JOB_CLASS_ORDER)[number],
    patch: Partial<LLMJobClassSetting>,
  ) => {
    if (!llmDraft) return;
    const fallbackProv = llmDraft.providers[0]?.name ?? "primary";
    const existing = llmDraft.job_classes[jobKey] ?? {
      ...JOB_CLASS_DEFAULTS[jobKey],
      provider: fallbackProv,
    };
    setLlmDraft({
      ...llmDraft,
      job_classes: {
        ...llmDraft.job_classes,
        [jobKey]: {
          ...existing,
          ...patch,
        },
      },
    });
  };

  const handleSaveLlm = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!llmDraft) return;
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const updated = await updateLlmSettings(llmDraft);
      setState((prev) => (prev.status === "ready" ? { ...prev, llm: updated } : prev));
      setSaveNotice("LLM settings saved.");
    } catch (err) {
      setActionError(formatApiError(err, "Failed to update LLM settings."));
    } finally {
      setBusy(false);
    }
  };

  const handleTestLlm = async () => {
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const res = await testLlmSettings();
      setTestResult(res);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to run LLM connectivity test."));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveFrameworks = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!fwDraft) return;
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const updated = await updateFrameworkSettings(fwDraft);
      setState((prev) => (prev.status === "ready" ? { ...prev, frameworks: updated } : prev));
      setFwDraft(updated);
      setSaveNotice("Framework settings saved.");
    } catch (err) {
      setActionError(formatApiError(err, "Failed to update framework settings."));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveRisk = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!riskDraft) return;
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const updated = await updateRiskSettings(riskDraft);
      setState((prev) => (prev.status === "ready" ? { ...prev, risk: updated } : prev));
      setRiskDraft(updated);
      setSaveNotice("Risk scoring matrix settings saved.");
    } catch (err) {
      setActionError(formatApiError(err, "Failed to update risk settings."));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveRetention = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    if (!retDraft) return;
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const updated = await updateRetentionSettings(retDraft);
      setState((prev) => (prev.status === "ready" ? { ...prev, retention: updated } : prev));
      setRetDraft(updated);
      setSaveNotice("Retention policy saved.");
    } catch (err) {
      setActionError(formatApiError(err, "Failed to save retention policy."));
    } finally {
      setBusy(false);
    }
  };

  const handleRetentionSweep = async (dryRun: boolean) => {
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const res = await runRetentionSweep(dryRun);
      setSweepResult(res);
      setSaveNotice(
        dryRun
          ? `Dry-run retention preview complete.`
          : `Retention sweep completed.`,
      );
    } catch (err) {
      setActionError(formatApiError(err, "Failed to run retention sweep."));
    } finally {
      setBusy(false);
    }
  };

  const handleCreateUser = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setBusy(true);
    setSaveNotice(null);
    setActionError(null);
    try {
      const created = await createUser({
        email: newEmail,
        name: newName || null,
        password: newPassword,
        role: newRole,
      });
      setState((prev) =>
        prev.status === "ready" ? { ...prev, users: [...prev.users, created] } : prev,
      );
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setSaveNotice(`Created user ${created.email}.`);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to create tenant user."));
    } finally {
      setBusy(false);
    }
  };

  const handleRoleUpdate = async (uid: string, role: RoleName) => {
    setBusy(true);
    setActionError(null);
    try {
      const updated = await patchUser(uid, { role });
      setState((prev) =>
        prev.status === "ready"
          ? { ...prev, users: prev.users.map((u) => (u.id === uid ? updated : u)) }
          : prev,
      );
      setSaveNotice(`Updated role for ${updated.email}.`);
    } catch (err) {
      setActionError(formatApiError(err, "Failed to update user role."));
    } finally {
      setBusy(false);
    }
  };

  const tabs: Array<{ id: SettingsTabId; label: string }> = [
    { id: "llm", label: "LLM" },
    { id: "frameworks", label: "Frameworks" },
    { id: "risk", label: "Risk" },
    { id: "retention", label: "Retention" },
    { id: "branding_keys", label: "Branding & keys" },
    { id: "kb_updates", label: "KB updates" },
    { id: "rule_learning", label: "Rule learning" },
    { id: "adapters", label: "Adapters" },
    { id: "users", label: "Users and roles" },
    { id: "general", label: "General" },
  ];

  return (
    <section aria-label="Platform settings" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Settings</h2>
          <span className="text-xs text-ink-2">
            Tenant configuration for providers, modeling frameworks, scoring matrix, retention, and RBAC
          </span>
        </div>
      </div>

      {state.llm.rules_only_mode ? (
        <Banner
          variant="warn"
          banner={{
            type: "rules-only-mode",
            message: `Rules-only mode active (${state.llm.rules_only_reason}). Unavailable capabilities: ${state.llm.unavailable_capabilities.join(", ")}.`,
          }}
        />
      ) : null}

      {saveNotice ? (
        <Banner
          variant="info"
          banner={{
            type: "stale-snapshot",
            message: saveNotice,
          }}
        />
      ) : null}

      {actionError ? <ErrorState message={actionError} /> : null}

      <div
        role="tablist"
        aria-label="Settings sections"
        className="flex flex-wrap gap-1 border-b border-rule pb-2"
      >
        {tabs.map((tab) => {
          const selected = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => {
                setActiveTab(tab.id);
              }}
              className={`min-h-8 rounded-[var(--radius-control)] border px-3 py-1 text-sm font-medium cursor-pointer ${
                selected
                  ? "border-accent bg-accent-weak text-ink"
                  : "border-transparent bg-transparent text-ink-2 hover:bg-surface-subtle hover:text-ink"
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </div>

      {activeTab === "llm" && llmDraft ? (
        <form
          onSubmit={(ev) => {
            void handleSaveLlm(ev);
          }}
          className="flex flex-col gap-4"
        >
          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
            <h3 className="m-0 mb-3 text-sm font-semibold text-ink">Providers</h3>
            {llmDraft.providers.length === 0 ? (
              <p className="m-0 mb-3 text-sm text-ink-2">
                No LLM providers configured; platform defaults to deterministic rules-only execution.
              </p>
            ) : (
              <ul className="m-0 mb-3 flex list-none flex-col gap-2 p-0">
                {llmDraft.providers.map((prov, idx) => (
                  <li
                    key={`${prov.name}-${String(idx)}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-[var(--radius-badge)] border border-rule bg-surface-subtle px-3 py-2 text-sm"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink">{prov.name}</span>
                      <span className="tmp-mono-tabular text-xs text-ink-2">{prov.kind}</span>
                      <span className="tmp-mono-tabular text-xs text-ink-2">{prov.api_base ?? "default"}</span>
                      <span className="tmp-mono-tabular text-xs text-ink-2">
                        env: {prov.api_key_env ?? "none"} (key ****)
                      </span>
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setLlmDraft({
                          ...llmDraft,
                          providers: llmDraft.providers.filter((_, pIdx) => pIdx !== idx),
                        });
                      }}
                    >
                      <Trash2 size={13} aria-hidden="true" />
                      <span>Remove</span>
                    </Button>
                  </li>
                ))}
              </ul>
            )}

            <div className="grid gap-2 border-t border-rule pt-3 md:grid-cols-4">
              <TextField
                label="Provider name"
                value={newProvName}
                onChange={(e) => {
                  setNewProvName(e.target.value);
                }}
              />
              <SelectField
                label="Provider kind"
                value={newProvKind}
                onChange={(e) => {
                  setNewProvKind(
                    e.target.value as "anthropic" | "openai" | "gemini" | "openai_compatible" | "mock",
                  );
                }}
                options={[
                  { value: "openai_compatible", label: "OpenAI-compatible" },
                  { value: "anthropic", label: "Anthropic" },
                  { value: "openai", label: "OpenAI" },
                  { value: "gemini", label: "Gemini" },
                ]}
              />
              <TextField
                label="API base URL"
                placeholder="Blank for cloud default, or https://.../v1"
                hint="Blank for native Gemini; include full OpenAI base path for OpenAI-compatible."
                value={newProvBase}
                onChange={(e) => {
                  setNewProvBase(e.target.value);
                }}
              />
              <TextField
                label="API key env var name"
                placeholder="e.g. GEMINI_API_KEY"
                hint="Env var name only; set the actual key value in server .env."
                error={envNameError}
                value={newProvEnv}
                onChange={(e) => {
                  setNewProvEnv(e.target.value);
                }}
              />
            </div>
            <div className="mt-2 flex items-center justify-between gap-2">
              <p className="m-0 text-xs text-ink-2">
                Click Add provider to stage it above, then set models below and click Save LLM settings.
              </p>
              <Button
                size="sm"
                variant="secondary"
                disabled={!newProvName.trim() || Boolean(envNameError)}
                onClick={() => {
                  const cleanName = newProvName.trim();
                  const cleanBase = newProvBase.trim();
                  const cleanEnv = trimmedEnvName;
                  setLlmDraft({
                    ...llmDraft,
                    providers: [
                      ...llmDraft.providers,
                      {
                        name: cleanName,
                        kind: newProvKind,
                        api_base: cleanBase || null,
                        api_key_env: cleanEnv || null,
                        redaction_required: true,
                      },
                    ],
                  });
                }}
              >
                <Plus size={13} aria-hidden="true" />
                <span>Add provider</span>
              </Button>
            </div>
          </div>

          <div className="rounded-[var(--radius-control)] border border-rule bg-surface p-4">
            <h3 className="m-0 mb-1 text-sm font-semibold text-ink">Models per job class</h3>
            <p className="m-0 mb-3 text-xs text-ink-2">
              Bind each pipeline stage to a configured provider name and model ID before testing or running analysis.
            </p>
            <div className="flex flex-col gap-3">
              {JOB_CLASS_ORDER.map((jobKey) => {
                const jobCfg = llmDraft.job_classes[jobKey] ?? {
                  ...JOB_CLASS_DEFAULTS[jobKey],
                  provider: llmDraft.providers[0]?.name ?? "primary",
                };
                return (
                  <div
                    key={jobKey}
                    className="grid gap-2 border-t border-rule pt-3 md:grid-cols-4"
                  >
                    <TextField
                      label={`${jobKey} provider`}
                      value={jobCfg.provider}
                      onChange={(e) => {
                        updateJobClass(jobKey, { provider: e.target.value });
                      }}
                    />
                    <TextField
                      label={`${jobKey} model`}
                      placeholder="Set provider model id"
                      value={jobCfg.model}
                      onChange={(e) => {
                        updateJobClass(jobKey, { model: e.target.value });
                      }}
                    />
                    <TextField
                      label={`${jobKey} max tokens`}
                      type="number"
                      min={128}
                      max={128000}
                      value={String(jobCfg.max_tokens)}
                      onChange={(e) => {
                        updateJobClass(jobKey, {
                          max_tokens: Number(e.target.value) || JOB_CLASS_DEFAULTS[jobKey].max_tokens,
                        });
                      }}
                    />
                    <TextField
                      label={`${jobKey} temperature`}
                      type="number"
                      step="0.1"
                      min="0"
                      max="1"
                      value={String(jobCfg.temperature)}
                      onChange={(e) => {
                        const parsed = Number(e.target.value);
                        updateJobClass(jobKey, {
                          temperature: Number.isNaN(parsed)
                            ? JOB_CLASS_DEFAULTS[jobKey].temperature
                            : parsed,
                        });
                      }}
                    />
                  </div>
                );
              })}
            </div>
          </div>

          <div className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4 md:grid-cols-3">
            <TextField
              label="Per-run token budget"
              type="number"
              value={String(llmDraft.budgets.run_token_budget)}
              onChange={(e) => {
                setLlmDraft({
                  ...llmDraft,
                  budgets: {
                    ...llmDraft.budgets,
                    run_token_budget: Number(e.target.value) || 200000,
                  },
                });
              }}
            />
            <TextField
              label="Per-run USD cost cap"
              type="number"
              step="0.5"
              value={String(llmDraft.budgets.run_cost_budget_usd)}
              onChange={(e) => {
                setLlmDraft({
                  ...llmDraft,
                  budgets: {
                    ...llmDraft.budgets,
                    run_cost_budget_usd: Number(e.target.value) || 5.0,
                  },
                });
              }}
            />
            <TextField
              label="Stability check sample size"
              type="number"
              value={String(llmDraft.stability_sample_size)}
              onChange={(e) => {
                setLlmDraft({
                  ...llmDraft,
                  stability_sample_size: Number(e.target.value) || 0,
                });
              }}
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
            <div className="flex flex-wrap items-center gap-4">
              <SelectField
                label="Prompt & response logging mode"
                value={llmDraft.log_mode}
                onChange={(e) => {
                  setLlmDraft({
                    ...llmDraft,
                    log_mode: e.target.value === "full" ? "full" : "metadata_only",
                  });
                }}
                options={[
                  { value: "metadata_only", label: "Metadata only (recommended)" },
                  { value: "full", label: "Full (redacted prompts & responses)" },
                ]}
              />
              <CheckboxField
                label="Redact secrets & PII before external calls"
                checked={llmDraft.redaction_required}
                onChange={(e) => {
                  setLlmDraft({ ...llmDraft, redaction_required: e.target.checked });
                }}
              />
              <CheckboxField
                label="Force rules-only mode (disable all LLM calls)"
                checked={llmDraft.rules_only}
                onChange={(e) => {
                  setLlmDraft({ ...llmDraft, rules_only: e.target.checked });
                }}
              />
            </div>

            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  void handleTestLlm();
                }}
              >
                <Sparkles size={14} aria-hidden="true" />
                <span>Test connection</span>
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                <Save size={14} aria-hidden="true" />
                <span>Save LLM settings</span>
              </Button>
            </div>
          </div>

          {testResult ? (
            <Banner
              variant={testResult.ok ? "info" : "warn"}
              banner={{
                type: "rules-only-mode",
                message: `${testResult.message} (provider=${testResult.provider}, model=${testResult.model}, validation=${testResult.validation}, ${String(testResult.latency_ms)}ms)`,
              }}
            />
          ) : null}
        </form>
      ) : null}

      {activeTab === "frameworks" && fwDraft ? (
        <form
          onSubmit={(ev) => {
            void handleSaveFrameworks(ev);
          }}
          className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
        >
          <div>
            <h3 className="m-0 mb-2 text-sm font-semibold text-ink">Enabled methodologies</h3>
            <div className="flex flex-wrap gap-4">
              {(["stride", "pasta", "linddun"] as const).map((meth) => (
                <CheckboxField
                  key={meth}
                  label={meth.toUpperCase()}
                  checked={fwDraft.enabled_methodologies.includes(meth)}
                  onChange={(e) => {
                    const next = e.target.checked
                      ? [...fwDraft.enabled_methodologies, meth]
                      : fwDraft.enabled_methodologies.filter((m) => m !== meth);
                    if (next.length > 0) {
                      setFwDraft({
                        ...fwDraft,
                        enabled_methodologies: next,
                        default_methodology: next.includes(fwDraft.default_methodology)
                          ? fwDraft.default_methodology
                          : next[0] ?? "stride",
                      });
                    }
                  }}
                />
              ))}
            </div>
          </div>

          <SelectField
            label="Default methodology"
            value={fwDraft.default_methodology}
            onChange={(e) => {
              setFwDraft({
                ...fwDraft,
                default_methodology: e.target.value as "stride" | "pasta" | "linddun",
              });
            }}
            options={fwDraft.enabled_methodologies.map((m) => ({
              value: m,
              label: m.toUpperCase(),
            }))}
          />

          <div>
            <h3 className="m-0 mb-2 text-sm font-semibold text-ink">Enabled weakness taxonomies</h3>
            <div className="flex flex-wrap gap-4">
              {(
                ["cwe", "capec", "attack", "owasp_api", "owasp_llm", "atlas"] as SupportedTaxonomy[]
              ).map((tax) => (
                <CheckboxField
                  key={tax}
                  label={tax.toUpperCase()}
                  checked={fwDraft.enabled_taxonomies.includes(tax)}
                  onChange={(e) => {
                    const next = e.target.checked
                      ? [...fwDraft.enabled_taxonomies, tax]
                      : fwDraft.enabled_taxonomies.filter((t) => t !== tax);
                    if (next.length > 0) {
                      setFwDraft({ ...fwDraft, enabled_taxonomies: next });
                    }
                  }}
                />
              ))}
            </div>
          </div>

          <div className="flex justify-end">
            <Button type="submit" variant="primary" disabled={busy}>
              <Save size={14} aria-hidden="true" />
              <span>Save frameworks</span>
            </Button>
          </div>
        </form>
      ) : null}

      {activeTab === "risk" && riskDraft ? (
        <form
          onSubmit={(ev) => {
            void handleSaveRisk(ev);
          }}
          className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
        >
          <SelectField
            label="Scoring method"
            value={riskDraft.method}
            onChange={(e) => {
              setRiskDraft({
                ...riskDraft,
                method: e.target.value as "qualitative_matrix" | "dread" | "cvss_like",
              });
            }}
            options={[
              { value: "qualitative_matrix", label: "Qualitative 5x5 Matrix (likelihood x impact)" },
              { value: "dread", label: "DREAD normalized scale" },
              { value: "cvss_like", label: "CVSS-like exposure-weighted scale" },
            ]}
          />
          <div className="grid gap-3 md:grid-cols-4">
            <TextField
              label="Low min score"
              type="number"
              value={String(riskDraft.low_min)}
              onChange={(e) => {
                setRiskDraft({ ...riskDraft, low_min: Number(e.target.value) || 3 });
              }}
            />
            <TextField
              label="Medium min score"
              type="number"
              value={String(riskDraft.medium_min)}
              onChange={(e) => {
                setRiskDraft({ ...riskDraft, medium_min: Number(e.target.value) || 6 });
              }}
            />
            <TextField
              label="High min score"
              type="number"
              value={String(riskDraft.high_min)}
              onChange={(e) => {
                setRiskDraft({ ...riskDraft, high_min: Number(e.target.value) || 12 });
              }}
            />
            <TextField
              label="Critical min score"
              type="number"
              value={String(riskDraft.critical_min)}
              onChange={(e) => {
                setRiskDraft({ ...riskDraft, critical_min: Number(e.target.value) || 20 });
              }}
            />
          </div>
          <div className="flex justify-end">
            <Button type="submit" variant="primary" disabled={busy}>
              <Save size={14} aria-hidden="true" />
              <span>Save risk policy</span>
            </Button>
          </div>
        </form>
      ) : null}

      {activeTab === "retention" && retDraft ? (
        <form
          onSubmit={(ev) => {
            void handleSaveRetention(ev);
          }}
          className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
        >
          <div className="grid gap-3 md:grid-cols-2">
            <TextField
              label="Unconfirmed inputs retention (days)"
              type="number"
              value={String(retDraft.inputs_days)}
              onChange={(e) => {
                setRetDraft({ ...retDraft, inputs_days: Number(e.target.value) || 90 });
              }}
            />
            <TextField
              label="LLM call log retention (days)"
              type="number"
              value={String(retDraft.llm_prompts_days)}
              onChange={(e) => {
                setRetDraft({ ...retDraft, llm_prompts_days: Number(e.target.value) || 30 });
              }}
            />
            <TextField
              label="Audit log retention (days)"
              type="number"
              value={String(retDraft.audit_log_days)}
              onChange={(e) => {
                setRetDraft({ ...retDraft, audit_log_days: Number(e.target.value) || 365 });
              }}
            />
            <TextField
              label="Export artifacts retention (days)"
              type="number"
              value={String(retDraft.exports_days)}
              onChange={(e) => {
                setRetDraft({ ...retDraft, exports_days: Number(e.target.value) || 90 });
              }}
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  void handleRetentionSweep(true);
                }}
              >
                Preview sweep
              </Button>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => {
                  void handleRetentionSweep(false);
                }}
              >
                Run sweep now
              </Button>
            </div>
            <Button type="submit" variant="primary" disabled={busy}>
              <Save size={14} aria-hidden="true" />
              <span>Save retention policy</span>
            </Button>
          </div>
          {sweepResult ? (
            <p className="tmp-mono-tabular m-0 text-xs text-ink-2">
              {sweepResult.dry_run ? "Dry-run" : "Executed"}: {String(sweepResult.inputs_deleted)} input(s),{" "}
              {String(sweepResult.llm_calls_deleted)} LLM log(s), {String(sweepResult.exports_deleted)} export(s),{" "}
              {String(sweepResult.audit_deleted)} expired audit event(s).
            </p>
          ) : null}
        </form>
      ) : null}

      {activeTab === "branding_keys" ? (
        <BrandingAndKeysTabPanel
          onNotice={(msg) => {
            setActionError(null);
            setSaveNotice(msg);
          }}
          onError={(msg) => {
            setActionError(msg || null);
          }}
        />
      ) : null}

      {activeTab === "kb_updates" ? (
        <KbUpdatesTabPanel
          onNotice={(msg) => {
            setActionError(null);
            setSaveNotice(msg);
          }}
          onError={(msg) => {
            setActionError(msg || null);
          }}
        />
      ) : null}

      {activeTab === "rule_learning" ? (
        <RuleLearningTabPanel
          onNotice={(msg) => {
            setActionError(null);
            setSaveNotice(msg);
          }}
          onError={(msg) => {
            setActionError(msg || null);
          }}
        />
      ) : null}

      {activeTab === "adapters" ? (
        <AdaptersTabPanel
          initialAdapters={state.adapters}
          onSaved={(next) => {
            setState((prev) => (prev.status === "ready" ? { ...prev, adapters: next } : prev));
          }}
          onNotice={(msg) => {
            setActionError(null);
            setSaveNotice(msg);
          }}
          onError={(msg) => {
            setActionError(msg || null);
          }}
        />
      ) : null}

      {activeTab === "users" ? (
        <div className="flex flex-col gap-4">
          <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                  <th scope="col" className="px-3 py-2">Email</th>
                  <th scope="col" className="px-3 py-2">Name</th>
                  <th scope="col" className="px-3 py-2">Role</th>
                  <th scope="col" className="px-3 py-2">MFA</th>
                  <th scope="col" className="px-3 py-2">Active</th>
                </tr>
              </thead>
              <tbody>
                {state.users.map((u) => (
                  <tr key={u.id} className="border-b border-rule last:border-b-0">
                    <td className="px-3 py-2 font-medium text-ink">{u.email}</td>
                    <td className="px-3 py-2 text-ink-2">{u.name ?? "—"}</td>
                    <td className="px-3 py-2">
                      <SelectField
                        label={`Role for ${u.email}`}
                        hideLabel
                        value={u.role}
                        onChange={(e) => {
                          void handleRoleUpdate(u.id, e.target.value as RoleName);
                        }}
                        options={[
                          { value: "admin", label: "Admin" },
                          { value: "security_lead", label: "Security Lead" },
                          { value: "analyst", label: "Analyst" },
                          { value: "viewer", label: "Viewer" },
                          { value: "ci_client", label: "CI Client" },
                        ]}
                      />
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {u.totp_enabled ? "TOTP" : "off"}
                    </td>
                    <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                      {u.is_active ? "active" : "disabled"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <form
            onSubmit={(ev) => {
              void handleCreateUser(ev);
            }}
            className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4 md:grid-cols-4"
          >
            <TextField
              label="User email"
              type="email"
              required
              value={newEmail}
              onChange={(e) => {
                setNewEmail(e.target.value);
              }}
            />
            <TextField
              label="Display name"
              value={newName}
              onChange={(e) => {
                setNewName(e.target.value);
              }}
            />
            <TextField
              label="Initial password"
              type="password"
              required
              value={newPassword}
              onChange={(e) => {
                setNewPassword(e.target.value);
              }}
            />
            <SelectField
              label="Assigned role"
              value={newRole}
              onChange={(e) => {
                setNewRole(e.target.value as RoleName);
              }}
              options={[
                { value: "analyst", label: "Analyst" },
                { value: "security_lead", label: "Security Lead" },
                { value: "viewer", label: "Viewer" },
                { value: "ci_client", label: "CI Client" },
                { value: "admin", label: "Admin" },
              ]}
            />
            <div className="flex justify-end md:col-span-4">
              <Button type="submit" variant="primary" disabled={busy}>
                <Plus size={14} aria-hidden="true" />
                <span>Create user</span>
              </Button>
            </div>
          </form>
        </div>
      ) : null}

      {activeTab === "general" ? (
        <div className="flex flex-col gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <div className="text-xs font-medium text-ink-2">Tenant ID</div>
              <div className="tmp-mono-tabular text-sm text-ink">{user.tenant_id}</div>
            </div>
            <SelectField
              label="Workspace appearance"
              value={theme}
              onChange={(e) => {
                onChangeTheme(e.target.value as ThemeMode);
              }}
              options={[
                { value: "system", label: "System preference" },
                { value: "light", label: "Light workspace" },
                { value: "dark", label: "Dark workspace" },
              ]}
            />
          </div>
        </div>
      ) : null}
    </section>
  );
}

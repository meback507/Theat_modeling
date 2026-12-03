import { Check, Eye, Play, RotateCcw, Sparkles, XCircle } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type {
  AdaptersSettingsPayload,
  DraftRuleRecord,
  KBImportBundleInput,
  KBImportResponse,
} from "../../api/settings";
import {
  listDraftRules,
  previewOrApplyKbImport,
  proposeDraftRule,
  reviewDraftRule,
  rollbackKbImport,
  testDraftRule,
  updateAdaptersSettings,
} from "../../api/settings";
import { Banner, EmptyState, ErrorState, Skeleton } from "../../components/feedback/Feedback";
import { Button, CheckboxField, TextField } from "../../components/inputs/Controls";

const DEFAULT_KB_BUNDLE_JSON = JSON.stringify(
  [
    {
      source: {
        id: "ORG-KB",
        name: "Organization Standards Catalog",
        version: "2.0.0",
        license: "Apache-2.0",
      },
      items: [
        { code: "ORG-1", title: "Require mTLS between microservices", body: { summary: "Zero-trust mesh" } },
      ],
      mappings: [],
    },
  ],
  null,
  2,
);

export function KbUpdatesTabPanel({
  onNotice,
  onError,
}: {
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [bundlesJson, setBundlesJson] = useState(DEFAULT_KB_BUNDLE_JSON);
  const [report, setReport] = useState<KBImportResponse | null>(null);
  const [appliedRevisionId, setAppliedRevisionId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const parseBundles = (): KBImportBundleInput[] => {
    const parsed = JSON.parse(bundlesJson) as unknown;
    if (Array.isArray(parsed)) return parsed as KBImportBundleInput[];
    if (parsed && typeof parsed === "object" && "bundles" in parsed) {
      return (parsed as { bundles: KBImportBundleInput[] }).bundles;
    }
    throw new Error("KB payload must be a JSON array of bundles or { bundles: [...] }.");
  };

  const runImport = async (dryRun: boolean) => {
    setBusy(true);
    onError("");
    try {
      const bundles = parseBundles();
      const res = await previewOrApplyKbImport({ bundles, dry_run: dryRun });
      setReport(res);
      if (res.applied && res.revision_id) {
        setAppliedRevisionId(res.revision_id);
        onNotice(`KB update applied (revision ${res.revision_id.slice(0, 8)}).`);
      } else {
        onNotice("KB dry-run preview generated. No database rows modified.");
      }
    } catch (err) {
      onError(formatApiError(err, "Failed to process KB import payload."));
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (!appliedRevisionId) return;
    setBusy(true);
    onError("");
    try {
      const res = await rollbackKbImport(appliedRevisionId);
      setReport(res);
      setAppliedRevisionId(null);
      onNotice("KB revision rolled back to prior items and mappings.");
    } catch (err) {
      onError(formatApiError(err, "Failed to roll back KB revision."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
      <div>
        <h3 className="m-0 text-sm font-semibold text-ink">Knowledge Base version updates (`FR-K-5`)</h3>
        <p className="m-0 text-xs text-ink-2">
          Always preview dry-run item & mapping diffs before committing catalog changes; applied revisions can be rolled back.
        </p>
      </div>

      <label className="flex flex-col gap-1 text-xs font-medium text-ink">
        <span>KB bundle JSON (array or {"{ bundles }"})</span>
        <textarea
          rows={7}
          aria-label="KB bundle JSON"
          value={bundlesJson}
          onChange={(e) => {
            setBundlesJson(e.target.value);
          }}
          className="tmp-mono-tabular w-full rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-2 text-xs text-ink"
        />
      </label>

      <div className="flex flex-wrap gap-2">
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => {
            void runImport(true);
          }}
        >
          <Eye size={14} aria-hidden="true" />
          <span>Preview dry-run diff</span>
        </Button>
        <Button
          variant="primary"
          disabled={busy}
          onClick={() => {
            void runImport(false);
          }}
        >
          <Check size={14} aria-hidden="true" />
          <span>Apply KB update</span>
        </Button>
        {appliedRevisionId ? (
          <Button
            variant="danger"
            disabled={busy}
            onClick={() => {
              void handleRollback();
            }}
          >
            <RotateCcw size={14} aria-hidden="true" />
            <span>Rollback revision</span>
          </Button>
        ) : null}
      </div>

      {report ? (
        <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-xs">
          <div className="font-semibold text-ink">
            {report.applied ? "Applied changes" : "Dry-run preview (not applied)"}
          </div>
          {report.diffs.length === 0 ? (
            <EmptyState
              sentence="No source deltas reported."
              actionLabel="Preview dry-run diff"
              onAction={() => {
                void runImport(true);
              }}
            />
          ) : (
            report.diffs.map((d) => (
              <div
                key={d.source_id}
                className="flex flex-col gap-1 rounded-[var(--radius-badge)] border border-rule bg-surface p-2"
              >
                <div className="flex items-center justify-between font-medium text-ink">
                  <span>{d.source_id}</span>
                  <span className="tmp-mono-tabular">
                    {d.previous_version ?? "new"} → {d.incoming_version}
                  </span>
                </div>
                <div className="tmp-mono-tabular text-ink-2">
                  Added: {d.items_added.join(", ") || "none"} · Updated:{" "}
                  {d.items_updated.join(", ") || "none"} · Removed:{" "}
                  {d.items_removed.join(", ") || "none"}
                </div>
              </div>
            ))
          )}
        </div>
      ) : null}
    </div>
  );
}

export function RuleLearningTabPanel({
  onNotice,
  onError,
}: {
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [loadState, setLoadState] = useState<
    | { status: "loading" }
    | { status: "disabled"; message: string }
    | { status: "error"; message: string }
    | { status: "ready"; drafts: DraftRuleRecord[] }
  >({ status: "loading" });
  const [factKey, setFactKey] = useState("http.webhook_signature_verified");
  const [evRef, setEvRef] = useState("app/hook.py");
  const [evExcerpt, setEvExcerpt] = useState("@app.post('/webhook')\ndef hook(): return 'ok'");
  const [busy, setBusy] = useState(false);

  const fetchDrafts = useCallback(
    async (): Promise<
      | { status: "disabled"; message: string }
      | { status: "error"; message: string }
      | { status: "ready"; drafts: DraftRuleRecord[] }
    > => {
      try {
        const resp = await listDraftRules();
        return { status: "ready", drafts: resp.items };
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          return {
            status: "disabled",
            message:
              "Rule learning feature is disabled (TMP_FEATURE_RULE_LEARNING=false). Enable it on the server to propose or approve learned rules.",
          };
        }
        return {
          status: "error",
          message: formatApiError(err, "Unable to load learned draft rules."),
        };
      }
    },
    [],
  );

  const loadDrafts = useCallback(async () => {
    setLoadState({ status: "loading" });
    setLoadState(await fetchDrafts());
  }, [fetchDrafts]);

  useEffect(() => {
    let cancelled = false;
    void fetchDrafts().then((next) => {
      if (!cancelled) {
        setLoadState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchDrafts]);

  if (loadState.status === "loading") {
    return <Skeleton rows={4} />;
  }

  if (loadState.status === "disabled") {
    return (
      <Banner
        variant="info"
        banner={{ type: "rules-only-mode", message: loadState.message }}
      />
    );
  }

  if (loadState.status === "error") {
    return (
      <ErrorState
        message={loadState.message}
        onRetry={() => {
          void loadDrafts();
        }}
      />
    );
  }

  const handlePropose = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setBusy(true);
    onError("");
    try {
      const created = await proposeDraftRule({
        fact_key: factKey,
        evidence_ref: evRef,
        evidence_excerpt: evExcerpt,
      });
      onNotice(`Proposed draft rule ${created.rule_id} (${created.status}).`);
      await loadDrafts();
    } catch (err) {
      onError(formatApiError(err, "Failed to propose draft rule."));
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async (draftId: string) => {
    setBusy(true);
    onError("");
    try {
      const updated = await testDraftRule(draftId);
      setLoadState((prev) =>
        prev.status === "ready"
          ? { ...prev, drafts: prev.drafts.map((d) => (d.id === draftId ? updated : d)) }
          : prev,
      );
      onNotice(
        updated.tests_passed
          ? `Snippet tests passed for ${updated.rule_id}. Ready for review.`
          : `Snippet tests failed for ${updated.rule_id}; approval remains blocked.`,
      );
    } catch (err) {
      onError(formatApiError(err, "Failed to run draft snippet tests."));
    } finally {
      setBusy(false);
    }
  };

  const handleReview = async (draftId: string, approve: boolean) => {
    setBusy(true);
    onError("");
    try {
      const updated = await reviewDraftRule(
        draftId,
        approve,
        approve ? null : "Rejected in admin review",
      );
      setLoadState((prev) =>
        prev.status === "ready"
          ? { ...prev, drafts: prev.drafts.map((d) => (d.id === draftId ? updated : d)) }
          : prev,
      );
      onNotice(`Draft rule ${updated.rule_id} marked ${updated.status}.`);
    } catch (err) {
      onError(formatApiError(err, "Failed to review draft rule."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4">
      <div>
        <h3 className="m-0 text-sm font-semibold text-ink">Rule learning draft queue (`FR-C-14`)</h3>
        <p className="m-0 text-xs text-ink-2">
          LLM-proposed YAML rules remain isolated as drafts until positive/negative snippet tests pass AND an Admin or Security Lead approves.
        </p>
      </div>

      <form
        onSubmit={(ev) => {
          void handlePropose(ev);
        }}
        className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 md:grid-cols-3"
      >
        <TextField
          label="Source fact key"
          value={factKey}
          onChange={(e) => {
            setFactKey(e.target.value);
          }}
        />
        <TextField
          label="Evidence ref"
          value={evRef}
          onChange={(e) => {
            setEvRef(e.target.value);
          }}
        />
        <TextField
          label="Code excerpt"
          value={evExcerpt}
          onChange={(e) => {
            setEvExcerpt(e.target.value);
          }}
        />
        <div className="flex justify-end md:col-span-3">
          <Button type="submit" size="sm" variant="secondary" disabled={busy}>
            <Sparkles size={13} aria-hidden="true" />
            <span>Propose draft rule</span>
          </Button>
        </div>
      </form>

      {loadState.drafts.length === 0 ? (
        <EmptyState
          sentence="No learned draft rules yet."
          actionLabel="Reload drafts"
          onAction={() => {
            void loadDrafts();
          }}
        />
      ) : (
        <div className="flex flex-col gap-2">
          {loadState.drafts.map((draft) => {
            const posPass = Number(draft.test_results["positive_passed"] ?? 0);
            const posTotal = Number(draft.test_results["positive_total"] ?? 0);
            const negPass = Number(draft.test_results["negative_passed"] ?? 0);
            const negTotal = Number(draft.test_results["negative_total"] ?? 0);
            return (
              <div
                key={draft.id}
                className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="tmp-mono-tabular font-semibold text-ink">{draft.rule_id}</span>
                    <span className="text-ink">{draft.title}</span>
                  </div>
                  <span className="rounded-[var(--radius-badge)] border border-rule bg-surface px-1.5 py-0.5 font-medium capitalize text-ink">
                    {draft.status}
                  </span>
                </div>
                <div className="tmp-mono-tabular text-ink-2">
                  Tests: pos {posPass}/{posTotal} · neg {negPass}/{negTotal} ·{" "}
                  {draft.tests_passed ? "PASS" : "FAIL"}
                </div>
                <div className="flex flex-wrap justify-end gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => {
                      void handleTest(draft.id);
                    }}
                  >
                    <Play size={13} aria-hidden="true" />
                    <span>Run snippet tests</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={busy || !draft.tests_passed || draft.status === "approved"}
                    onClick={() => {
                      void handleReview(draft.id, true);
                    }}
                  >
                    <Check size={13} aria-hidden="true" />
                    <span>Approve</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="danger"
                    disabled={busy || draft.status === "rejected"}
                    onClick={() => {
                      void handleReview(draft.id, false);
                    }}
                  >
                    <XCircle size={13} aria-hidden="true" />
                    <span>Reject</span>
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function AdaptersTabPanel({
  initialAdapters,
  onSaved,
  onNotice,
  onError,
}: {
  initialAdapters: AdaptersSettingsPayload;
  onSaved: (next: AdaptersSettingsPayload) => void;
  onNotice: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [draft, setDraft] = useState<AdaptersSettingsPayload>(initialAdapters);
  const [busy, setBusy] = useState(false);

  const handleSave = async (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setBusy(true);
    onError("");
    try {
      const saved = await updateAdaptersSettings({
        jira: {
          enabled: draft.jira.enabled,
          base_url: draft.jira.base_url || null,
          project_key: draft.jira.project_key || null,
          email_env: draft.jira.email_env || null,
          token_env: draft.jira.token_env || null,
          issue_type: draft.jira.issue_type || "Task",
        },
        defectdojo: {
          enabled: draft.defectdojo.enabled,
          base_url: draft.defectdojo.base_url || null,
          engagement_id: draft.defectdojo.engagement_id,
          token_env: draft.defectdojo.token_env || null,
          product_id: draft.defectdojo.product_id,
        },
        sonarqube: {
          enabled: draft.sonarqube.enabled,
          base_url: draft.sonarqube.base_url || null,
          project_key: draft.sonarqube.project_key || null,
          token_env: draft.sonarqube.token_env || null,
          organization: draft.sonarqube.organization || null,
        },
      });
      setDraft(saved);
      onSaved(saved);
      onNotice("Adapter configuration saved (credentials remain env-var refs only).");
    } catch (err) {
      onError(formatApiError(err, "Failed to update adapter configuration."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={(ev) => {
        void handleSave(ev);
      }}
      className="flex flex-col gap-4 rounded-[var(--radius-control)] border border-rule bg-surface p-4"
    >
      <div>
        <h3 className="m-0 text-sm font-semibold text-ink">Optional external adapters (`FR-O-7`, `FR-X-15`)</h3>
        <p className="m-0 text-xs text-ink-2">
          Core threat modeling works 100% standalone. Configure Jira, DefectDojo, or SonarQube with env-var credential names only.
        </p>
      </div>

      <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
        <div className="flex items-center justify-between">
          <CheckboxField
            label="Enable Jira two-way status sync"
            checked={draft.jira.enabled}
            onChange={(e) => {
              setDraft({ ...draft, jira: { ...draft.jira, enabled: e.target.checked } });
            }}
          />
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {draft.jira.configured ? "configured" : "not configured"}
          </span>
        </div>
        <div className="grid gap-2 md:grid-cols-2">
          <TextField
            label="Jira base URL"
            placeholder="https://jira.example.org"
            value={draft.jira.base_url ?? ""}
            onChange={(e) => {
              setDraft({ ...draft, jira: { ...draft.jira, base_url: e.target.value } });
            }}
          />
          <TextField
            label="Jira project key"
            placeholder="SEC"
            value={draft.jira.project_key ?? ""}
            onChange={(e) => {
              setDraft({ ...draft, jira: { ...draft.jira, project_key: e.target.value } });
            }}
          />
          <TextField
            label="Jira email env var"
            placeholder="JIRA_EMAIL"
            value={draft.jira.email_env ?? ""}
            onChange={(e) => {
              setDraft({ ...draft, jira: { ...draft.jira, email_env: e.target.value } });
            }}
          />
          <TextField
            label="Jira token env var"
            placeholder="JIRA_TOKEN"
            value={draft.jira.token_env ?? ""}
            onChange={(e) => {
              setDraft({ ...draft, jira: { ...draft.jira, token_env: e.target.value } });
            }}
          />
        </div>
      </div>

      <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
        <div className="flex items-center justify-between">
          <CheckboxField
            label="Enable DefectDojo push/pull"
            checked={draft.defectdojo.enabled}
            onChange={(e) => {
              setDraft({
                ...draft,
                defectdojo: { ...draft.defectdojo, enabled: e.target.checked },
              });
            }}
          />
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {draft.defectdojo.configured ? "configured" : "not configured"}
          </span>
        </div>
        <div className="grid gap-2 md:grid-cols-3">
          <TextField
            label="DefectDojo base URL"
            placeholder="https://dojo.example.org"
            value={draft.defectdojo.base_url ?? ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                defectdojo: { ...draft.defectdojo, base_url: e.target.value },
              });
            }}
          />
          <TextField
            label="Engagement ID"
            type="number"
            value={draft.defectdojo.engagement_id ? String(draft.defectdojo.engagement_id) : ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                defectdojo: {
                  ...draft.defectdojo,
                  engagement_id: e.target.value ? Number(e.target.value) : null,
                },
              });
            }}
          />
          <TextField
            label="DefectDojo token env var"
            placeholder="DD_TOKEN"
            value={draft.defectdojo.token_env ?? ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                defectdojo: { ...draft.defectdojo, token_env: e.target.value },
              });
            }}
          />
        </div>
      </div>

      <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3">
        <div className="flex items-center justify-between">
          <CheckboxField
            label="Enable SonarQube issue pull"
            checked={draft.sonarqube.enabled}
            onChange={(e) => {
              setDraft({
                ...draft,
                sonarqube: { ...draft.sonarqube, enabled: e.target.checked },
              });
            }}
          />
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {draft.sonarqube.configured ? "configured" : "not configured"}
          </span>
        </div>
        <div className="grid gap-2 md:grid-cols-3">
          <TextField
            label="SonarQube base URL"
            placeholder="https://sonar.example.org"
            value={draft.sonarqube.base_url ?? ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                sonarqube: { ...draft.sonarqube, base_url: e.target.value },
              });
            }}
          />
          <TextField
            label="SonarQube project key"
            placeholder="payments-svc"
            value={draft.sonarqube.project_key ?? ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                sonarqube: { ...draft.sonarqube, project_key: e.target.value },
              });
            }}
          />
          <TextField
            label="SonarQube token env var"
            placeholder="SQ_TOKEN"
            value={draft.sonarqube.token_env ?? ""}
            onChange={(e) => {
              setDraft({
                ...draft,
                sonarqube: { ...draft.sonarqube, token_env: e.target.value },
              });
            }}
          />
        </div>
      </div>

      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={busy}>
          <Check size={14} aria-hidden="true" />
          <span>Save adapters</span>
        </Button>
      </div>
    </form>
  );
}

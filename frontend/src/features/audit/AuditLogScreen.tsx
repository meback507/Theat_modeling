import { Download, Search } from "lucide-react";
import type { SyntheticEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import { ApiError, formatApiError } from "../../api/client";
import type { AuditEntryRecord, AuditFilterParams } from "../../api/settings";
import { buildAuditCsvUrl, queryAuditLog } from "../../api/settings";
import {
  EmptyState,
  ErrorState,
  PermissionDeniedState,
  Skeleton,
} from "../../components/feedback/Feedback";
import { Button, TextField } from "../../components/inputs/Controls";
import type { MeUser } from "../../design/types";

type LoadState =
  | { status: "loading" }
  | { status: "forbidden"; message: string }
  | { status: "error"; message: string }
  | {
      status: "ready";
      items: AuditEntryRecord[];
      nextCursor: string | null;
      total: number;
    };

export function AuditLogScreen({ user }: { user: MeUser }) {
  const [state, setState] = useState<LoadState>({ status: "loading" });
  const [actionFilter, setActionFilter] = useState("");
  const [actorFilter, setActorFilter] = useState("");
  const [targetKindFilter, setTargetKindFilter] = useState("");
  const [sinceFilter, setSinceFilter] = useState("");
  const [untilFilter, setUntilFilter] = useState("");
  const [appliedFilters, setAppliedFilters] = useState<AuditFilterParams>({});

  const canInspectAudit = user.role === "admin" || user.role === "security_lead";

  const fetchAudit = useCallback(
    async (filters: AuditFilterParams, appendCursor?: string): Promise<LoadState> => {
      try {
        const res = await queryAuditLog({
          ...filters,
          cursor: appendCursor,
          limit: 50,
        });
        return {
          status: "ready",
          items: res.items,
          nextCursor: res.next_cursor,
          total: res.total,
        };
      } catch (err) {
        if (err instanceof ApiError && err.status === 403) {
          return { status: "forbidden", message: err.message };
        }
        return {
          status: "error",
          message: formatApiError(err, "Unable to query immutable audit log. Check connectivity and retry."),
        };
      }
    },
    [],
  );

  useEffect(() => {
    if (!canInspectAudit) return;
    let cancelled = false;
    void fetchAudit(appliedFilters).then((next) => {
      if (!cancelled) {
        setState(next);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [fetchAudit, appliedFilters, canInspectAudit]);

  if (!canInspectAudit) {
    return (
      <PermissionDeniedState
        requiredRole="Security Lead or Administrator role required"
        actionDescription="to inspect or export immutable security audit logs"
      />
    );
  }

  if (state.status === "loading") {
    return <Skeleton rows={6} />;
  }

  if (state.status === "forbidden") {
    return (
      <PermissionDeniedState
        requiredRole="Security Lead or Administrator"
        actionDescription="to inspect immutable security audit logs"
      />
    );
  }

  if (state.status === "error") {
    return (
      <ErrorState
        message={state.message}
        onRetry={() => {
          setState({ status: "loading" });
          void fetchAudit(appliedFilters).then(setState);
        }}
      />
    );
  }

  const handleFilterSubmit = (ev: SyntheticEvent<HTMLFormElement>) => {
    ev.preventDefault();
    setState({ status: "loading" });
    setAppliedFilters({
      action: actionFilter || undefined,
      actor: actorFilter || undefined,
      target_kind: targetKindFilter || undefined,
      since: sinceFilter ? `${sinceFilter}T00:00:00Z` : undefined,
      until: untilFilter ? `${untilFilter}T23:59:59Z` : undefined,
    });
  };

  const handleLoadMore = async () => {
    if (!state.nextCursor) return;
    const more = await fetchAudit(appliedFilters, state.nextCursor);
    if (more.status === "ready") {
      setState({
        status: "ready",
        items: [...state.items, ...more.items],
        nextCursor: more.nextCursor,
        total: more.total,
      });
    }
  };

  const csvUrl = buildAuditCsvUrl(appliedFilters);

  return (
    <section aria-label="Audit log" className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="m-0 text-base font-semibold text-ink">Audit log</h2>
          <span className="tmp-mono-tabular text-xs text-ink-2">
            {state.total.toLocaleString()} immutable events recorded
          </span>
        </div>

        <a
          href={csvUrl}
          className="inline-flex min-h-8 items-center gap-1.5 rounded-[var(--radius-control)] border border-rule bg-surface px-3 py-1.5 text-sm font-medium text-ink no-underline hover:border-accent hover:bg-accent-weak"
        >
          <Download size={14} aria-hidden="true" />
          <span>Export CSV</span>
        </a>
      </div>

      <form
        onSubmit={handleFilterSubmit}
        className="grid gap-3 rounded-[var(--radius-control)] border border-rule bg-surface p-3 md:grid-cols-5"
      >
        <TextField
          label="Action filter"
          placeholder="threat.state_changed"
          value={actionFilter}
          onChange={(e) => {
            setActionFilter(e.target.value);
          }}
        />
        <TextField
          label="Actor UUID"
          placeholder="018f..."
          value={actorFilter}
          onChange={(e) => {
            setActorFilter(e.target.value);
          }}
        />
        <TextField
          label="Target kind"
          placeholder="threat, settings, project"
          value={targetKindFilter}
          onChange={(e) => {
            setTargetKindFilter(e.target.value);
          }}
        />
        <TextField
          label="Since date"
          type="date"
          value={sinceFilter}
          onChange={(e) => {
            setSinceFilter(e.target.value);
          }}
        />
        <div className="flex items-end gap-2">
          <TextField
            label="Until date"
            type="date"
            value={untilFilter}
            onChange={(e) => {
              setUntilFilter(e.target.value);
            }}
          />
          <Button type="submit" variant="primary">
            <Search size={14} aria-hidden="true" />
            <span>Apply filters</span>
          </Button>
        </div>
      </form>

      {state.items.length === 0 ? (
        <EmptyState
          sentence="No audit records match the active filter criteria."
          actionLabel="Clear filters"
          onAction={() => {
            setActionFilter("");
            setActorFilter("");
            setTargetKindFilter("");
            setSinceFilter("");
            setUntilFilter("");
            setState({ status: "loading" });
            setAppliedFilters({});
          }}
        />
      ) : (
        <div className="overflow-x-auto rounded-[var(--radius-control)] border border-rule bg-surface">
          <table className="w-full border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-rule bg-surface-subtle text-xs font-semibold text-ink-2">
                <th scope="col" className="px-3 py-2">Time</th>
                <th scope="col" className="px-3 py-2">Actor</th>
                <th scope="col" className="px-3 py-2">Action</th>
                <th scope="col" className="px-3 py-2">Target</th>
                <th scope="col" className="px-3 py-2">Summary</th>
              </tr>
            </thead>
            <tbody>
              {state.items.map((entry) => (
                <tr key={entry.id} className="border-b border-rule last:border-b-0">
                  <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                    {entry.at.slice(0, 19).replace("T", " ")} UTC
                  </td>
                  <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                    {entry.actor ? entry.actor.slice(0, 8) : "system"}
                  </td>
                  <td className="tmp-mono-tabular px-3 py-2 font-medium text-ink">
                    {entry.action}
                  </td>
                  <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                    {entry.target_kind ?? "—"} {entry.target_id ? entry.target_id.slice(0, 8) : ""}
                  </td>
                  <td className="tmp-mono-tabular px-3 py-2 text-xs text-ink-2">
                    {JSON.stringify(entry.summary)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {state.nextCursor ? (
        <div className="flex justify-center">
          <Button
            variant="secondary"
            onClick={() => {
              void handleLoadMore();
            }}
          >
            Load older events
          </Button>
        </div>
      ) : null}
    </section>
  );
}
